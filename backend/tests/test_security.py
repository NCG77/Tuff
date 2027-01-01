"""Unit tests for backend security primitives: credential decryption, token caching, SNS validation, and rate limiting."""

import base64
import hashlib
import hmac
import os
import sys
import time
from unittest.mock import MagicMock, patch

import pytest
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# Ensure backend directory is in python path
_BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)

import security
from security import (
    CredentialDecryptionError,
    SlidingWindowLimiter,
    _token_cache_get,
    _token_cache_put,
    decrypt_credential,
    is_trusted_sns_url,
    validate_startup_security,
    verify_mcp_bearer_token,
    verify_razorpay_webhook_signature,
)


@pytest.mark.parametrize(
    "error, expected",
    [
        (security.TransportError("offline"), 503),
        (ValueError("expired"), 401),
    ],
)
def test_firebase_verification_failure_status(error, expected, monkeypatch):
    monkeypatch.setattr(security, "FIREBASE_PROJECT_ID", "test-project")
    monkeypatch.setattr(security, "_firebase_admin_ready", True)
    credentials = security.HTTPAuthorizationCredentials(
        scheme="Bearer", credentials="test-failure"
    )
    with (
        patch.object(
            security.firebase_auth,
            "verify_id_token",
            side_effect=RuntimeError("no ADC"),
        ),
        patch.object(security, "_verify_with_google_certs", side_effect=error),
        pytest.raises(security.HTTPException) as rejected,
    ):
        security.get_current_user(credentials)
    assert rejected.value.status_code == expected


def _encrypt_for_test(plaintext: str, key_bytes: bytes) -> str:
    """Helper to encrypt plaintext into v2.<iv>.<ciphertext> matching security.py format."""
    iv = os.urandom(16)
    padder = sym_padding.PKCS7(128).padder()
    padded_data = padder.update(plaintext.encode("utf-8")) + padder.finalize()

    cipher = Cipher(algorithms.AES(key_bytes), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_data) + encryptor.finalize()

    iv_b64 = base64.b64encode(iv).decode("utf-8")
    ct_b64 = base64.b64encode(ciphertext).decode("utf-8")
    return f"v2.{iv_b64}.{ct_b64}"


class TestCredentialDecryption:
    """Test AES-256-CBC credential decryption in security.py."""

    def test_decrypt_valid_credential(self):
        test_key = b"0123456789abcdef0123456789abcdef"
        secret_plaintext = "AKIAEXAMPLE123456789"
        encrypted = _encrypt_for_test(secret_plaintext, test_key)

        with patch.object(security, "ENCRYPTION_KEY", test_key):
            decrypted = decrypt_credential(encrypted, "aws_access_key")
            assert decrypted == secret_plaintext

    def test_decrypt_empty_credential_raises(self):
        with pytest.raises(CredentialDecryptionError):
            decrypt_credential("", "aws_access_key")

    def test_decrypt_missing_encryption_key_raises(self):
        with patch.object(security, "ENCRYPTION_KEY", None):
            with pytest.raises(CredentialDecryptionError):
                decrypt_credential("v2.aXY=.Y2lwaGVy", "aws_access_key")

    def test_decrypt_valid_v3_credential(self, monkeypatch):
        monkeypatch.setenv(
            "TUFF_SECRET_ENCRYPTION_KEY", "master-v3-key-for-security-test"
        )
        import crypto

        enc = crypto.encrypt_secret("AKIAV3SECRET12345678")
        assert decrypt_credential(enc, "aws_access_key") == "AKIAV3SECRET12345678"

    def test_decrypt_plaintext_in_development_returns_value(self):
        with patch.object(security, "IS_PRODUCTION", False):
            res = decrypt_credential("AKIA_RAW_KEY_PLAINTEXT", "aws_access_key")
            assert res == "AKIA_RAW_KEY_PLAINTEXT"

    def test_decrypt_plaintext_in_production_raises(self):
        with patch.object(security, "IS_PRODUCTION", True):
            with pytest.raises(CredentialDecryptionError):
                decrypt_credential("AKIA_RAW_KEY_PLAINTEXT", "aws_access_key")


class TestTokenCache:
    """Test in-memory token cache mechanism."""

    def test_token_cache_put_and_get(self):
        token = "test-token-xyz-123"
        claims = {"uid": "user123", "exp": time.time() + 3600}

        _token_cache_put(token, claims)
        cached = _token_cache_get(token)
        assert cached is not None
        assert cached["uid"] == "user123"

    def test_token_cache_expired(self):
        token = "test-token-expired"
        claims = {"uid": "user_exp", "exp": time.time() - 100}

        _token_cache_put(token, claims)
        cached = _token_cache_get(token)
        assert cached is None

    def test_token_cache_caps_ttl_at_300_seconds(self):
        token = "test-token-capped-ttl"
        now = time.time()
        _token_cache_put(token, {"uid": "u1", "exp": now + 3600})
        key = security._token_cache_key(token)
        expires_at, _ = security._token_cache[key]
        assert expires_at <= now + 301


class TestFirebaseRevocationAndFallback:
    def test_terminal_auth_error_returns_401_without_fallback(self, monkeypatch):
        monkeypatch.setattr(security, "FIREBASE_PROJECT_ID", "test-project")
        monkeypatch.setattr(security, "_firebase_admin_ready", True)
        revoked_err = security.firebase_auth.RevokedIdTokenError("revoked")
        credentials = security.HTTPAuthorizationCredentials(
            scheme="Bearer", credentials="revoked-token-xyz"
        )
        with (
            patch.object(
                security.firebase_auth, "verify_id_token", side_effect=revoked_err
            ) as mock_admin,
            patch.object(security, "_verify_with_google_certs") as mock_fallback,
            pytest.raises(security.HTTPException) as rejected,
        ):
            security.get_current_user(credentials)
        assert rejected.value.status_code == 401
        mock_admin.assert_called_once_with(
            "revoked-token-xyz",
            check_revoked=True,
            clock_skew_seconds=security._CLOCK_SKEW_SECONDS,
        )
        mock_fallback.assert_not_called()


class TestSNSValidation:
    """Test AWS SNS HTTPS signing-cert URL trust verification."""

    def test_trusted_sns_urls(self):
        assert (
            is_trusted_sns_url(
                "https://sns.us-east-1.amazonaws.com/SimpleNotificationService-xyz.pem"
            )
            is True
        )
        assert (
            is_trusted_sns_url("https://sns.eu-west-1.amazonaws.com.cn/test.pem")
            is True
        )

    def test_untrusted_sns_urls(self):
        # Non-https
        assert (
            is_trusted_sns_url("http://sns.us-east-1.amazonaws.com/test.pem") is False
        )
        # Missing .pem suffix
        assert is_trusted_sns_url("https://sns.us-east-1.amazonaws.com/test") is False
        # Userinfo / non-443 port
        assert (
            is_trusted_sns_url("https://user@sns.us-east-1.amazonaws.com/test.pem")
            is False
        )
        assert (
            is_trusted_sns_url("https://sns.us-east-1.amazonaws.com:8443/test.pem")
            is False
        )
        # Spoofed domain
        assert (
            is_trusted_sns_url(
                "https://sns.us-east-1.amazonaws.com.attacker.com/test.pem"
            )
            is False
        )
        assert is_trusted_sns_url("https://evil.com") is False
        assert is_trusted_sns_url("") is False


class TestSlidingWindowLimiter:
    """Test the in-memory sliding window rate limiter."""

    def test_rate_limiter_allows_under_limit(self):
        limiter = SlidingWindowLimiter()
        # limit 3 per 60 seconds
        retry_after1 = limiter.check("user-1", limit=3, window_seconds=60)
        assert retry_after1 is None
        retry_after2 = limiter.check("user-1", limit=3, window_seconds=60)
        assert retry_after2 is None
        retry_after3 = limiter.check("user-1", limit=3, window_seconds=60)
        assert retry_after3 is None

    def test_rate_limiter_blocks_over_limit(self):
        limiter = SlidingWindowLimiter()
        # consume limit
        for _ in range(2):
            limiter.check("user-blocked", limit=2, window_seconds=60)

        # 3rd request should be blocked
        retry_after = limiter.check("user-blocked", limit=2, window_seconds=60)
        assert retry_after is not None
        assert retry_after > 0


class TestPaymentWebhookSignatures:
    def test_verify_razorpay_webhook_signature(self):
        secret = "rzp_live_webhook_secret"
        payload = b'{"event":"payment.captured"}'
        expected = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()

        assert verify_razorpay_webhook_signature(payload, expected, secret) is True
        assert (
            verify_razorpay_webhook_signature(payload, expected.upper(), secret) is True
        )
        assert verify_razorpay_webhook_signature(payload, "deadbeef", secret) is False
        assert verify_razorpay_webhook_signature(payload, "", secret) is False


class TestStartupSecurityAndMCPAuth:
    """Test fail-closed startup validation and MCP Bearer token verification."""

    def test_validate_startup_security_noop_in_development(self):
        with (
            patch.object(security, "IS_PRODUCTION", False),
            patch.object(security, "FIREBASE_PROJECT_ID", ""),
        ):
            validate_startup_security()

    def test_validate_startup_security_rejects_missing_firebase_in_prod(self):
        with (
            patch.object(security, "IS_PRODUCTION", True),
            patch.object(security, "FIREBASE_PROJECT_ID", "your_project_id"),
        ):
            with pytest.raises(RuntimeError, match="FIREBASE_PROJECT_ID"):
                validate_startup_security()

    def test_validate_startup_security_rejects_sqlite_in_prod(self, monkeypatch):
        monkeypatch.setenv("DATABASE_URL", "sqlite:///./tuff_local.db")
        with (
            patch.object(security, "IS_PRODUCTION", True),
            patch.object(security, "FIREBASE_PROJECT_ID", "tuff-prod-app"),
        ):
            with pytest.raises(RuntimeError, match="DATABASE_URL"):
                validate_startup_security()

    def test_validate_startup_security_passes_in_prod_when_configured(
        self, monkeypatch
    ):
        monkeypatch.setenv(
            "DATABASE_URL", "postgresql://user:pass@ep-1.neon.tech/db?sslmode=require"
        )
        monkeypatch.setenv("FRONTEND_URL", "https://app.tuff.example.com")
        monkeypatch.delenv("RAZORPAY_KEY_ID", raising=False)
        monkeypatch.delenv("RAZORPAY_KEY_SECRET", raising=False)
        monkeypatch.delenv("PAYPAL_CLIENT_ID", raising=False)
        monkeypatch.delenv("PAYPAL_CLIENT_SECRET", raising=False)
        monkeypatch.delenv("PAYPAL_WEBHOOK_ID", raising=False)
        with (
            patch.object(security, "IS_PRODUCTION", True),
            patch.object(security, "FIREBASE_PROJECT_ID", "tuff-prod-app"),
        ):
            validate_startup_security()

    @pytest.mark.parametrize("frontend_url", ["", "*", "http://app.example.com"])
    def test_validate_startup_security_rejects_bad_frontend_url_in_prod(
        self, frontend_url, monkeypatch
    ):
        monkeypatch.setenv(
            "DATABASE_URL", "postgresql://user:pass@ep-1.neon.tech/db?sslmode=require"
        )
        monkeypatch.setenv("FRONTEND_URL", frontend_url)
        with (
            patch.object(security, "IS_PRODUCTION", True),
            patch.object(security, "FIREBASE_PROJECT_ID", "tuff-prod-app"),
        ):
            with pytest.raises(RuntimeError, match="FRONTEND_URL"):
                validate_startup_security()

    def test_validate_startup_security_rejects_partial_payment_creds_in_prod(
        self, monkeypatch
    ):
        monkeypatch.setenv(
            "DATABASE_URL", "postgresql://user:pass@ep-1.neon.tech/db?sslmode=require"
        )
        monkeypatch.setenv("FRONTEND_URL", "https://app.tuff.example.com")
        monkeypatch.setenv("RAZORPAY_KEY_ID", "rzp_live_1234567890")
        monkeypatch.delenv("RAZORPAY_KEY_SECRET", raising=False)
        with (
            patch.object(security, "IS_PRODUCTION", True),
            patch.object(security, "FIREBASE_PROJECT_ID", "tuff-prod-app"),
        ):
            with pytest.raises(RuntimeError, match="Razorpay"):
                validate_startup_security()

        monkeypatch.delenv("RAZORPAY_KEY_ID", raising=False)
        monkeypatch.setenv("PAYPAL_CLIENT_ID", "pp-id")
        monkeypatch.delenv("PAYPAL_CLIENT_SECRET", raising=False)
        monkeypatch.delenv("PAYPAL_WEBHOOK_ID", raising=False)
        with (
            patch.object(security, "IS_PRODUCTION", True),
            patch.object(security, "FIREBASE_PROJECT_ID", "tuff-prod-app"),
        ):
            with pytest.raises(RuntimeError, match="PayPal"):
                validate_startup_security()

    def test_validate_startup_security_rejects_client_exposed_razorpay_secrets(
        self, monkeypatch
    ):
        monkeypatch.setenv("NEXT_PUBLIC_RAZORPAY_KEY_SECRET", "super-secret")
        with pytest.raises(RuntimeError, match="NEXT_PUBLIC_RAZORPAY_KEY_SECRET"):
            validate_startup_security()

    def test_verify_mcp_bearer_token_static_and_failures(self, monkeypatch):
        strong_token = "ci-secret-token-0123456789abcdef0123456789"
        monkeypatch.setenv("TUFF_MCP_BEARER_TOKEN", strong_token)
        monkeypatch.setenv("TUFF_MCP_USER_ID", "ci-user-1")

        with pytest.raises(ValueError, match="Missing Authorization"):
            verify_mcp_bearer_token("")

        with pytest.raises(ValueError, match="Bearer scheme"):
            verify_mcp_bearer_token("Basic abc123")

        claims = verify_mcp_bearer_token(f"Bearer {strong_token}")
        assert claims == {"uid": "ci-user-1", "auth_type": "mcp_bearer"}

        with patch.object(security, "FIREBASE_PROJECT_ID", ""):
            with pytest.raises(ValueError, match="Invalid MCP bearer token"):
                verify_mcp_bearer_token("Bearer wrong-token")

        # Short (<32 chars) static bearer token must be refused.
        monkeypatch.setenv("TUFF_MCP_BEARER_TOKEN", "short-token")
        with patch.object(security, "FIREBASE_PROJECT_ID", ""):
            with pytest.raises(ValueError, match="Invalid MCP bearer token"):
                verify_mcp_bearer_token("Bearer short-token")

    def test_check_rate_limit_fallback_and_store(self):
        fake_store = MagicMock()
        fake_store.check.return_value = 7
        with patch.dict(sys.modules, {"rate_limit_store": fake_store}):
            assert security.check_rate_limit("k1", 5, 60) == 7
        fake_store.check.assert_called_once_with("k1", 5, 60)

        with patch.dict(sys.modules, {"rate_limit_store": None}):
            assert security.check_rate_limit("fallback-key-unique", 2, 60) is None

    def test_verify_mcp_bearer_token_falls_back_to_firebase(self, monkeypatch):
        monkeypatch.setenv("TUFF_MCP_BEARER_TOKEN", "")
        with (
            patch.object(security, "FIREBASE_PROJECT_ID", "tuff-proj"),
            patch.object(
                security, "_verify_firebase_token", return_value={"uid": "fb-uid-1"}
            ) as mock_verify,
        ):
            claims = verify_mcp_bearer_token("Bearer firebase.jwt.token")
        assert claims["uid"] == "fb-uid-1"
        mock_verify.assert_called_once_with("firebase.jwt.token")
