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
    _token_cache_get,
    _token_cache_put,
    decrypt_credential,
    is_trusted_sns_url,
    SlidingWindowLimiter,
    validate_startup_security,
    verify_dodo_webhook_signature,
    verify_mcp_bearer_token,
    verify_razorpay_webhook_signature,
)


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
        with pytest.raises(Exception):
            decrypt_credential("", "aws_access_key")

    def test_decrypt_missing_encryption_key_raises(self):
        with patch.object(security, "ENCRYPTION_KEY", None):
            with pytest.raises(Exception):
                decrypt_credential("v2.aXY=.Y2lwaGVy", "aws_access_key")

    def test_decrypt_plaintext_in_development_returns_value(self):
        with patch.object(security, "IS_PRODUCTION", False):
            res = decrypt_credential("AKIA_RAW_KEY_PLAINTEXT", "aws_access_key")
            assert res == "AKIA_RAW_KEY_PLAINTEXT"

    def test_decrypt_plaintext_in_production_raises(self):
        with patch.object(security, "IS_PRODUCTION", True):
            with pytest.raises(Exception):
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


class TestSNSValidation:
    """Test AWS SNS HTTPS callback URL trust verification."""

    def test_trusted_sns_urls(self):
        assert is_trusted_sns_url("https://sns.us-east-1.amazonaws.com/SimpleNotificationService-xyz") is True
        assert is_trusted_sns_url("https://sns.eu-west-1.amazonaws.com.cn/test") is True

    def test_untrusted_sns_urls(self):
        # Non-https
        assert is_trusted_sns_url("http://sns.us-east-1.amazonaws.com/test") is False
        # Spoofed domain
        assert is_trusted_sns_url("https://sns.us-east-1.amazonaws.com.attacker.com/test") is False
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
    """Test Dodo Standard Webhooks and Razorpay HMAC-SHA256 signature verification."""

    def test_verify_dodo_webhook_signature_whsec_valid_and_invalid(self):
        raw_secret = b"super_secret_dodo_signing_key_32b"
        secret = "whsec_" + base64.b64encode(raw_secret).decode("ascii")
        payload = b'{"type":"payment.succeeded","data":{"id":"pay_1"}}'
        webhook_id = "msg_12345"
        ts = str(int(time.time()))

        signed_content = f"{webhook_id}.{ts}.{payload.decode('utf-8')}".encode("utf-8")
        expected_b64 = base64.b64encode(
            hmac.new(raw_secret, signed_content, hashlib.sha256).digest()
        ).decode("ascii")

        assert verify_dodo_webhook_signature(
            payload, webhook_id, ts, f"v1,{expected_b64}", secret
        ) is True

        # Multiple space-separated signatures (key rotation)
        assert verify_dodo_webhook_signature(
            payload, webhook_id, ts, f"v1,invalid== v1,{expected_b64}", secret
        ) is True

        # Wrong signature rejected
        assert verify_dodo_webhook_signature(
            payload, webhook_id, ts, "v1,wrongsig==", secret
        ) is False

        # Expired timestamp rejected
        stale_ts = str(int(time.time()) - 1000)
        assert verify_dodo_webhook_signature(
            payload, webhook_id, stale_ts, f"v1,{expected_b64}", secret, tolerance_seconds=300
        ) is False

        # Missing fields rejected
        assert verify_dodo_webhook_signature(payload, "", ts, f"v1,{expected_b64}", secret) is False

    def test_verify_dodo_webhook_signature_raw_secret(self):
        secret = "plain-webhook-secret"
        payload = b'{"event":"test"}'
        webhook_id = "msg_raw_1"
        ts = str(int(time.time()))
        signed_content = f"{webhook_id}.{ts}.{payload.decode('utf-8')}".encode("utf-8")
        sig = base64.b64encode(
            hmac.new(secret.encode("utf-8"), signed_content, hashlib.sha256).digest()
        ).decode("ascii")

        assert verify_dodo_webhook_signature(payload, webhook_id, ts, f"v1,{sig}", secret) is True

    def test_verify_razorpay_webhook_signature(self):
        secret = "rzp_live_webhook_secret"
        payload = b'{"event":"payment.captured"}'
        expected = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()

        assert verify_razorpay_webhook_signature(payload, expected, secret) is True
        assert verify_razorpay_webhook_signature(payload, expected.upper(), secret) is True
        assert verify_razorpay_webhook_signature(payload, "deadbeef", secret) is False
        assert verify_razorpay_webhook_signature(payload, "", secret) is False


class TestStartupSecurityAndMCPAuth:
    """Test fail-closed startup validation and MCP Bearer token verification."""

    def test_validate_startup_security_noop_in_development(self):
        with patch.object(security, "IS_PRODUCTION", False), \
             patch.object(security, "FIREBASE_PROJECT_ID", ""):
            validate_startup_security()

    def test_validate_startup_security_rejects_missing_firebase_in_prod(self):
        with patch.object(security, "IS_PRODUCTION", True), \
             patch.object(security, "FIREBASE_PROJECT_ID", "your_project_id"):
            with pytest.raises(RuntimeError, match="FIREBASE_PROJECT_ID"):
                validate_startup_security()

    def test_validate_startup_security_rejects_sqlite_in_prod(self, monkeypatch):
        monkeypatch.setenv("DATABASE_URL", "sqlite:///./tuff_local.db")
        with patch.object(security, "IS_PRODUCTION", True), \
             patch.object(security, "FIREBASE_PROJECT_ID", "tuff-prod-app"):
            with pytest.raises(RuntimeError, match="DATABASE_URL"):
                validate_startup_security()

    def test_validate_startup_security_passes_in_prod_when_configured(self, monkeypatch):
        monkeypatch.setenv("DATABASE_URL", "postgresql://user:pass@ep-1.neon.tech/db?sslmode=require")
        with patch.object(security, "IS_PRODUCTION", True), \
             patch.object(security, "FIREBASE_PROJECT_ID", "tuff-prod-app"):
            validate_startup_security()

    def test_validate_startup_security_rejects_client_exposed_razorpay_secrets(self, monkeypatch):
        monkeypatch.setenv("NEXT_PUBLIC_RAZORPAY_KEY_SECRET", "super-secret")
        with pytest.raises(RuntimeError, match="NEXT_PUBLIC_RAZORPAY_KEY_SECRET"):
            validate_startup_security()

    def test_verify_mcp_bearer_token_static_and_failures(self, monkeypatch):
        monkeypatch.setenv("TUFF_MCP_BEARER_TOKEN", "ci-secret-token")
        monkeypatch.setenv("TUFF_MCP_USER_ID", "ci-user-1")

        with pytest.raises(ValueError, match="Missing Authorization"):
            verify_mcp_bearer_token("")

        with pytest.raises(ValueError, match="Bearer scheme"):
            verify_mcp_bearer_token("Basic abc123")

        claims = verify_mcp_bearer_token("Bearer ci-secret-token")
        assert claims == {"uid": "ci-user-1", "auth_type": "mcp_bearer"}

        with patch.object(security, "FIREBASE_PROJECT_ID", ""):
            with pytest.raises(ValueError, match="Invalid MCP bearer token"):
                verify_mcp_bearer_token("Bearer wrong-token")

    def test_verify_mcp_bearer_token_falls_back_to_firebase(self, monkeypatch):
        monkeypatch.setenv("TUFF_MCP_BEARER_TOKEN", "")
        with patch.object(security, "FIREBASE_PROJECT_ID", "tuff-proj"), \
             patch.object(security, "_verify_firebase_token", return_value={"uid": "fb-uid-1"}) as mock_verify:
            claims = verify_mcp_bearer_token("Bearer firebase.jwt.token")
        assert claims["uid"] == "fb-uid-1"
        mock_verify.assert_called_once_with("firebase.jwt.token")
