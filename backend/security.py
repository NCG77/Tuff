"""Authentication, credential encryption and abuse-protection primitives.

Everything in here fails closed: a misconfigured deployment refuses requests
rather than silently downgrading to an unauthenticated or unencrypted mode.
"""

import base64
import hashlib
import hmac
import logging
import os
import threading
import time
from collections import deque

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from dotenv import load_dotenv
from fastapi import Depends, HTTPException, Request, Security, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from crypto import CryptoError, decrypt_secret
from redaction import redact_secrets_in_text
from sns_verify import is_strict_sns_url

_HERE = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(_HERE, ".env.local"))
load_dotenv(os.path.join(_HERE, ".env"))
load_dotenv(os.path.join(_HERE, os.pardir, ".env"))

logger = logging.getLogger(__name__)

# Fail-closed default: anything other than explicit development/test runs as production.
ENVIRONMENT = os.getenv("ENVIRONMENT", "production").strip().lower()
ENVIRONMENT_MODE = ENVIRONMENT
IS_PRODUCTION = ENVIRONMENT not in {"development", "test"}

FIREBASE_PROJECT_ID = os.getenv("FIREBASE_PROJECT_ID", "").strip()
if not FIREBASE_PROJECT_ID:
    logger.warning(
        "FIREBASE_PROJECT_ID is not set. Tuff cannot verify user identity without it."
    )

FIREBASE_ISSUER = (
    f"https://securetoken.google.com/{FIREBASE_PROJECT_ID}"
    if FIREBASE_PROJECT_ID
    else ""
)

# Firebase mints tokens with a 1 hour lifetime; a small skew allowance keeps
# clients with slightly wrong clocks working without meaningfully widening the
# window in which a stolen token is usable.
_CLOCK_SKEW_SECONDS = 30

# Verified ID tokens are cached until near their exp so parallel dashboard
# requests (and quick reloads) do not each pay a Firebase/Google cert round-trip.
_TOKEN_CACHE_MAX = 2_048
_TOKEN_CACHE_SKEW_SECONDS = 60
_TOKEN_CACHE_MAX_TTL_SECONDS = 300
_token_cache: dict[str, tuple[float, dict]] = {}
_token_cache_lock = threading.Lock()


def _token_cache_key(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _token_cache_get(token: str) -> dict | None:
    key = _token_cache_key(token)
    now = time.time()
    with _token_cache_lock:
        entry = _token_cache.get(key)
        if entry is None:
            return None
        expires_at, claims = entry
        if expires_at <= now:
            _token_cache.pop(key, None)
            return None
        return dict(claims)


def _token_cache_put(token: str, claims: dict) -> None:
    now = time.time()
    max_expires_at = now + _TOKEN_CACHE_MAX_TTL_SECONDS
    exp = claims.get("exp")
    try:
        exp_based = (
            float(exp) - _TOKEN_CACHE_SKEW_SECONDS
            if exp is not None
            else max_expires_at
        )
    except (TypeError, ValueError):
        exp_based = max_expires_at
    expires_at = min(exp_based, max_expires_at)
    if expires_at <= now:
        return
    key = _token_cache_key(token)
    with _token_cache_lock:
        if len(_token_cache) >= _TOKEN_CACHE_MAX:
            # Evict expired entries first without dropping valid cached sessions.
            expired_keys = [
                k for k, (stale_exp, _) in _token_cache.items() if stale_exp <= now
            ]
            for stale_key in expired_keys:
                _token_cache.pop(stale_key, None)
            if len(_token_cache) >= _TOKEN_CACHE_MAX:
                overflow = len(_token_cache) - _TOKEN_CACHE_MAX + 1
                soonest = sorted(_token_cache.items(), key=lambda item: item[1][0])
                for stale_key, _ in soonest[:overflow]:
                    _token_cache.pop(stale_key, None)
        _token_cache[key] = (expires_at, dict(claims))


# ---------------------------------------------------------------------------
# Legacy credential decryption (backend-only fallback)
# ---------------------------------------------------------------------------
#
# Primary AWS access uses cross-account IAM roles (`sts:AssumeRole` with a
# server-generated per-tenant `ExternalId`). `ENCRYPTION_KEY` is retained only
# for optional local/legacy `v2.<iv>.<ciphertext>` payloads on `/api/analyze`
# or `/api/execute`; browser-bundled encryption keys are no longer used.

_CIPHERTEXT_PREFIX = "v2"
_raw_encryption_key = os.getenv("ENCRYPTION_KEY", "").strip()

if not _raw_encryption_key:
    logger.debug("Legacy server-side credential decryption is disabled.")
    ENCRYPTION_KEY: bytes | None = None
else:
    if len(_raw_encryption_key) < 16:
        logger.error(
            "ENCRYPTION_KEY must be at least 16 characters long. Disabling decryption."
        )
        ENCRYPTION_KEY = None
    else:
        ENCRYPTION_KEY = _raw_encryption_key.ljust(32, "0")[:32].encode("utf-8")


class CredentialDecryptionError(Exception):
    """Raised when a credential payload cannot be decrypted."""


def decrypt_credential(value: str, field_name: str = "credential") -> str:
    """Decrypt a ``v3.<nonce>.<ct>`` (AES-GCM) or legacy ``v2.<iv>.<ct>`` (AES-CBC) payload.

    Plaintext is accepted only outside production, so that curl-driven local
    testing keeps working while a real deployment cannot be tricked into
    accepting unencrypted secrets.
    """
    if not value:
        raise CredentialDecryptionError(f"{field_name} is empty")

    if value.startswith("v3."):
        try:
            return decrypt_secret(value)
        except CryptoError as exc:
            raise CredentialDecryptionError(
                f"{field_name} could not be decrypted; reconnect your AWS account"
            ) from exc

    if not value.startswith(f"{_CIPHERTEXT_PREFIX}."):
        if IS_PRODUCTION:
            raise CredentialDecryptionError(
                "Direct access keys are disabled here. Please connect using an AWS role instead."
            )
        return value

    if ENCRYPTION_KEY is None:
        raise CredentialDecryptionError(
            "Saved keys cannot be read right now. Please connect using an AWS role instead."
        )

    parts = value.split(".")
    if len(parts) != 3:
        raise CredentialDecryptionError(f"{field_name} has a malformed envelope")

    try:
        iv = base64.b64decode(parts[1], validate=True)
        ciphertext = base64.b64decode(parts[2], validate=True)
    except Exception as exc:
        raise CredentialDecryptionError(f"{field_name} is not valid base64") from exc

    if len(iv) != 16 or not ciphertext or len(ciphertext) % 16 != 0:
        raise CredentialDecryptionError(f"{field_name} has an invalid block layout")

    try:
        decryptor = Cipher(
            algorithms.AES(ENCRYPTION_KEY), modes.CBC(iv), backend=default_backend()
        ).decryptor()
        padded = decryptor.update(ciphertext) + decryptor.finalize()
        unpadder = sym_padding.PKCS7(algorithms.AES.block_size).unpadder()
        return (unpadder.update(padded) + unpadder.finalize()).decode("utf-8")
    except Exception as exc:
        # A wrong key and corrupted input are indistinguishable here, and
        # neither should reveal anything about the key material.
        raise CredentialDecryptionError(
            f"{field_name} could not be decrypted; reconnect your AWS account"
        ) from exc


# ---------------------------------------------------------------------------
# Firebase ID token verification
# ---------------------------------------------------------------------------

_firebase_admin_ready = False
_TERMINAL_FIREBASE_AUTH_ERRORS: tuple[type, ...] = ()

try:  # pragma: no cover - depends on deployment credentials
    import firebase_admin
    from firebase_admin import auth as firebase_auth

    _TERMINAL_FIREBASE_AUTH_ERRORS = tuple(
        exc_cls
        for exc_cls in (
            getattr(firebase_auth, "RevokedIdTokenError", None),
            getattr(firebase_auth, "UserDisabledError", None),
            getattr(firebase_auth, "InvalidIdTokenError", None),
            getattr(firebase_auth, "ExpiredIdTokenError", None),
        )
        if exc_cls is not None
    )

    if not firebase_admin._apps and FIREBASE_PROJECT_ID:
        firebase_admin.initialize_app(options={"projectId": FIREBASE_PROJECT_ID})
    if FIREBASE_PROJECT_ID:
        _firebase_admin_ready = True
        logger.info(
            "Firebase Admin SDK initialised for project %s", FIREBASE_PROJECT_ID
        )
    else:
        _firebase_admin_ready = False
        logger.warning(
            "Firebase Admin SDK not initialised because FIREBASE_PROJECT_ID is missing."
        )
except Exception as exc:  # pragma: no cover
    logger.warning(
        "Firebase Admin SDK unavailable (%s); falling back to direct ID token "
        "verification against Google's public certificates.",
        redact_secrets_in_text(str(exc)),
    )

from google.auth.exceptions import TransportError  # noqa: E402
from google.auth.transport import requests as google_requests  # noqa: E402
from google.oauth2 import id_token as google_id_token  # noqa: E402

_google_request = google_requests.Request()

bearer_scheme = HTTPBearer(auto_error=True)


def _verify_with_google_certs(token: str) -> dict:
    """Cryptographically verify a Firebase ID token without the Admin SDK.

    ``verify_firebase_token`` checks the signature against Google's published
    certificates plus ``aud`` and ``exp``; the issuer is asserted here because
    it is what ties the token to this specific Firebase project.
    """
    claims = google_id_token.verify_firebase_token(
        token,
        _google_request,
        audience=FIREBASE_PROJECT_ID,
        clock_skew_in_seconds=_CLOCK_SKEW_SECONDS,
    )
    if not claims:
        raise ValueError("token verification returned no claims")
    if claims.get("iss") != FIREBASE_ISSUER:
        raise ValueError("unexpected token issuer")
    return claims


class VerificationUnavailable(ValueError):
    """Firebase signing certificates could not be retrieved."""


def _verify_firebase_token(token: str) -> dict:
    """Verify a Firebase ID token via cache, Admin SDK, or Google certs."""
    t0 = time.perf_counter()

    cached = _token_cache_get(token)
    if cached is not None:
        logger.debug(
            "Firebase token cache hit (%.1fms)",
            (time.perf_counter() - t0) * 1000,
        )
        return cached

    claims: dict | None = None
    verify_path = "none"

    if _firebase_admin_ready:
        try:
            claims = firebase_auth.verify_id_token(
                token,
                check_revoked=True,
                clock_skew_seconds=_CLOCK_SKEW_SECONDS,
            )
            verify_path = "admin_sdk"
        except _TERMINAL_FIREBASE_AUTH_ERRORS as exc:
            raise ValueError("Invalid, expired, revoked, or disabled ID token") from exc
        except Exception as exc:
            logger.debug(
                "Admin verification unavailable (%s), trying Google certificates",
                type(exc).__name__,
            )

    if claims is None:
        try:
            claims = _verify_with_google_certs(token)
            verify_path = "google_certs"
        except TransportError as exc:
            raise VerificationUnavailable("Firebase certificates unavailable") from exc
        except Exception as exc:
            raise ValueError("Invalid ID token") from exc

    uid = claims.get("uid") or claims.get("user_id") or claims.get("sub")
    if not uid:
        raise ValueError("Token missing user identifier")

    claims["uid"] = uid
    _token_cache_put(token, claims)
    logger.info(
        "Firebase token verified via %s in %.0fms",
        verify_path,
        (time.perf_counter() - t0) * 1000,
    )
    return claims


def get_current_user(
    credentials: HTTPAuthorizationCredentials = Security(bearer_scheme),
) -> dict:
    """Resolve the caller's verified Firebase identity.

    Sync on purpose: ``verify_id_token`` and the Google-certs fallback both do
    blocking network I/O. Declaring this ``async`` ran that work on the event
    loop and wedged every in-flight request (including /api/user/sync), which
    left the UI stuck at 0 credits after signup.

    Verification is always cryptographic. There is deliberately no
    decode-without-verify path: an unsigned payload is trivially forgeable and
    would let any caller impersonate any user.
    """
    if not FIREBASE_PROJECT_ID:
        logger.error("Rejecting authentication because FIREBASE_PROJECT_ID is not set.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Sign-in verification is temporarily unavailable. Please try again later or contact support.",
        )

    try:
        return _verify_firebase_token(credentials.credentials)
    except VerificationUnavailable as exc:
        logger.warning("Unable to retrieve Firebase signing certificates")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Sign-in verification is temporarily unavailable. Please retry shortly.",
        ) from exc
    except ValueError as exc:
        logger.info("Rejected request with invalid ID token: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Your session is invalid or has expired. Please sign in again.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc


def verify_mcp_bearer_token(auth_header: str) -> dict:
    """Verify an MCP ``Authorization: Bearer <token>`` header.

    Supports ``TUFF_MCP_BEARER_TOKEN`` (constant-time comparison for local/CI
    single-tenant setups) as well as Firebase ID tokens verified against the
    configured project. Raises ``ValueError`` if missing or invalid.
    """
    if not auth_header or not isinstance(auth_header, str):
        raise ValueError("Missing Authorization header")

    parts = auth_header.strip().split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise ValueError("Authorization header must use Bearer scheme")

    token = parts[1].strip()
    expected_mcp_token = os.getenv("TUFF_MCP_BEARER_TOKEN", "").strip()
    if expected_mcp_token:
        if len(expected_mcp_token) < 32:
            logger.error(
                "TUFF_MCP_BEARER_TOKEN must be at least 32 characters long; ignoring weak static token."
            )
        elif hmac.compare_digest(token, expected_mcp_token):
            uid = (
                os.getenv("TUFF_MCP_USER_ID", "mcp-local-user").strip()
                or "mcp-local-user"
            )
            return {"uid": uid, "auth_type": "mcp_bearer"}

    if not FIREBASE_PROJECT_ID:
        raise ValueError("Invalid MCP bearer token or FIREBASE_PROJECT_ID is not set")

    return _verify_firebase_token(token)


# ---------------------------------------------------------------------------
# Webhook authentication
# ---------------------------------------------------------------------------

AWS_WEBHOOK_SECRET = os.getenv("AWS_WEBHOOK_SECRET", "").strip()


def is_trusted_sns_url(url: str) -> bool:
    """Guard SNS certificate fetches and callbacks against SSRF."""
    return is_strict_sns_url(url)


def verify_webhook_secret(request: Request) -> None:
    """Reject webhook deliveries that do not carry the shared secret."""
    if not AWS_WEBHOOK_SECRET:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Webhook ingestion is not configured on this deployment.",
        )

    provided = request.headers.get("x-tuff-webhook-secret", "")
    # Compare with a constant-time primitive so the secret cannot be recovered
    # byte-by-byte through response timing.
    if not hmac.compare_digest(provided, AWS_WEBHOOK_SECRET):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid webhook credentials.",
        )


def verify_razorpay_webhook_signature(
    payload: bytes, signature: str, secret: str
) -> bool:
    """Verify a Razorpay webhook HMAC-SHA256 signature in constant time."""
    if payload is None or not signature or not secret:
        return False

    expected = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(signature.strip().lower(), expected)


def _is_placeholder_value(value: str) -> bool:
    lowered = value.strip().lower()
    return (
        not lowered
        or "your_" in lowered
        or "your-" in lowered
        or lowered.endswith("_here")
        or lowered in {"placeholder", "changeme", "example", "none", "null"}
    )


def validate_startup_security() -> None:
    """Fail closed in production when critical security settings are missing."""
    # Never allow server-side Razorpay secrets to be prefixed for client bundles.
    for forbidden in (
        "NEXT_PUBLIC_RAZORPAY_KEY_SECRET",
        "NEXT_PUBLIC_RAZORPAY_WEBHOOK_SECRET",
        "NEXT_PUBLIC_RAZORPAY_SECRET",
    ):
        if os.getenv(forbidden, "").strip():
            raise RuntimeError(
                f"{forbidden} must never be configured as a client-exposed variable. "
                "Use server-only RAZORPAY_KEY_SECRET and RAZORPAY_WEBHOOK_SECRET instead."
            )

    if not IS_PRODUCTION:
        return

    if _is_placeholder_value(FIREBASE_PROJECT_ID):
        raise RuntimeError(
            "FIREBASE_PROJECT_ID must be set to a valid Firebase project ID when ENVIRONMENT=production."
        )

    database_url = os.getenv("DATABASE_URL", "").strip()
    if not database_url or database_url.lower().startswith("sqlite"):
        raise RuntimeError(
            "DATABASE_URL must point to PostgreSQL (non-SQLite) when ENVIRONMENT=production."
        )

    frontend_url = os.getenv("FRONTEND_URL", "").strip()
    if (
        not frontend_url
        or frontend_url == "*"
        or _is_placeholder_value(frontend_url)
        or not frontend_url.lower().startswith("https://")
    ):
        raise RuntimeError(
            "FRONTEND_URL must be set to an explicit https:// origin in production (never unset or '*')."
        )

    rzp_id = os.getenv("RAZORPAY_KEY_ID", "").strip()
    rzp_secret = os.getenv("RAZORPAY_KEY_SECRET", "").strip()
    rzp_webhook = os.getenv("RAZORPAY_WEBHOOK_SECRET", "").strip()

    if bool(rzp_id) != bool(rzp_secret):
        raise RuntimeError(
            "Razorpay is partially configured in production: both RAZORPAY_KEY_ID "
            "and RAZORPAY_KEY_SECRET must be set together."
        )
    elif rzp_id and rzp_secret:
        if not rzp_id.startswith(("rzp_live_", "rzp_test_")):
            logger.error(
                "RAZORPAY_KEY_ID does not start with 'rzp_live_' or 'rzp_test_'; "
                "verify you did not swap the Key ID and Key Secret."
            )
        elif rzp_id.startswith("rzp_test_"):
            logger.warning(
                "RAZORPAY_KEY_ID uses a test key (rzp_test_*) while ENVIRONMENT=production."
            )
        if _is_placeholder_value(rzp_webhook):
            logger.warning(
                "RAZORPAY_WEBHOOK_SECRET is missing or placeholder in production; "
                "server-to-server payment confirmation (/api/webhooks/razorpay) is disabled."
            )

    pp_values = (
        os.getenv("PAYPAL_CLIENT_ID", "").strip(),
        os.getenv("PAYPAL_CLIENT_SECRET", "").strip(),
        os.getenv("PAYPAL_WEBHOOK_ID", "").strip(),
    )
    if any(pp_values) and not all(pp_values):
        raise RuntimeError(
            "PayPal is partially configured in production: PAYPAL_CLIENT_ID, "
            "PAYPAL_CLIENT_SECRET, and PAYPAL_WEBHOOK_ID must all be set together."
        )


# ---------------------------------------------------------------------------
# Rate limiting
# ---------------------------------------------------------------------------


class SlidingWindowLimiter:
    """Per-user sliding-window limiter.

    State is per-process, which is enough to stop a single client hammering
    expensive AWS/AI work. A multi-worker deployment should move this to Redis
    so the budget is shared.
    """

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def check(self, key: str, limit: int, window_seconds: int) -> int | None:
        """Record a hit. Returns seconds to wait if the caller is over budget."""
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            bucket = self._hits.setdefault(key, deque())
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= limit:
                return max(1, int(bucket[0] + window_seconds - now))
            bucket.append(now)
            if len(self._hits) > 10_000:
                self._evict_locked(cutoff)
        return None

    def _evict_locked(self, cutoff: float) -> None:
        for key in [k for k, v in self._hits.items() if not v or v[-1] < cutoff]:
            self._hits.pop(key, None)


_limiter = SlidingWindowLimiter()


def check_rate_limit(key: str, limit: int, window_seconds: int) -> int | None:
    """Check rate limit via Upstash ``rate_limit_store`` when available, else in-memory."""
    try:
        import rate_limit_store

        checker = getattr(rate_limit_store, "check", None)
        if callable(checker):
            return checker(key, limit, window_seconds)
    except ImportError:
        pass
    except Exception as exc:
        logger.warning(
            "External rate_limit_store unavailable (%s); falling back to in-memory limiter.",
            type(exc).__name__,
        )
    return _limiter.check(key, limit, window_seconds)


def rate_limit(limit: int, window_seconds: int, scope: str):
    """Build a dependency that throttles a route per authenticated user."""

    def dependency(current_user: dict = Depends(get_current_user)) -> dict:
        retry_after = check_rate_limit(
            f"{scope}:{current_user['uid']}", limit, window_seconds
        )
        if retry_after is not None:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=(
                    "You are sending requests faster than Tuff can process them. "
                    f"Please retry in {retry_after}s."
                ),
                headers={"Retry-After": str(retry_after)},
            )
        return current_user

    return dependency
