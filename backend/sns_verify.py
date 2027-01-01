"""Pure-Python/cryptography AWS SNS message signature verifier."""

from __future__ import annotations

import base64
import logging
import re
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from urllib.parse import urlparse

import httpx
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

logger = logging.getLogger(__name__)

_STRICT_SNS_CERT_URL_RE = re.compile(
    r"^https://sns\.[a-z0-9-]+\.amazonaws\.com(\.cn)?(?::443)?/[^?#]*\.pem$"
)
_STRICT_SNS_HOST_RE = re.compile(r"^sns\.[a-z0-9-]+\.amazonaws\.com(\.cn)?$")

_CERT_CACHE_MAX = 64
_cert_cache: dict[str, x509.Certificate] = {}
_cert_cache_lock = threading.Lock()

_NOTIFICATION_KEYS_REQUIRED = ("Message", "MessageId", "Timestamp", "TopicArn", "Type")
_NOTIFICATION_KEYS_ORDER = (
    "Message",
    "MessageId",
    "Subject",
    "Timestamp",
    "TopicArn",
    "Type",
)
_CONFIRMATION_KEYS_ORDER = (
    "Message",
    "MessageId",
    "SubscribeURL",
    "Timestamp",
    "Token",
    "TopicArn",
    "Type",
)


def is_strict_sns_url(url: str) -> bool:
    """Validate that ``url`` is a strict AWS SNS signing certificate URL on HTTPS/443."""
    if not url or not isinstance(url, str):
        return False
    if any(ch.isspace() for ch in url):
        return False
    try:
        parsed = urlparse(url)
    except Exception:
        return False

    if parsed.scheme != "https":
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    if parsed.port not in (None, 443):
        return False
    if not parsed.hostname or not _STRICT_SNS_HOST_RE.fullmatch(
        parsed.hostname.lower()
    ):
        return False
    if parsed.query or parsed.fragment:
        return False
    if (
        not parsed.path
        or not parsed.path.startswith("/")
        or not parsed.path.endswith(".pem")
    ):
        return False
    if ".." in parsed.path:
        return False
    return _STRICT_SNS_CERT_URL_RE.fullmatch(url) is not None


def fetch_signing_cert(cert_url: str, timeout: float = 5.0) -> x509.Certificate:
    """Download (with URL caching) and parse an AWS SNS X.509 signing certificate."""
    if not is_strict_sns_url(cert_url):
        raise ValueError("Untrusted SNS SigningCertURL")

    with _cert_cache_lock:
        cached = _cert_cache.get(cert_url)
    if cached is not None:
        return cached

    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        response = client.get(cert_url)
        response.raise_for_status()
        pem_bytes = response.content

    cert = x509.load_pem_x509_certificate(pem_bytes)
    now = datetime.now(UTC)
    if cert.not_valid_before_utc > now or cert.not_valid_after_utc < now:
        raise ValueError("SNS signing certificate is not currently valid")

    with _cert_cache_lock:
        if len(_cert_cache) >= _CERT_CACHE_MAX:
            oldest_key = next(iter(_cert_cache))
            _cert_cache.pop(oldest_key, None)
        _cert_cache[cert_url] = cert
    return cert


def _build_canonical_string(payload: dict) -> str | None:
    msg_type = payload.get("Type")
    if msg_type == "Notification":
        required = _NOTIFICATION_KEYS_REQUIRED
        order = _NOTIFICATION_KEYS_ORDER
    elif msg_type in ("SubscriptionConfirmation", "UnsubscribeConfirmation"):
        required = _CONFIRMATION_KEYS_ORDER
        order = _CONFIRMATION_KEYS_ORDER
    else:
        return None

    for key in required:
        if key not in payload or not isinstance(payload[key], str):
            return None

    parts = []
    for key in order:
        if key in payload:
            val = payload[key]
            if not isinstance(val, str):
                return None
            parts.append(f"{key}\n{val}\n")
    return "".join(parts)


def verify_sns_message(
    payload: dict,
    *,
    cert_fetcher: Callable[[str], x509.Certificate] | None = None,
) -> bool:
    """Cryptographically verify an AWS SNS HTTP/HTTPS notification payload.

    Supports ``SignatureVersion`` ``"1"`` (SHA1) and ``"2"`` (SHA256) for
    ``Notification``, ``SubscriptionConfirmation``, and ``UnsubscribeConfirmation``.
    Always fails closed and returns ``False`` on any validation or crypto error.
    """
    if not isinstance(payload, dict):
        return False

    cert_url = payload.get("SigningCertURL")
    if not isinstance(cert_url, str) or not is_strict_sns_url(cert_url):
        return False

    sig_version = str(payload.get("SignatureVersion", "")).strip()
    if sig_version == "1":
        hash_algo = hashes.SHA1()  # noqa: S303 - AWS SNS SignatureVersion 1 uses SHA1
    elif sig_version == "2":
        hash_algo = hashes.SHA256()
    else:
        return False

    sig_b64 = payload.get("Signature")
    if not isinstance(sig_b64, str) or not sig_b64.strip():
        return False

    canonical = _build_canonical_string(payload)
    if canonical is None:
        return False

    try:
        signature = base64.b64decode(sig_b64.strip(), validate=True)
    except Exception:
        return False

    fetcher = cert_fetcher or fetch_signing_cert
    try:
        cert = fetcher(cert_url)
        public_key = cert.public_key()
        public_key.verify(
            signature,
            canonical.encode("utf-8"),
            padding.PKCS1v15(),
            hash_algo,
        )
        return True
    except (InvalidSignature, ValueError, httpx.HTTPError) as exc:
        logger.warning("SNS signature verification failed: %s", type(exc).__name__)
        return False
    except Exception as exc:
        logger.warning("SNS signature verification error: %s", type(exc).__name__)
        return False
