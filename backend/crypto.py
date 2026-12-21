"""Authenticated encryption helpers using HKDF-SHA256 + AES-256-GCM (v3 format).

Envelope format: ``v3.<base64-nonce>.<base64-ciphertext-with-tag>``.
Legacy CBC envelopes are intentionally never written by this module.
"""

from __future__ import annotations

import base64
import os
from typing import Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

V3_PREFIX = "v3"
_NONCE_LEN = 12
_KEY_LEN = 32
_MIN_KEY_MATERIAL_LEN = 16
_HKDF_SALT = b"tuff-hkdf-salt-v3"
_HKDF_INFO = b"tuff-secret-encryption-key-v3"


class CryptoError(Exception):
    """Raised when secret encryption or decryption fails."""


def _get_raw_key_material() -> Optional[str]:
    primary = os.getenv("TUFF_SECRET_ENCRYPTION_KEY", "").strip()
    if primary:
        return primary
    fallback = os.getenv("ENCRYPTION_KEY", "").strip()
    return fallback or None


def crypto_configured() -> bool:
    """Return True when usable encryption key material is configured."""
    raw = _get_raw_key_material()
    return bool(raw and len(raw) >= _MIN_KEY_MATERIAL_LEN)


def derive_key(key_material: Optional[str] = None) -> bytes:
    """Derive a 32-byte AES-256-GCM key via HKDF-SHA256."""
    raw = key_material if key_material is not None else _get_raw_key_material()
    if not raw or len(raw) < _MIN_KEY_MATERIAL_LEN:
        raise CryptoError(
            "Encryption key is missing or shorter than 16 characters. "
            "Set TUFF_SECRET_ENCRYPTION_KEY (or ENCRYPTION_KEY)."
        )
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=_KEY_LEN,
        salt=_HKDF_SALT,
        info=_HKDF_INFO,
    )
    return hkdf.derive(raw.encode("utf-8"))


def encrypt_secret(plaintext: str, *, key_material: Optional[str] = None) -> str:
    """Encrypt ``plaintext`` into ``v3.<b64nonce>.<b64ct>`` using AES-256-GCM."""
    if not isinstance(plaintext, str) or plaintext == "":
        raise CryptoError("Secret plaintext must be a non-empty string.")
    key = derive_key(key_material)
    nonce = os.urandom(_NONCE_LEN)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), None)
    nonce_b64 = base64.b64encode(nonce).decode("ascii")
    ct_b64 = base64.b64encode(ciphertext).decode("ascii")
    return f"{V3_PREFIX}.{nonce_b64}.{ct_b64}"


def decrypt_secret(value: str, *, key_material: Optional[str] = None) -> str:
    """Decrypt a ``v3.<b64nonce>.<b64ct>`` AES-256-GCM envelope."""
    if not isinstance(value, str) or not value:
        raise CryptoError("Encrypted secret value is empty.")
    parts = value.split(".")
    if len(parts) != 3 or parts[0] != V3_PREFIX:
        raise CryptoError("Encrypted secret does not use the supported v3 envelope.")
    try:
        nonce = base64.b64decode(parts[1], validate=True)
        ciphertext = base64.b64decode(parts[2], validate=True)
    except Exception as exc:
        raise CryptoError("Encrypted secret contains invalid base64.") from exc

    if len(nonce) != _NONCE_LEN or len(ciphertext) < 16:
        raise CryptoError("Encrypted secret has an invalid nonce or tag length.")

    key = derive_key(key_material)
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, None)
        return plaintext.decode("utf-8")
    except (InvalidTag, UnicodeDecodeError) as exc:
        raise CryptoError("Encrypted secret failed integrity verification.") from exc
