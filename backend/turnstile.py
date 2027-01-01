"""Cloudflare Turnstile server-side verification helper."""

from __future__ import annotations

import logging
import os

import httpx

logger = logging.getLogger(__name__)

TURNSTILE_SITEVERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
TURNSTILE_TIMEOUT_SECONDS = 5.0
_MAX_TOKEN_LENGTH = 4096


def _secret_key() -> str:
    return os.getenv("TURNSTILE_SECRET_KEY", "").strip()


def _is_non_prod() -> bool:
    env = os.getenv("ENVIRONMENT", "development").strip().lower()
    return env in {"development", "test"}


def turnstile_configured() -> bool:
    """Return True when TURNSTILE_SECRET_KEY is configured."""
    return bool(_secret_key())


def verify_turnstile_token(token: str, remote_ip: str | None = None) -> bool:
    """Verify a Cloudflare Turnstile token against siteverify.

    - Returns ``True`` without a network call only when unconfigured outside
      production (``ENVIRONMENT`` in ``{"development", "test"}``).
    - Fails closed (``False``) when unconfigured in production, when the token
      is blank/oversized, or when siteverify returns an error or non-200 status.
    """
    secret = _secret_key()
    if not secret:
        if _is_non_prod():
            return True
        logger.error(
            "TURNSTILE_SECRET_KEY is not configured in production; failing closed."
        )
        return False

    cleaned_token = (token or "").strip()
    if not cleaned_token or len(cleaned_token) > _MAX_TOKEN_LENGTH:
        return False

    form_data: dict[str, str] = {
        "secret": secret,
        "response": cleaned_token,
    }
    if remote_ip and remote_ip.strip():
        form_data["remoteip"] = remote_ip.strip()

    try:
        with httpx.Client(
            timeout=TURNSTILE_TIMEOUT_SECONDS,
            follow_redirects=False,
        ) as client:
            response = client.post(TURNSTILE_SITEVERIFY_URL, data=form_data)
    except httpx.HTTPError:
        logger.warning("Turnstile siteverify request failed; denying token.")
        return False

    if response.status_code != 200:
        logger.warning(
            "Turnstile siteverify returned HTTP %d; denying token.",
            response.status_code,
        )
        return False

    try:
        payload = response.json()
    except ValueError:
        logger.warning("Turnstile siteverify returned invalid JSON; denying token.")
        return False

    return bool(isinstance(payload, dict) and payload.get("success") is True)
