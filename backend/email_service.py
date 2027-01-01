"""Thin Resend API client for transactional alerts and scheduled scan digests."""

from __future__ import annotations

import logging
import os

import httpx

from egress import mask_email
from redaction import redact_secrets_in_text

logger = logging.getLogger(__name__)

_RESEND_URL = "https://api.resend.com/emails"


def _clean_env(name: str) -> str:
    value = os.getenv(name, "").strip()
    lowered = value.lower()
    if not value or "your_" in lowered or lowered.endswith("_here"):
        return ""
    return value


def email_configured() -> bool:
    """Return True when Resend API key and sender address are configured."""
    return bool(_clean_env("RESEND_API_KEY") and _clean_env("RESEND_FROM_EMAIL"))


def send_email(
    to_email: str,
    subject: str,
    html_body: str,
    text_body: str = "",
    *,
    timeout: float = 10.0,
) -> dict[str, object]:
    """Send an email via Resend. Gracefully skips when unconfigured or rate-limited."""
    api_key = _clean_env("RESEND_API_KEY")
    from_email = _clean_env("RESEND_FROM_EMAIL")
    if not api_key or not from_email:
        logger.debug(
            "Email skipped because RESEND_API_KEY or RESEND_FROM_EMAIL is not configured."
        )
        return {"sent": False, "skipped": True, "reason": "email_not_configured"}

    if (
        not to_email
        or "@" not in to_email
        or any(ch in to_email for ch in ("\r", "\n"))
    ):
        logger.warning("Email skipped due to invalid recipient address.")
        return {"sent": False, "skipped": True, "reason": "invalid_recipient"}

    safe_subject = str(subject or "").replace("\r", " ").replace("\n", " ").strip()
    payload: dict[str, object] = {
        "from": from_email,
        "to": [to_email.strip()],
        "subject": safe_subject,
        "html": html_body or "",
    }
    if text_body:
        payload["text"] = text_body

    masked_to = mask_email(to_email)
    try:
        with httpx.Client(timeout=timeout, follow_redirects=False) as client:
            response = client.post(
                _RESEND_URL,
                json=payload,
                headers={
                    "Authorization": f"Bearer {api_key}",
                    "Content-Type": "application/json",
                },
            )
    except httpx.HTTPError as exc:
        logger.warning(
            "Resend email request failed for %s: %s",
            masked_to,
            redact_secrets_in_text(str(exc)),
        )
        return {"sent": False, "skipped": False, "reason": "network_error"}

    if response.status_code == 429:
        logger.warning(
            "Resend rate limit (429) hit while sending email to %s; skipping.",
            masked_to,
        )
        return {
            "sent": False,
            "skipped": True,
            "reason": "rate_limited",
            "status_code": 429,
        }

    if response.status_code >= 400 or 300 <= response.status_code < 400:
        logger.warning(
            "Resend returned HTTP %d while sending email to %s.",
            response.status_code,
            masked_to,
        )
        return {
            "sent": False,
            "skipped": False,
            "reason": "upstream_error",
            "status_code": response.status_code,
        }

    email_id = None
    try:
        body = response.json()
        if isinstance(body, dict):
            email_id = body.get("id")
    except ValueError:
        pass

    return {"sent": True, "id": email_id, "status_code": response.status_code}
