"""Shared secret redaction utilities for logs, error messages, and AI payloads."""

from __future__ import annotations

import re

# AWS Access Key IDs (long-term AKIA and temporary STS ASIA).
_AWS_ACCESS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")

# 40-char AWS secret access keys when accompanied by a key/value context label.
_AWS_SECRET_KV_RE = re.compile(
    r"""(?i)((?:aws_)?secret(?:_access)?_key|secretaccesskey|aws_secret)"""
    r"""(\s*["']?\s*[:=]\s*["']?)([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])"""
)

# GitHub tokens (classic, OAuth, user-to-server, server-to-server, refresh, fine-grained).
_GITHUB_TOKEN_RE = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,255}|github_pat_[A-Za-z0-9_]{20,255})\b"
)

# Generic sk- API keys (OpenAI, Anthropic, Stripe, OpenRouter, etc.).
_SK_TOKEN_RE = re.compile(
    r"\bsk-(?:proj-|ant-|or-v1-|live-|test-)?[A-Za-z0-9_-]{16,}\b"
)

# Razorpay API key IDs (live & test).
_RAZORPAY_KEY_RE = re.compile(r"\brzp_(?:live|test)_[A-Za-z0-9]{10,}\b")

# PayPal access tokens (e.g. A21AA...) and key/value PayPal secrets/tokens.
_PAYPAL_ACCESS_TOKEN_RE = re.compile(r"\bA21AA[A-Za-z0-9_-]{20,}\b")
_PAYPAL_SECRET_KV_RE = re.compile(
    r"""(?i)(paypal_(?:client_)?secret|paypal_(?:access_)?token|paypal_webhook_id)"""
    r"""(\s*["']?\s*[:=]\s*["']?)([^\s"',;}\]]{8,})"""
)

# Slack & Discord incoming webhook URLs.
_SLACK_WEBHOOK_RE = re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/_-]+")
_DISCORD_WEBHOOK_RE = re.compile(
    r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+"
)

# Database connection URIs containing user:password credentials.
_DB_URI_RE = re.compile(
    r"(\b(?:postgres(?:ql)?(?:\+[a-z0-9_]+)?|mysql(?:\+[a-z0-9_]+)?|mongodb(?:\+srv)?|redis(?:s)?|amqp(?:s)?)://)"
    r"([^:@/\s]+:[^@/\s]+)(@)",
    re.IGNORECASE,
)

# Authorization header Bearer / Basic values.
_AUTH_HEADER_RE = re.compile(
    r"""(?i)(\bauthorization["']?\s*[:=]\s*["']?(?:bearer|basic)\s+)([^\s"',;}\]]+)"""
)

# Standalone Bearer tokens (outside explicit Authorization header labels).
_BEARER_TOKEN_RE = re.compile(r"""(?i)\b(bearer\s+)([A-Za-z0-9\-._~+/]{12,}={0,2})""")

# Standalone Basic auth blobs (must resemble base64 with mixed case/digits/symbols).
_BASIC_TOKEN_RE = re.compile(
    r"""\b([Bb]asic\s+)((?=[A-Za-z0-9+/=]*[A-Z0-9+/=])[A-Za-z0-9+/]{12,}={0,2})\b"""
)


def redact_secrets_in_text(text: str) -> str:
    """Redact known secret patterns, tokens, webhook URLs, DB URIs, and auth headers."""
    if not text or not isinstance(text, str):
        return text

    result = _SLACK_WEBHOOK_RE.sub("[REDACTED_SLACK_WEBHOOK]", text)
    result = _DISCORD_WEBHOOK_RE.sub("[REDACTED_DISCORD_WEBHOOK]", result)
    result = _DB_URI_RE.sub(r"\1***:***\3", result)
    result = _AUTH_HEADER_RE.sub(r"\1[REDACTED]", result)
    result = _BEARER_TOKEN_RE.sub(r"\1[REDACTED]", result)
    result = _BASIC_TOKEN_RE.sub(r"\1[REDACTED]", result)
    result = _AWS_SECRET_KV_RE.sub(r"\1\2[REDACTED_AWS_SECRET]", result)
    result = _PAYPAL_SECRET_KV_RE.sub(r"\1\2[REDACTED_PAYPAL_SECRET]", result)
    result = _AWS_ACCESS_KEY_RE.sub("[REDACTED_AWS_KEY]", result)
    result = _GITHUB_TOKEN_RE.sub("[REDACTED_GITHUB_TOKEN]", result)
    result = _SK_TOKEN_RE.sub("[REDACTED_API_KEY]", result)
    result = _RAZORPAY_KEY_RE.sub("[REDACTED_RAZORPAY_KEY]", result)
    result = _PAYPAL_ACCESS_TOKEN_RE.sub("[REDACTED_PAYPAL_TOKEN]", result)
    return result
