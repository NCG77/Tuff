"""SSRF-safe outbound webhook validation, masking, and pinned-IP HTTP posting."""

from __future__ import annotations

import ipaddress
import re
import socket
from urllib.parse import urlparse

import httpx

_RFC6598_CARRIER_GRADE_NAT = ipaddress.ip_network("100.64.0.0/10")

_SLACK_HOST = "hooks.slack.com"
_SLACK_PATH_RE = re.compile(r"^/services/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+$")
_DISCORD_HOSTS = frozenset({"discord.com", "discordapp.com"})
_DISCORD_PATH_RE = re.compile(r"^/api/webhooks/[0-9]+/[A-Za-z0-9_-]+$")


class EgressValidationError(ValueError):
    """Raised when an outbound webhook URL fails allowlist or DNS safety checks."""


def _is_public_routable_ip(ip_str: str) -> bool:
    """Return True only if ``ip_str`` is globally routable and outside RFC 6598."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped

    if not ip_obj.is_global:
        return False
    if (
        isinstance(ip_obj, ipaddress.IPv4Address)
        and ip_obj in _RFC6598_CARRIER_GRADE_NAT
    ):
        return False
    return True


def resolve_and_pin_host(host: str, port: int = 443) -> str:
    """Resolve ``host`` via DNS, verify all IPs are public, and return a pinned IP."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise EgressValidationError(f"DNS resolution failed for {host}") from exc

    if not infos:
        raise EgressValidationError(f"No IP addresses resolved for {host}")

    validated_ips = []
    for info in infos:
        ip_str = info[4][0]
        if not _is_public_routable_ip(ip_str):
            raise EgressValidationError(
                f"Resolved IP address is not permitted for outbound egress: {host}"
            )
        validated_ips.append(ip_str)

    # Prefer IPv4 when available for broad container/network compatibility.
    for ip_str in validated_ips:
        if ":" not in ip_str:
            return ip_str
    return validated_ips[0]


def _validate_url_syntax(channel_type: str, url: str) -> tuple[str, str]:
    """Validate URL scheme, host, port, userinfo, and path; return ``(host, path)``."""
    if not url or not isinstance(url, str):
        raise EgressValidationError("Webhook URL is required.")
    cleaned = url.strip()
    if any(ch.isspace() for ch in cleaned):
        raise EgressValidationError("Webhook URL must not contain whitespace.")

    parsed = urlparse(cleaned)
    if parsed.scheme != "https":
        raise EgressValidationError("Webhook URL must use https://.")
    if parsed.username is not None or parsed.password is not None:
        raise EgressValidationError("Webhook URL must not contain credentials.")
    if parsed.port not in (None, 443):
        raise EgressValidationError("Webhook URL must use port 443.")
    if parsed.query or parsed.fragment:
        raise EgressValidationError(
            "Webhook URL must not include query strings or fragments."
        )
    if not parsed.hostname:
        raise EgressValidationError("Webhook URL is missing a hostname.")

    host = parsed.hostname.lower()
    path = parsed.path or ""
    normalized_type = (channel_type or "").strip().lower()

    if normalized_type == "slack":
        if host != _SLACK_HOST or not _SLACK_PATH_RE.fullmatch(path):
            raise EgressValidationError(
                "Slack webhook URL must match https://hooks.slack.com/services/..."
            )
    elif normalized_type == "discord":
        if host not in _DISCORD_HOSTS or not _DISCORD_PATH_RE.fullmatch(path):
            raise EgressValidationError(
                "Discord webhook URL must match https://discord.com/api/webhooks/..."
            )
    else:
        raise EgressValidationError(f"Unsupported webhook channel type: {channel_type}")

    return host, path


def validate_notification_url(channel_type: str, url: str) -> str:
    """Validate a Slack/Discord webhook URL against strict allowlists and DNS checks."""
    host, _ = _validate_url_syntax(channel_type, url)
    resolve_and_pin_host(host, 443)
    return url.strip()


def _infer_channel_type(url: str) -> str:
    parsed = urlparse((url or "").strip())
    host = (parsed.hostname or "").lower()
    if host == _SLACK_HOST:
        return "slack"
    if host in _DISCORD_HOSTS:
        return "discord"
    raise EgressValidationError(
        f"Host is not in the outbound webhook allowlist: {host}"
    )


def mask_webhook_url(url: str) -> str:
    """Return a masked preview of a webhook URL safe for logs and UI responses."""
    if not url or not isinstance(url, str):
        return ""
    try:
        parsed = urlparse(url.strip())
    except Exception:
        return "***"
    if not parsed.scheme or not parsed.hostname:
        return "***"

    path_segments = [seg for seg in parsed.path.split("/") if seg]
    if not path_segments:
        return f"{parsed.scheme}://{parsed.hostname}/***"

    last = path_segments[-1]
    tail = last[-4:] if len(last) > 4 else ""
    if parsed.hostname.lower() == _SLACK_HOST and path_segments[0] == "services":
        prefix = "/services"
    elif parsed.hostname.lower() in _DISCORD_HOSTS and len(path_segments) >= 2:
        prefix = f"/{path_segments[0]}/{path_segments[1]}"
    else:
        prefix = f"/{path_segments[0]}"

    suffix = f"...{tail}" if tail else "***"
    return f"{parsed.scheme}://{parsed.hostname}{prefix}/{suffix}"


def mask_email(email: str) -> str:
    """Return a masked email address (e.g. ``a***@example.com``)."""
    if not email or not isinstance(email, str) or "@" not in email:
        return "***"
    local, domain = email.strip().split("@", 1)
    if not local or not domain:
        return "***"
    visible = local[0] if len(local) <= 2 else local[:2]
    return f"{visible}***@{domain}"


def safe_post_json(
    url: str,
    payload: dict,
    timeout: float = 10.0,
    *,
    channel_type: str | None = None,
) -> httpx.Response:
    """POST JSON to an allowlisted webhook using a DNS-pinned IP with TLS SNI."""
    resolved_type = channel_type or _infer_channel_type(url)
    host, path = _validate_url_syntax(resolved_type, url)
    pinned_ip = resolve_and_pin_host(host, 443)
    target_host = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
    pinned_url = f"https://{target_host}:443{path}"

    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        request = client.build_request(
            "POST",
            pinned_url,
            json=payload,
            headers={"Host": host, "Content-Type": "application/json"},
            extensions={"sni_hostname": host},
        )
        return client.send(request)
