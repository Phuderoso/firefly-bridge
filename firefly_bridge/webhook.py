"""SSRF checks for per-participant wake webhook URLs.

Used by the CLI when registering a webhook. The Worker applies the same rules.
Never logs the URL or the optional bearer secret.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

MAX_URL = 500
_NUMERIC_HOST = re.compile(r"^(?:0x[0-9a-f]+|\d+)$", re.IGNORECASE)


class WebhookUrlError(ValueError):
    """The webhook URL is not allowed."""


def _host_blocked(host: str, *, allow_loopback: bool) -> str | None:
    h = host.rstrip(".").lower()
    if not h:
        return "url host is empty"
    if h in {"localhost", "localhost.localdomain"} or h.endswith(".localhost"):
        return None if allow_loopback else "loopback hosts are not allowed"
    if h in {"metadata", "metadata.google.internal"} or h.endswith(".internal"):
        return "metadata hosts are not allowed"
    if _NUMERIC_HOST.match(h):
        return "numeric hosts are not allowed"
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        if ":" in h:
            return "invalid IPv6 host"
        return None
    if allow_loopback and ip.is_loopback:
        return None
    if not ip.is_global:
        return "private, loopback, link-local or metadata addresses are not allowed"
    if str(ip) in {"169.254.169.254", "fd00:ec2::254"}:
        return "private, loopback, link-local or metadata addresses are not allowed"
    return None


def validate_webhook_url(url: str, *, allow_loopback: bool = False) -> str:
    """Return a normalized URL or raise WebhookUrlError."""
    if not isinstance(url, str):
        raise WebhookUrlError("url must be a string")
    value = url.strip()
    if not value or len(value) > MAX_URL:
        raise WebhookUrlError("url must be 1-500 characters")
    parsed = urlparse(value)
    if parsed.username or parsed.password:
        raise WebhookUrlError("url must not carry credentials")
    host = parsed.hostname or ""
    blocked = _host_blocked(host, allow_loopback=allow_loopback)
    if blocked:
        raise WebhookUrlError(blocked)
    loop_host = host.lower() in {"localhost", "127.0.0.1", "::1"} or (
        host.replace(".", "").isdigit() and host.startswith("127.")
    )
    if parsed.scheme == "https":
        return value
    if parsed.scheme == "http" and allow_loopback and loop_host:
        return value
    raise WebhookUrlError("url must use https://")


def validate_webhook_secret(secret: str | None) -> str | None:
    if secret is None:
        return None
    if not isinstance(secret, str):
        raise WebhookUrlError("secret must be a string")
    value = secret.strip()
    if not value:
        return None
    if not (8 <= len(value) <= 256):
        raise WebhookUrlError("secret must be 8-256 characters")
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise WebhookUrlError("secret must not contain control characters")
    return value
