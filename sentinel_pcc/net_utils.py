"""Shared network/URL normalization and SSRF validation helpers for Sentinel-PCC adapters."""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit

_METADATA_HOSTS = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "metadata.google.internal",
        "metadata.goog",
        "fd00:ec2::254",
        "instance-data",
    }
)


def is_blocked_ip(ip_str: str, *, block_private: bool = True) -> bool:
    """Return True if an IP belongs to IMDS link-local, unspecified, multicast, or blocked private ranges."""
    cleaned = ip_str.strip().strip("[]").split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return True
    if addr.is_link_local or addr.is_multicast or addr.is_unspecified or addr.is_reserved:
        return True
    if block_private and (addr.is_private or addr.is_loopback):
        return True
    return False


def _host_in_allowlist(hostname: str, allowed_hosts: tuple[str, ...] | set[str] | list[str]) -> bool:
    host = hostname.lower().rstrip(".")
    for raw_entry in allowed_hosts:
        allowed = raw_entry.strip().lower().rstrip(".")
        if not allowed:
            continue
        if allowed.startswith("."):
            if host == allowed.lstrip(".") or host.endswith(allowed):
                return True
        elif host == allowed:
            return True
    return False


def validate_webhook_url(
    raw_url: str | None,
    *,
    require_https: bool = False,
    allowed_hosts: tuple[str, ...] | set[str] | list[str] | None = None,
    block_private_ips: bool = True,
    resolve_dns: bool = False,
) -> str:
    """Validate an outbound webhook URL against SSRF, scheme downgrade, and IMDS targets."""
    normalized = normalize_target_base_url(raw_url)
    if not normalized:
        raise ValueError("webhook_ssrf_blocked:empty_or_invalid_url")

    parsed = urlsplit(normalized)
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("webhook_ssrf_blocked:embedded_userinfo_forbidden")

    scheme = parsed.scheme.lower()
    if require_https and scheme != "https":
        raise ValueError(f"webhook_ssrf_blocked:https_required:{scheme}")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise ValueError("webhook_ssrf_blocked:missing_hostname")

    if hostname in _METADATA_HOSTS:
        raise ValueError(f"webhook_ssrf_blocked:metadata_host_forbidden:{hostname}")

    explicit_allowlist = [h.strip() for h in (allowed_hosts or ()) if h and h.strip()]
    if explicit_allowlist and not _host_in_allowlist(hostname, explicit_allowlist):
        raise ValueError(f"webhook_ssrf_blocked:host_not_in_allowlist:{hostname}")

    is_explicit_allowed = bool(explicit_allowlist) and _host_in_allowlist(hostname, explicit_allowlist)
    effective_block_private = block_private_ips and not is_explicit_allowed

    try:
        ipaddress.ip_address(hostname)
        is_ip_literal = True
    except ValueError:
        is_ip_literal = False

    if is_ip_literal:
        if is_blocked_ip(hostname, block_private=effective_block_private):
            raise ValueError(f"webhook_ssrf_blocked:forbidden_ip:{hostname}")
    elif effective_block_private and hostname in ("localhost", "localhost.localdomain"):
        raise ValueError(f"webhook_ssrf_blocked:forbidden_loopback_host:{hostname}")
    elif resolve_dns:
        port = parsed.port or (443 if scheme == "https" else 80)
        try:
            infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise ValueError(f"webhook_ssrf_blocked:dns_resolution_failed:{hostname}") from exc
        if not infos:
            raise ValueError(f"webhook_ssrf_blocked:dns_empty:{hostname}")
        for info in infos:
            resolved_ip = str(info[4][0])
            if is_blocked_ip(resolved_ip, block_private=effective_block_private):
                raise ValueError(f"webhook_ssrf_blocked:dns_resolved_forbidden_ip:{hostname}->{resolved_ip}")

    return normalized


def normalize_target_base_url(
    raw_url: str | None,
    *,
    default: str | None = None,
) -> str | None:
    """Normalize target sandbox base URL, adding ``http://`` when given ``host:port``.

    Render Blueprint ``fromService: { type: pserv, property: hostport }`` injects
    ``host:port`` without a scheme. This ensures ``httpx.Client(base_url=...)``
    receives a valid ``http://`` or ``https://`` URL while rejecting malformed
    or non-HTTP schemes.
    """
    raw = raw_url or ""
    if any(ch in raw for ch in ("\r", "\n", "\x00")):
        raise ValueError("invalid_target_base_url:control_chars")

    candidate = raw.strip()
    if not candidate:
        if default is None:
            return None
        candidate = default.strip()
        if not candidate:
            return None

    if "://" in candidate:
        parsed = urlsplit(candidate)
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"invalid_target_base_url:unsupported_scheme_or_host:{candidate}")
        normalized = candidate.rstrip("/")
        return normalized

    candidate_with_scheme = f"http://{candidate.lstrip('/')}"
    parsed = urlsplit(candidate_with_scheme)
    if not parsed.netloc:
        raise ValueError(f"invalid_target_base_url:missing_host:{candidate}")
    return candidate_with_scheme.rstrip("/")
