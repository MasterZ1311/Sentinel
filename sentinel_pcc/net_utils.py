"""Shared network/URL normalization helpers for Sentinel-PCC adapters."""

from __future__ import annotations

from urllib.parse import urlsplit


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
