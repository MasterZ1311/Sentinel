"""Boundary PII and secret scrubber for outbound GenAI telemetry prompts."""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from dataclasses import dataclass, field

# Order matters: JWTs, Bearer tokens, PEM keys, and URL userinfo run before generic KV/IPv4/CC patterns.
_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_URL_USERINFO_RE = re.compile(r"(https?://)[^\s/@:]+:[^\s/@]+@")
_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]{2,})?\b"
)
_BEARER_RE = re.compile(
    r"(?i)\b(?:Bearer|Basic|Token)\s+(?!\[REDACTED)[A-Za-z0-9\-._~+/]+=*"
)
_QUOTED_SECRET_KV_RE = re.compile(
    r"""(?i)(["']?\b(?:secret|api_key|apikey|access_token|password|client_secret|auth_token|private_key)\b["']?\s*[:=]\s*["'])(?!\[REDACTED)([^"'\r\n]{4,})(["'])"""
)
_SECRET_KV_RE = re.compile(
    r"""(?i)\b(?:secret|api_key|apikey|access_token|password|client_secret|auth_token|private_key)\s*[=:]\s*(?!\[REDACTED)(?!["'])[^\s,;\"'{}]{6,}"""
)
_API_KEY_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "api_key_sk",
        re.compile(r"\bsk(?:-[A-Za-z0-9_-]{8,}|_(?:live|test)_[A-Za-z0-9]{8,})\b"),
        "[REDACTED_API_KEY]",
    ),
    (
        "api_key_aiza",
        re.compile(r"\bAIza[0-9A-Za-z_-]{8,}\b"),
        "[REDACTED_API_KEY]",
    ),
    (
        "api_key_github",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{8,}\b|\bgithub_pat_[A-Za-z0-9_]{12,}\b"),
        "[REDACTED_API_KEY]",
    ),
    (
        "api_key_aws",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{8,}\b"),
        "[REDACTED_API_KEY]",
    ),
    (
        "api_key_slack",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
        "[REDACTED_API_KEY]",
    ),
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_IPV4_RE = re.compile(
    r"(?<!\d)(?<!\d\.)(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!\.\d)(?!\d)"
)
_IPV6_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9:])(?:"
    r"(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?:\.\d{1,3}){0,3}"
    r")(?![A-Za-z0-9:])"
)
_CREDIT_CARD_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?<!\d\.)(?:"
    r"\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{1,7}"
    r"|\d{4}[ -]\d{6}[ -]\d{5}"
    r"|2(?:22[1-9]|2[3-9]\d|[3-6]\d{2}|7[01]\d|720)\d{12}"
    r"|(?:3\d|4\d|5[1-5]|6(?:011|5))\d{11,17}"
    r")(?!\.\d)(?![A-Za-z0-9_-])"
)


_URL_QUERY_RE = re.compile(r"(https?://[^\s?#]+)\?[^\s#]+")
_HIGH_ENTROPY_TOKEN_RE = re.compile(r"\b[A-Za-z0-9][A-Za-z0-9_+=/\-]{19,128}\b")


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_high_entropy_custom_secret(token: str) -> bool:
    if len(token) < 20 or token.startswith("[REDACTED"):
        return False
    # Exempt pure lowercase/uppercase hex SHAs (40/64 hex chars), dotted metrics, and ISO timestamps.
    if re.fullmatch(r"[0-9a-fA-F]{20,128}", token):
        return False
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?", token):
        return False
    has_lower = any("a" <= ch <= "z" for ch in token)
    has_upper = any("A" <= ch <= "Z" for ch in token)
    has_digit = any("0" <= ch <= "9" for ch in token)
    has_symbol = any(ch in "_+=-/" for ch in token)
    # Require mixed-case + digit/symbol classes so operational hostnames/span IDs are never touched.
    if not (has_lower and has_upper and (has_digit or has_symbol)):
        return False
    return _shannon_entropy(token) >= 3.8


@dataclass(frozen=True)
class ScrubResult:
    """Deterministic scrubbing outcome retaining count and category metadata."""

    scrubbed_text: str
    redaction_count: int = 0
    redacted_categories: dict[str, int] = field(default_factory=dict)


def scrub_text(text: str) -> ScrubResult:
    """Redact PII and secrets from text while preserving opaque operational identifiers.

    Strips emails, Bearer/JWT tokens (``eyJ...``), API keys (``sk-...``, ``AIza...``,
    ``ghp_...``, ``AKIA...``), customer IPv4 addresses, and credit-card numbers while
    preserving ``service_id``, ``span_id``, ``metric_key``, and ``git_sha`` values.
    """
    if not text:
        return ScrubResult(scrubbed_text=text, redaction_count=0, redacted_categories={})

    current = text
    total = 0
    categories: dict[str, int] = {}

    def _apply(category: str, pattern: re.Pattern[str], replacement: str) -> None:
        nonlocal current, total
        current, count = pattern.subn(replacement, current)
        if count > 0:
            total += count
            categories[category] = categories.get(category, 0) + count

    _apply("pem_private_key", _PEM_PRIVATE_KEY_RE, "[REDACTED_PRIVATE_KEY]")
    _apply("jwt", _JWT_RE, "[REDACTED_JWT]")
    _apply("bearer_token", _BEARER_RE, "Bearer [REDACTED_TOKEN]")
    _apply("url_userinfo", _URL_USERINFO_RE, r"\1[REDACTED_USERINFO]@")
    _apply("url_query", _URL_QUERY_RE, r"\1?[REDACTED_QUERY]")
    _apply("secret_kv_quoted", _QUOTED_SECRET_KV_RE, r"\1[REDACTED_SECRET]\3")
    _apply("secret_kv", _SECRET_KV_RE, "[REDACTED_SECRET]")
    for cat, pattern, repl in _API_KEY_PATTERNS:
        _apply(cat, pattern, repl)
    _apply("email", _EMAIL_RE, "[REDACTED_EMAIL]")

    def _replace_ipv6(match: re.Match[str]) -> str:
        nonlocal total
        token = match.group(0)
        try:
            ipaddress.IPv6Address(token)
        except ValueError:
            return token
        total += 1
        categories["ipv6"] = categories.get("ipv6", 0) + 1
        return "[REDACTED_IP]"

    current = _IPV6_CANDIDATE_RE.sub(_replace_ipv6, current)
    _apply("ipv4", _IPV4_RE, "[REDACTED_IP]")
    _apply("credit_card", _CREDIT_CARD_RE, "[REDACTED_CC]")

    def _replace_high_entropy(match: re.Match[str]) -> str:
        nonlocal total
        token = match.group(0)
        eq_idx = token.find("=")
        if eq_idx != -1 and token[eq_idx:].strip("=") != "":
            lhs, rhs = token[:eq_idx], token[eq_idx + 1 :]
            if not _is_high_entropy_custom_secret(rhs):
                return token
            total += 1
            categories["high_entropy_secret"] = categories.get("high_entropy_secret", 0) + 1
            return f"{lhs}=[REDACTED_HIGH_ENTROPY]"
        if not _is_high_entropy_custom_secret(token):
            return token
        total += 1
        categories["high_entropy_secret"] = categories.get("high_entropy_secret", 0) + 1
        return "[REDACTED_HIGH_ENTROPY]"

    current = _HIGH_ENTROPY_TOKEN_RE.sub(_replace_high_entropy, current)

    return ScrubResult(
        scrubbed_text=current,
        redaction_count=total,
        redacted_categories=categories,
    )


def scrub_alerts(alerts: list[str]) -> tuple[list[str], int]:
    """Scrub a list of alert/log strings before outbound GenAI calls."""
    scrubbed: list[str] = []
    total_redactions = 0
    for alert in alerts:
        res = scrub_text(alert)
        scrubbed.append(res.scrubbed_text)
        total_redactions += res.redaction_count
    return scrubbed, total_redactions
