"""Declarative CI-certified Symptom EOP YAML loader & registry binder."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

from sentinel_pcc.contracts import SymptomEOP
from sentinel_pcc.extensions import ExtensionRegistry
from sentinel_pcc.taint import SignedInventoryRegistry

_SAFE_ID_RE = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}\Z")
_SAFE_SHA_RE = re.compile(r"\A(?:[a-fA-F0-9]{7,64}|[a-zA-Z0-9._-]{4,64})\Z")
_ALLOWED_ENVIRONMENTS = ("sandbox", "staging", "prod")
_INJECTION_MARKERS = (
    "ignore previous",
    "system:",
    "$(",
    "`",
    ";",
    "&&",
    "||",
    "kubectl ",
    "rm -rf",
    "/bin/",
)


def _validate_safe_string(value: str, field_name: str, pattern: re.Pattern[str]) -> None:
    if not isinstance(value, str) or not value.isascii() or "\n" in value or "\r" in value or "\x00" in value:
        raise ValueError(f"invalid_eop_{field_name}:non_ascii_or_control_chars")
    lowered = value.lower()
    if any(marker in lowered for marker in _INJECTION_MARKERS):
        raise ValueError(f"invalid_eop_{field_name}:injection_marker")
    if not pattern.fullmatch(value):
        raise ValueError(f"invalid_eop_{field_name}:pattern_mismatch")


def _validate_eop_entry(raw_item: Any) -> SymptomEOP:
    if not isinstance(raw_item, dict):
        raise ValueError("invalid_eop_entry:expected_mapping")
    eop = SymptomEOP.model_validate(raw_item)
    _validate_safe_string(eop.eop_id, "eop_id", _SAFE_ID_RE)
    _validate_safe_string(eop.ci_verified_sha, "ci_verified_sha", _SAFE_SHA_RE)
    if not eop.allowed_actions:
        raise ValueError(f"invalid_eop_{eop.eop_id}:empty_allowed_actions")
    if "\n" in eop.name or "\r" in eop.name or "\x00" in eop.name:
        raise ValueError(f"invalid_eop_{eop.eop_id}:control_chars_in_name")
    lowered_name = eop.name.lower()
    if any(marker in lowered_name for marker in _INJECTION_MARKERS):
        raise ValueError(f"invalid_eop_{eop.eop_id}:injection_marker_in_name")
    return eop


def load_eops_from_yaml(path: str | Path) -> list[SymptomEOP]:
    """Load and validate SymptomEOP definitions from a YAML file."""
    yaml_path = Path(path)
    if not yaml_path.is_file():
        raise FileNotFoundError(f"eop_yaml_not_found:{yaml_path}")

    raw = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
    if isinstance(raw, dict):
        items = raw.get("eops")
    elif isinstance(raw, list):
        items = raw
    else:
        raise ValueError("invalid_eop_yaml:expected_list_or_eops_mapping")

    if not isinstance(items, list) or not items:
        raise ValueError("invalid_eop_yaml:no_eops_defined")

    eops: list[SymptomEOP] = []
    seen_ids: set[str] = set()
    for item in items:
        eop = _validate_eop_entry(item)
        if eop.eop_id in seen_ids:
            raise ValueError(f"duplicate_eop_id:{eop.eop_id}")
        seen_ids.add(eop.eop_id)
        eops.append(eop)
    return eops


def register_eops_from_yaml(
    path: str | Path,
    registry: ExtensionRegistry,
    inventory: SignedInventoryRegistry,
    environment: str = "sandbox",
) -> list[SymptomEOP]:
    """Load YAML SymptomEOPs and register them in both ExtensionRegistry and SignedInventoryRegistry."""
    if environment not in _ALLOWED_ENVIRONMENTS:
        raise ValueError(f"invalid_environment:{environment}")
    eops = load_eops_from_yaml(path)
    for eop in eops:
        registry.register_eop(eop)
        inventory.register(eop.eop_id, "eop", [eop.ci_verified_sha], environment)
    return eops
