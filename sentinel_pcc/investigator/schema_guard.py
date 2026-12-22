"""Constrained-decoding JSON Schema builder and deterministic validator for CausalProofBundle."""

from __future__ import annotations

import json
import math
from typing import Any, Iterable

from pydantic import BaseModel, Field

from sentinel_pcc.contracts import ActionType, FaultDomain

_TOP_LEVEL_REQUIRED = (
    "incident_id",
    "fault_domain",
    "root_service_id",
    "symptom_service_id",
    "causal_path",
    "cited_span_ids",
    "cited_metric_keys",
    "summary",
    "intent",
)

_INTENT_REQUIRED = (
    "target_id",
    "eop_id",
    "action_type",
    "target_git_sha",
    "replica_delta",
    "shed_pct",
    "estimated_load_shift_pct",
    "pre_signed_rollback_token",
)


class SchemaValidationResult(BaseModel):
    """Deterministic validation result suitable for LLM feedback retry loops."""

    valid: bool
    violations: list[str] = Field(default_factory=list)


def _normalize_allowlist(values: Iterable[str], name: str) -> list[str]:
    normalized = sorted({str(v).strip() for v in values if str(v).strip()})
    if not normalized:
        raise ValueError(f"{name} must contain at least one non-empty entry")
    return normalized


def build_bundle_json_schema(
    allowed_eops: Iterable[str],
    allowed_services: Iterable[str],
    allowed_span_ids: Iterable[str],
) -> dict[str, Any]:
    """Emit a strict JSON Schema compatible with vLLM/OpenAI structured outputs."""
    eops = _normalize_allowlist(allowed_eops, "allowed_eops")
    services = _normalize_allowlist(allowed_services, "allowed_services")
    spans = _normalize_allowlist(allowed_span_ids, "allowed_span_ids")
    fault_domains = [d.value for d in FaultDomain]
    action_types = [a.value for a in ActionType]

    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "ConstrainedCausalProofBundle",
        "type": "object",
        "additionalProperties": False,
        "required": list(_TOP_LEVEL_REQUIRED),
        "properties": {
            "incident_id": {"type": "string", "minLength": 1},
            "fault_domain": {"type": "string", "enum": fault_domains},
            "root_service_id": {"type": "string", "enum": services},
            "symptom_service_id": {"type": "string", "enum": services},
            "causal_path": {
                "type": "array",
                "minItems": 1,
                "maxItems": 64,
                "items": {"type": "string", "enum": services},
            },
            "cited_span_ids": {
                "type": "array",
                "minItems": 1,
                "maxItems": 128,
                "items": {"type": "string", "enum": spans},
            },
            "cited_metric_keys": {
                "type": "array",
                "minItems": 1,
                "maxItems": 128,
                "items": {"type": "string", "minLength": 1},
            },
            "summary": {"type": "string", "maxLength": 1000},
            "intent": {
                "type": "object",
                "additionalProperties": False,
                "required": list(_INTENT_REQUIRED),
                "properties": {
                    "target_id": {"type": "string", "enum": services},
                    "eop_id": {"type": "string", "enum": eops},
                    "action_type": {"type": "string", "enum": action_types},
                    "target_git_sha": {"anyOf": [{"type": "string"}, {"type": "null"}]},
                    "replica_delta": {"type": "integer", "minimum": -4, "maximum": 10},
                    "shed_pct": {"type": "number", "minimum": 0.0, "maximum": 0.5},
                    "estimated_load_shift_pct": {"type": "number", "minimum": 0.0, "maximum": 1.0},
                    "pre_signed_rollback_token": {"type": "string", "minLength": 6},
                },
            },
        },
    }


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_finite_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(float(value))


def validate_constrained_bundle(
    payload: dict[str, Any] | str,
    allowed_eops: Iterable[str],
    allowed_services: Iterable[str],
    allowed_span_ids: Iterable[str],
) -> SchemaValidationResult:
    """Validate a candidate CausalProofBundle payload against strict allowlists.

    Returns deterministically sorted violation strings suitable for feedback retries.
    """
    eops = set(_normalize_allowlist(allowed_eops, "allowed_eops"))
    services = set(_normalize_allowlist(allowed_services, "allowed_services"))
    spans = set(_normalize_allowlist(allowed_span_ids, "allowed_span_ids"))
    fault_domains = {d.value for d in FaultDomain}
    action_types = {a.value for a in ActionType}

    if isinstance(payload, str):
        try:
            data = json.loads(payload)
        except json.JSONDecodeError as exc:
            return SchemaValidationResult(valid=False, violations=[f"invalid_json: {exc.msg}"])
    else:
        data = payload

    if not isinstance(data, dict):
        return SchemaValidationResult(valid=False, violations=["root: expected JSON object"])

    violations: list[str] = []

    req_top = set(_TOP_LEVEL_REQUIRED)
    for key in sorted(req_top - data.keys()):
        violations.append(f"missing_required: {key}")
    for key in sorted(data.keys() - req_top):
        violations.append(f"unexpected_property: {key}")

    incident_id = data.get("incident_id")
    if "incident_id" in data and (not isinstance(incident_id, str) or len(incident_id) < 1):
        violations.append("incident_id: must be a non-empty string")

    fault_domain = data.get("fault_domain")
    if "fault_domain" in data and fault_domain not in fault_domains:
        violations.append(f"fault_domain: '{fault_domain}' not in allowed enum")

    for field_name in ("root_service_id", "symptom_service_id"):
        if field_name in data and data.get(field_name) not in services:
            violations.append(f"{field_name}: '{data.get(field_name)}' not in allowed_services")

    causal_path = data.get("causal_path")
    if "causal_path" in data:
        if not isinstance(causal_path, list) or not (1 <= len(causal_path) <= 64):
            violations.append("causal_path: must be a list of length 1..64")
        else:
            for idx, item in enumerate(causal_path):
                if not isinstance(item, str) or item not in services:
                    violations.append(f"causal_path[{idx}]: '{item}' not in allowed_services")

    cited_span_ids = data.get("cited_span_ids")
    if "cited_span_ids" in data:
        if not isinstance(cited_span_ids, list) or not (1 <= len(cited_span_ids) <= 128):
            violations.append("cited_span_ids: must be a list of length 1..128")
        else:
            for idx, item in enumerate(cited_span_ids):
                if not isinstance(item, str) or item not in spans:
                    violations.append(f"cited_span_ids[{idx}]: '{item}' not in allowed_span_ids")

    cited_metric_keys = data.get("cited_metric_keys")
    if "cited_metric_keys" in data:
        if not isinstance(cited_metric_keys, list) or not (1 <= len(cited_metric_keys) <= 128):
            violations.append("cited_metric_keys: must be a list of length 1..128")
        else:
            for idx, item in enumerate(cited_metric_keys):
                if not isinstance(item, str) or len(item) < 1:
                    violations.append(f"cited_metric_keys[{idx}]: must be a non-empty string")

    summary = data.get("summary")
    if "summary" in data and (not isinstance(summary, str) or len(summary) > 1000):
        violations.append("summary: must be a string with length <= 1000")

    intent = data.get("intent")
    if "intent" in data:
        if not isinstance(intent, dict):
            violations.append("intent: expected JSON object")
        else:
            req_intent = set(_INTENT_REQUIRED)
            for key in sorted(req_intent - intent.keys()):
                violations.append(f"intent.missing_required: {key}")
            for key in sorted(intent.keys() - req_intent):
                violations.append(f"intent.unexpected_property: {key}")

            if "target_id" in intent and intent.get("target_id") not in services:
                violations.append(f"intent.target_id: '{intent.get('target_id')}' not in allowed_services")
            if "eop_id" in intent and intent.get("eop_id") not in eops:
                violations.append(f"intent.eop_id: '{intent.get('eop_id')}' not in allowed_eops")
            if "action_type" in intent and intent.get("action_type") not in action_types:
                violations.append(f"intent.action_type: '{intent.get('action_type')}' not in allowed enum")

            sha = intent.get("target_git_sha")
            if "target_git_sha" in intent and sha is not None and not isinstance(sha, str):
                violations.append("intent.target_git_sha: must be string or null")

            rd = intent.get("replica_delta")
            if "replica_delta" in intent and (not _is_int(rd) or not (-4 <= rd <= 10)):
                violations.append("intent.replica_delta: must be an integer in [-4, 10]")

            sp = intent.get("shed_pct")
            if "shed_pct" in intent and (not _is_finite_number(sp) or not (0.0 <= float(sp) <= 0.5)):
                violations.append("intent.shed_pct: must be a finite number in [0.0, 0.5]")

            ls = intent.get("estimated_load_shift_pct")
            if "estimated_load_shift_pct" in intent and (
                not _is_finite_number(ls) or not (0.0 <= float(ls) <= 1.0)
            ):
                violations.append("intent.estimated_load_shift_pct: must be a finite number in [0.0, 1.0]")

            tok = intent.get("pre_signed_rollback_token")
            if "pre_signed_rollback_token" in intent and (not isinstance(tok, str) or len(tok) < 6):
                violations.append("intent.pre_signed_rollback_token: must be a string with length >= 6")

    violations.sort()
    return SchemaValidationResult(valid=len(violations) == 0, violations=violations)
