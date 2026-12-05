"""EU DORA Art. 19 & RTS (EU) 2024/1774 Art. 17 post-verdict compliance EvalHook."""

from __future__ import annotations

import copy
import json
import re
import threading
from collections import OrderedDict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from sentinel_pcc.contracts import (
    CausalProofBundle,
    VerdictStatus,
    VerificationVerdict,
)

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_BEARER_JWT_RE = re.compile(r"(?:Bearer\s+)?eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
_API_KEY_RE = re.compile(r"\b(?:sk-[A-Za-z0-9_-]{12,}|AIza[0-9A-Za-z_-]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_SAFE_FILENAME_RE = re.compile(r"[^a-zA-Z0-9._-]+")


def _scrub_summary(text: str) -> str:
    from sentinel_pcc.investigator.scrubber import scrub_text

    cleaned = scrub_text(text).scrubbed_text.replace("[REDACTED_API_KEY]", "[REDACTED_KEY]")
    cleaned = _BEARER_JWT_RE.sub("[REDACTED_TOKEN]", cleaned)
    cleaned = _API_KEY_RE.sub("[REDACTED_KEY]", cleaned)
    cleaned = _EMAIL_RE.sub("[REDACTED_EMAIL]", cleaned)
    cleaned = _IPV4_RE.sub("[REDACTED_IP]", cleaned)
    return cleaned


def _remediation_state(verdict: VerificationVerdict) -> str:
    if verdict.approved_to_execute and verdict.status == VerdictStatus.APPROVED_AUTO:
        return "authorized_auto_execution"
    if verdict.requires_hitl and verdict.status != VerdictStatus.REJECTED_TAINT:
        return "awaiting_hitl_approval"
    return "blocked_by_tvk"


def _severity_label(verdict: VerificationVerdict) -> str:
    if verdict.status in (VerdictStatus.REJECTED_TAINT, VerdictStatus.REJECTED_LATCHED):
        return "critical"
    if verdict.status in (VerdictStatus.REJECTED_N1, VerdictStatus.AWAITING_HITL):
        return "major"
    return "significant"


class DoraComplianceHook:
    """EvalHook exporting EU DORA Art. 19 incident timelines & RTS 2024/1774 Art. 17 metadata."""

    def __init__(
        self,
        output_dir: str | Path | None = None,
        requestor_role: str = "untrusted_genai_investigator",
        verifier_role: str = "zero_llm_tvk_airlock",
        actuator_role: str = "sandbox_recovery_actuator",
        max_reports: int = 1024,
    ) -> None:
        self._output_dir = Path(output_dir).resolve() if output_dir is not None else None
        self._max_reports = max(16, int(max_reports))
        self._requestor_role = requestor_role
        self._verifier_role = verifier_role
        self._actuator_role = actuator_role
        self._lock = threading.RLock()
        self._reports: OrderedDict[str, dict[str, Any]] = OrderedDict()
        if self._output_dir is not None:
            self._output_dir.mkdir(parents=True, exist_ok=True)
            files = sorted(self._output_dir.glob("*.json"), key=lambda p: p.stat().st_mtime)
            for file_path in files[-self._max_reports :]:
                try:
                    loaded = json.loads(file_path.read_text(encoding="utf-8"))
                    inc_id = loaded.get("incident_id")
                    if isinstance(loaded, dict) and isinstance(inc_id, str):
                        self._reports[inc_id] = loaded
                except Exception:
                    continue

    def _persist_report(self, incident_id: str, record: dict[str, Any]) -> None:
        if self._output_dir is None:
            return
        safe_stem = _SAFE_FILENAME_RE.sub("_", incident_id).strip("._-") or "incident"
        target = (self._output_dir / f"{safe_stem[:64]}.json").resolve()
        if target.parent != self._output_dir:
            raise ValueError("unsafe_report_output_path")
        target.write_text(json.dumps(record, indent=2, sort_keys=True), encoding="utf-8")

    def on_verdict(self, verdict: VerificationVerdict, bundle: CausalProofBundle) -> None:
        """Record structured DORA Art. 19 & RTS 2024/1774 Art. 17 compliance report on verdict."""
        now = datetime.now(timezone.utc)
        record: dict[str, Any] = {
            "incident_id": bundle.incident_id,
            "verdict_id": verdict.verdict_id,
            "generated_at": now.isoformat(),
            "framework": "EU DORA Regulation (EU) 2022/2554 Art. 19 & RTS (EU) 2024/1774 Art. 17",
            "verdict_status": verdict.status.value,
            "approved_to_execute": verdict.approved_to_execute,
            "requires_hitl": verdict.requires_hitl,
            "ledger_entry_hmac": verdict.ledger_entry_hmac,
            "eval_scorecard": verdict.eval_scorecard.model_dump(mode="json"),
            "segregation_of_duties": {
                "regulation": "RTS (EU) 2024/1774 Art. 17",
                "functional_independence_enforced": (
                    not (verdict.approved_to_execute and verdict.requires_hitl)
                    and (
                        not verdict.approved_to_execute
                        or (
                            verdict.eval_scorecard.taint_integrity_pass
                            and verdict.eval_scorecard.causal_path_valid
                            and verdict.eval_scorecard.citation_grounding_score >= 1.0
                            and verdict.eval_scorecard.n1_safety_pass
                            and not verdict.latch_status.tripped
                        )
                    )
                ),
                "requestor": {
                    "role": self._requestor_role,
                    "ai_model": bundle.ai_model,
                    "retry_count": bundle.retry_count,
                    "has_actuation_credentials": False,
                },
                "verifier": {
                    "role": self._verifier_role,
                    "deterministic_zero_llm": True,
                    "verified_latency_ms": verdict.verified_latency_ms,
                },
                "actuator": {
                    "role": self._actuator_role,
                    "pre_certified_eop_id": bundle.intent.eop_id,
                    "action_type": bundle.intent.action_type.value,
                    "target_id": bundle.intent.target_id,
                    "pre_signed_rollback_token": bundle.intent.pre_signed_rollback_token,
                },
                "hitl_gate_active": verdict.requires_hitl,
                "taint_integrity_pass": verdict.eval_scorecard.taint_integrity_pass,
                "n1_safety_pass": verdict.eval_scorecard.n1_safety_pass,
            },
            "dora_art19": {
                "classification_4h": {
                    "deadline_hours": 4,
                    "due_at": (now + timedelta(hours=4)).isoformat(),
                    "severity": _severity_label(verdict),
                    "fault_domain": bundle.fault_domain.value,
                    "root_service_id": bundle.root_service_id,
                    "symptom_service_id": bundle.symptom_service_id,
                    "major_incident_criteria_evaluated": True,
                },
                "initial_24h": {
                    "deadline_hours": 24,
                    "due_at": (now + timedelta(hours=24)).isoformat(),
                    "affected_services": list(bundle.causal_path),
                    "proposed_action": bundle.intent.action_type.value,
                    "eop_id": bundle.intent.eop_id,
                    "tvk_decision": verdict.status.value,
                    "proof_card_3line": [_scrub_summary(line) for line in verdict.proof_card_3line],
                },
                "intermediate_72h": {
                    "deadline_hours": 72,
                    "due_at": (now + timedelta(hours=72)).isoformat(),
                    "remediation_state": _remediation_state(verdict),
                    "n1_capacity_result": verdict.n1_result.model_dump(mode="json"),
                    "latch_status": verdict.latch_status.model_dump(mode="json"),
                    "reasons": [_scrub_summary(reason) for reason in verdict.reasons],
                },
                "final_1m": {
                    "deadline_days": 30,
                    "due_at": (now + timedelta(days=30)).isoformat(),
                    "root_cause_summary": _scrub_summary(bundle.summary),
                    "cited_span_ids": list(bundle.cited_span_ids),
                    "cited_metric_keys": list(bundle.cited_metric_keys),
                    "recovery_verification": None,
                },
            },
        }

        with self._lock:
            self._reports[bundle.incident_id] = record
            self._reports.move_to_end(bundle.incident_id)
            while len(self._reports) > self._max_reports:
                self._reports.popitem(last=False)
            self._persist_report(bundle.incident_id, record)

    def record_recovery_outcome(self, incident_id: str, hold_result: Any) -> dict[str, Any] | None:
        """Attach post-remediation hold-window outcome to an existing incident's DORA report."""
        payload = hold_result.model_dump(mode="json") if hasattr(hold_result, "model_dump") else dict(hold_result)
        with self._lock:
            record = self._reports.get(incident_id)
            if record is None:
                return None
            self._reports.move_to_end(incident_id)
            record["dora_art19"]["final_1m"]["recovery_verification"] = payload
            record["dora_art19"]["intermediate_72h"]["remediation_state"] = payload.get(
                "status", record["dora_art19"]["intermediate_72h"]["remediation_state"]
            )
            self._persist_report(incident_id, record)
            return copy.deepcopy(record)

    def clear_reports(self) -> None:
        """Clear in-memory cached reports (used during demo reset)."""
        with self._lock:
            self._reports.clear()

    def list_reports(self) -> list[dict[str, Any]]:
        """Return all stored DORA Art. 19 incident compliance records."""
        with self._lock:
            return [copy.deepcopy(r) for r in self._reports.values()]

    def get_report(self, incident_id: str) -> dict[str, Any] | None:
        """Retrieve stored DORA Art. 19 compliance record for a specific incident_id."""
        with self._lock:
            rec = self._reports.get(incident_id)
            return copy.deepcopy(rec) if rec is not None else None
