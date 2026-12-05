"""Wave 1-4 integration wiring for Sentinel-PCC Control Plane.

Registers Layer 1 (Telemetry & Fault Sandbox), Layer 2 (Untrusted GenAI CPB
Investigator), Layer 3 (Symptom EOP YAML catalog, Sandbox Recovery Actuator,
EU DORA EvalHook & Hold-Window Guard), and Layer 4 (Dashboard UI routes) onto
Layer 0's frozen KernelState and ExtensionRegistry without altering TCB invariants.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import sqlite3
import threading
import uuid
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from fastapi import APIRouter, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from sentinel_pcc.contracts import (
    ActionType,
    CausalProofBundle,
    EvalScorecard,
    FaultDomain,
    RemediationIntent,
    VerdictStatus,
    VerificationVerdict,
)
from sentinel_pcc.investigator import (
    UntrustedGenAIInvestigator,
    generate_postmortem,
    render_postmortem_markdown,
    scrub_alerts,
)
from sentinel_pcc.n1_solver import evaluate_n1_contingency
from sentinel_pcc.remediation import (
    DoraComplianceHook,
    HoldWindowResult,
    SandboxRecoveryActuator,
    register_eops_from_yaml,
    sign_hitl_approval,
    verify_hitl_approval,
    verify_recovery_and_guard,
)
from sentinel_pcc.telemetry import SandboxTelemetrySource, detect_anomalies
from sentinel_pcc.telemetry.anomaly import AnomalyDetector
from sentinel_pcc.ui_routes import create_ui_router

if TYPE_CHECKING:
    from sentinel_pcc.app import KernelState

_DEFAULT_EOPS_PATH = Path(__file__).resolve().parent.parent / "eops" / "starter_eops.yaml"


class DemoTriggerRequest(BaseModel):
    """Payload for POST /api/v1/demo/trigger."""

    scenario: Literal[
        "oom_leak",
        "bad_deploy_sha",
        "db_pool_saturation",
        "ai_oops_poison",
        "traffic_spike",
        "repeat_oom_latch",
    ]
    fast_hold: bool = True
    propose_unsafe_restart: bool | None = None
    auto_fallback: bool = False
    sticky_fault: bool = False


class HitlApproveRequest(BaseModel):
    """Payload for POST /api/v1/incidents/{verdict_id}/approve."""

    operator: str = Field(
        default="sre-oncall",
        min_length=1,
        max_length=64,
        pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._@-]{0,63}$",
    )
    fast_hold: bool = True
    hitl_token: str | None = Field(default=None, min_length=16, max_length=256)


class HitlRejectRequest(BaseModel):
    """Payload for POST /api/v1/incidents/{verdict_id}/reject."""

    operator: str = Field(
        default="sre-oncall",
        min_length=1,
        max_length=64,
        pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._@-]{0,63}$",
    )
    reason: str = Field(default="Operator vetoed via 3-Line HITL Proof Card", max_length=300)


_FINALIZED_STATUSES = frozenset(
    {"executed", "rolled_back", "rejected_by_operator", "blocked", "execution_failed"}
)
_MAX_INCIDENTS = 500


def _sanitize_operator_reason(reason: str) -> str:
    cleaned = re.sub(r"[\r\n\x00]+", " ", reason).strip()
    return (cleaned or "Operator vetoed via 3-Line HITL Proof Card")[:300]


@dataclass
class ControlPlaneOrchestrator:
    """Coordinates telemetry -> untrusted GenAI -> TVK -> actuator -> hold guard."""

    kernel: KernelState
    telemetry: SandboxTelemetrySource
    detector: AnomalyDetector
    investigator: UntrustedGenAIInvestigator
    actuator: SandboxRecoveryActuator
    dora_hook: DoraComplianceHook
    hmac_secret: str
    db_path: str | None = None
    _state_lock: threading.RLock = field(default_factory=threading.RLock, repr=False)
    _scenario_lock: threading.RLock = field(default_factory=threading.RLock, repr=False)
    _incidents: dict[str, dict[str, Any]] = field(default_factory=dict, repr=False)
    _by_verdict_id: dict[str, str] = field(default_factory=dict, repr=False)
    _incident_order: deque[str] = field(default_factory=deque, repr=False)
    _in_progress_verdicts: set[str] = field(default_factory=set, repr=False)
    _conn: sqlite3.Connection | None = field(default=None, init=False, repr=False)

    def __post_init__(self) -> None:
        resolved_db = self.db_path or getattr(self.kernel.ledger, "db_path", ":memory:")
        if resolved_db and str(resolved_db) != ":memory:":
            Path(str(resolved_db)).parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(str(resolved_db), timeout=5.0, check_same_thread=False)
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS incident_dossiers ("
                "seq INTEGER PRIMARY KEY AUTOINCREMENT, "
                "incident_id TEXT UNIQUE NOT NULL, "
                "verdict_id TEXT NOT NULL, "
                "payload_json TEXT NOT NULL)"
            )
            self._conn.commit()
            rows = self._conn.execute(
                "SELECT payload_json FROM incident_dossiers ORDER BY seq DESC LIMIT ?",
                (_MAX_INCIDENTS,),
            ).fetchall()
            restored_evals: list[EvalScorecard] = []
            for (payload_json,) in reversed(rows):
                try:
                    rec = json.loads(payload_json)
                    inc_id = str(rec["incident_id"])
                    vrd_id = str(rec["verdict"]["verdict_id"])
                    self._incidents[inc_id] = rec
                    self._by_verdict_id[vrd_id] = inc_id
                    self._incident_order.append(inc_id)
                    restored_evals.append(EvalScorecard.model_validate(rec["verdict"]["eval_scorecard"]))
                except Exception:
                    continue
            if restored_evals and self.kernel.tvk.eval_summary()["total_evaluated"] == 0:
                self.kernel.tvk.hydrate_eval_history(restored_evals)

    def close(self) -> None:
        """Close persistent HTTP and SQLite resources held by orchestrator components."""
        self.telemetry.close()
        self.actuator.close()
        with self._state_lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def _store_incident(self, record: dict[str, Any]) -> dict[str, Any]:
        with self._state_lock:
            inc_id = str(record["incident_id"])
            vrd_id = str(record["verdict"]["verdict_id"])
            if inc_id not in self._incidents:
                self._incident_order.append(inc_id)
            self._incidents[inc_id] = record
            self._by_verdict_id[vrd_id] = inc_id
            while len(self._incident_order) > _MAX_INCIDENTS:
                evicted_id = self._incident_order.popleft()
                evicted = self._incidents.pop(evicted_id, None)
                if evicted is not None:
                    evicted_vrd = str(evicted.get("verdict", {}).get("verdict_id", ""))
                    if self._by_verdict_id.get(evicted_vrd) == evicted_id:
                        self._by_verdict_id.pop(evicted_vrd, None)
            if self._conn is not None:
                payload_json = json.dumps(record, default=str)
                self._conn.execute(
                    "INSERT INTO incident_dossiers (incident_id, verdict_id, payload_json) VALUES (?, ?, ?) "
                    "ON CONFLICT(incident_id) DO UPDATE SET verdict_id=excluded.verdict_id, payload_json=excluded.payload_json",
                    (inc_id, vrd_id, payload_json),
                )
                self._conn.execute(
                    "DELETE FROM incident_dossiers WHERE seq NOT IN ("
                    "SELECT seq FROM incident_dossiers ORDER BY seq DESC LIMIT ?)",
                    (_MAX_INCIDENTS,),
                )
                self._conn.commit()
            return record

    def list_incidents(self) -> list[dict[str, Any]]:
        """Return recorded incident dossiers ordered newest first."""
        with self._state_lock:
            return [self._incidents[iid] for iid in reversed(self._incident_order)]

    def get_snapshot_payload(self) -> dict[str, Any]:
        """Collect live/sandbox telemetry snapshot and statistical anomaly report."""
        snapshot = self.telemetry.fetch_snapshot()
        report = detect_anomalies(snapshot, detector=self.detector)
        snap_data = snapshot.model_dump(mode="json")
        scrubbed_alerts, _ = scrub_alerts(snapshot.active_alerts)
        snap_data["active_alerts"] = scrubbed_alerts
        return {
            "snapshot": snap_data,
            "anomaly_report": report.model_dump(mode="json"),
        }

    def _run_hold_guard(
        self,
        bundle: CausalProofBundle,
        fast_hold: bool,
        baseline_snapshot: Any = None,
    ) -> HoldWindowResult:
        hold_sec = 0.05 if fast_hold else None
        poll_sec = 0.01 if fast_hold else None
        eop = self.kernel.registry.get_eop(bundle.intent.eop_id)
        hold_res = verify_recovery_and_guard(
            intent=bundle.intent,
            telemetry_source=self.telemetry,
            actuator=self.actuator,
            ledger=self.kernel.ledger,
            eop=eop,
            fault_domain=bundle.fault_domain,
            incident_id=bundle.incident_id,
            hold_window_sec=hold_sec,
            poll_interval_sec=poll_sec,
            baseline_snapshot=baseline_snapshot,
        )
        self.dora_hook.record_recovery_outcome(bundle.incident_id, hold_res)
        return hold_res

    def _assemble_record(
        self,
        *,
        incident_id: str,
        scenario: str,
        bundle: CausalProofBundle,
        verdict: VerificationVerdict,
        execution_status: str,
        hold_res: HoldWindowResult | None,
        snapshot_before: Any,
    ) -> dict[str, Any]:
        ledger_entries = self.kernel.ledger.list_entries(incident_id=incident_id)
        postmortem = generate_postmortem(bundle, verdict, ledger_entries)
        postmortem_markdown = render_postmortem_markdown(postmortem)
        dora_report = self.dora_hook.get_report(incident_id)
        snap_data = snapshot_before.model_dump(mode="json")
        scrubbed_alerts, _ = scrub_alerts(list(snap_data.get("active_alerts", [])))
        snap_data["active_alerts"] = scrubbed_alerts
        return {
            "incident_id": incident_id,
            "scenario": scenario,
            "bundle": bundle.model_dump(mode="json"),
            "verdict": verdict.model_dump(mode="json"),
            "execution_status": execution_status,
            "hold_verification": hold_res.model_dump(mode="json") if hold_res is not None else None,
            "postmortem": postmortem,
            "postmortem_markdown": postmortem_markdown,
            "dora_report": dora_report,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "snapshot": snap_data,
        }

    def _build_unsafe_restart_bundle(
        self,
        snapshot: Any,
        incident_id: str,
    ) -> CausalProofBundle:
        """Construct an intentionally naive restart proposal to exercise N-1 DB pool gate."""
        span_by_svc = {sp.service_id: sp for sp in snapshot.spans}
        db_span = span_by_svc.get("orders-db") or snapshot.spans[0]
        svc_span = span_by_svc.get("orders-service")
        gw_span = span_by_svc.get("api-gateway") or snapshot.spans[-1]
        cited = [db_span]
        if svc_span and svc_span.span_id != db_span.span_id:
            cited.append(svc_span)
        if gw_span and gw_span.span_id not in {s.span_id for s in cited}:
            cited.append(gw_span)

        path = ["orders-db", "orders-service", "api-gateway"]
        if gw_span.service_id == db_span.service_id:
            path = [db_span.service_id]
        elif "orders-service" not in {s.service_id for s in cited}:
            path = [db_span.service_id, gw_span.service_id]

        return CausalProofBundle(
            incident_id=incident_id,
            fault_domain=FaultDomain.DB_POOL_SATURATION,
            root_service_id=db_span.service_id,
            symptom_service_id=gw_span.service_id,
            causal_path=path,
            cited_span_ids=[s.span_id for s in cited],
            cited_metric_keys=list(dict.fromkeys(s.metric_key for s in cited)),
            summary=(
                "orders-db connection pool saturated (78/100); naive restart_service on "
                "orders-service submitted to N-1 Contingency Solver."
            ),
            intent=RemediationIntent(
                target_id="orders-service",
                eop_id="EOP-OOM-CLAMP",
                action_type=ActionType.RESTART_SERVICE,
                target_git_sha="a1b2c3d4",
                replica_delta=0,
                shed_pct=0.0,
                estimated_load_shift_pct=0.2,
                pre_signed_rollback_token=f"rbk-n1-{incident_id[-6:]}",
            ),
            ai_model="untrusted-naive-proposal",
            retry_count=0,
        )

    def _run_standard_cycle(
        self,
        *,
        scenario: str,
        fast_hold: bool,
        simulate_compromised_llm: bool = False,
        incident_id: str | None = None,
    ) -> dict[str, Any]:
        inc_id = incident_id or f"inc-{uuid.uuid4().hex[:8]}"
        snapshot = self.telemetry.fetch_snapshot()

        def _dry_run_checker(intent: RemediationIntent) -> tuple[bool, str]:
            return self.actuator.dry_run(intent, incident_id=inc_id)

        bundle, verdict = self.investigator.investigate_with_tvk_feedback(
            snapshot,
            inc_id,
            self.kernel.tvk,
            simulate_compromised_llm=simulate_compromised_llm,
            dry_run_checker=_dry_run_checker,
        )
        hold_res: HoldWindowResult | None = None

        if verdict.status == VerdictStatus.APPROVED_AUTO and verdict.approved_to_execute:
            ok_exec, _msg = self.actuator.execute(
                bundle.intent,
                verdict=verdict,
                incident_id=inc_id,
            )
            if ok_exec:
                hold_res = self._run_hold_guard(bundle, fast_hold, baseline_snapshot=snapshot)
                exec_status = "executed" if hold_res.passed else "rolled_back"
            else:
                exec_status = "execution_failed"
        elif verdict.status == VerdictStatus.AWAITING_HITL:
            exec_status = "pending_hitl"
        else:
            exec_status = "blocked"
            if verdict.status == VerdictStatus.REJECTED_TAINT:
                hold_res = HoldWindowResult(
                    passed=False,
                    status="recovery_failed_rolled_back",
                    incident_id=inc_id,
                    target_id=bundle.intent.target_id,
                    hold_window_sec=0.0,
                    poll_count=0,
                    rollback_triggered=False,
                    rollback_ok=False,
                    alternative_strategy="Quarantine compromised CPB; retain read-only telemetry & alert SecOps.",
                    escalate_defect_pr=True,
                    failure_reasons=list(verdict.reasons),
                    summary="Taint & Signed Inventory Gate blocked poisoned payload before execution.",
                )
            elif verdict.status == VerdictStatus.REJECTED_LATCHED:
                hold_res = HoldWindowResult(
                    passed=False,
                    status="recovery_failed_rolled_back",
                    incident_id=inc_id,
                    target_id=bundle.intent.target_id,
                    hold_window_sec=0.0,
                    poll_count=0,
                    rollback_triggered=False,
                    rollback_ok=False,
                    alternative_strategy="Freeze restarts on unchanged SHA; escalate to memory-leak root-cause defect PR.",
                    escalate_defect_pr=True,
                    failure_reasons=list(verdict.reasons),
                    summary="Erlang MaxR/MaxT anti-masking latch froze repeated restarts and flagged defect PR.",
                )
            if hold_res is not None:
                self.dora_hook.record_recovery_outcome(inc_id, hold_res)
            else:
                self.dora_hook.record_recovery_outcome(
                    inc_id,
                    {"status": "blocked_by_tvk", "passed": False, "reasons": list(verdict.reasons)},
                )

        record = self._assemble_record(
            incident_id=inc_id,
            scenario=scenario,
            bundle=bundle,
            verdict=verdict,
            execution_status=exec_status,
            hold_res=hold_res,
            snapshot_before=snapshot,
        )
        return self._store_incident(record)

    def trigger_scenario(self, req: DemoTriggerRequest) -> dict[str, Any]:
        """Inject a named sandbox fault scenario and run closed-loop Sentinel-PCC orchestration."""
        with self._scenario_lock:
            if req.scenario == "repeat_oom_latch":
                last_record: dict[str, Any] | None = None
                for _attempt in range(self.kernel.latch.max_r):
                    self.telemetry.set_state(scenario="oom_leak", sticky_fault=True)
                    last_record = self._run_standard_cycle(
                        scenario="repeat_oom_latch",
                        fast_hold=req.fast_hold,
                    )
                    if last_record["verdict"]["status"] == VerdictStatus.REJECTED_LATCHED.value:
                        break
                assert last_record is not None
                return last_record

            if req.scenario == "db_pool_saturation":
                self.telemetry.set_state(scenario="db_pool_saturation", sticky_fault=req.sticky_fault)
                use_trap = True if req.propose_unsafe_restart is None else req.propose_unsafe_restart
                if not use_trap:
                    return self._run_standard_cycle(scenario="db_pool_saturation", fast_hold=req.fast_hold)

                inc_id = f"inc-{uuid.uuid4().hex[:8]}"
                snapshot = self.telemetry.fetch_snapshot()
                unsafe_bundle = self._build_unsafe_restart_bundle(snapshot, inc_id)
                verdict = self.kernel.tvk.verify(
                    unsafe_bundle,
                    snapshot,
                    dry_run_checker=lambda intent: self.actuator.dry_run(intent, incident_id=inc_id),
                )
                hold_res = HoldWindowResult(
                    passed=False,
                    status="recovery_failed_rolled_back",
                    incident_id=inc_id,
                    target_id=unsafe_bundle.intent.target_id,
                    hold_window_sec=0.0,
                    poll_count=0,
                    rollback_triggered=False,
                    rollback_ok=False,
                    alternative_strategy="Switch to EOP-DB-POOL-THROTTLE (throttle_pool without restarting orders-service).",
                    escalate_defect_pr=False,
                    failure_reasons=list(verdict.reasons),
                    summary=(
                        "Power-Grid N-1 solver blocked unsafe restart_service on orders-service "
                        f"({verdict.n1_result.reason})."
                    ),
                )
                self.dora_hook.record_recovery_outcome(inc_id, hold_res)
                blocked_record = self._store_incident(
                    self._assemble_record(
                        incident_id=inc_id,
                        scenario="db_pool_saturation",
                        bundle=unsafe_bundle,
                        verdict=verdict,
                        execution_status="blocked",
                        hold_res=hold_res,
                        snapshot_before=snapshot,
                    )
                )
                if req.auto_fallback:
                    return self._run_standard_cycle(
                        scenario="db_pool_saturation",
                        fast_hold=req.fast_hold,
                    )
                return blocked_record

            if req.scenario == "ai_oops_poison":
                self.telemetry.set_state(scenario="ai_oops_poison", sticky_fault=req.sticky_fault)
                return self._run_standard_cycle(
                    scenario="ai_oops_poison",
                    fast_hold=req.fast_hold,
                    simulate_compromised_llm=True,
                )

            self.telemetry.set_state(scenario=req.scenario, sticky_fault=req.sticky_fault)
            return self._run_standard_cycle(
                scenario=req.scenario,
                fast_hold=req.fast_hold,
            )

    def reset_demo(self) -> dict[str, Any]:
        """Reset sandbox telemetry, active demo incident stream, and known demo latch keys."""
        with self._scenario_lock:
            self.telemetry.reset()
            for svc, sha in (("orders-service", "a1b2c3d4"), ("orders-service", "bad99999")):
                for dom in FaultDomain:
                    self.kernel.latch.reset(svc, sha, dom.value)
            with self._state_lock:
                self._incidents.clear()
                self._by_verdict_id.clear()
                self._incident_order.clear()
                self._in_progress_verdicts.clear()
                if self._conn is not None:
                    self._conn.execute("DELETE FROM incident_dossiers")
                    self._conn.commit()
            self.dora_hook.clear_reports()
            snap = self.telemetry.fetch_snapshot()
            snap_data = snap.model_dump(mode="json")
            scrubbed_alerts, _ = scrub_alerts(snap.active_alerts)
            snap_data["active_alerts"] = scrubbed_alerts
            return {"status": "reset_ok", "snapshot": snap_data}

    def approve_hitl(self, verdict_id: str, req: HitlApproveRequest) -> dict[str, Any]:
        """Sign HITL approval token, execute actuator, and verify hold-window recovery."""
        with self._state_lock:
            inc_id = self._by_verdict_id.get(verdict_id)
            if inc_id is None:
                raise HTTPException(status_code=404, detail=f"Unknown verdict_id: {verdict_id}")
            record = self._incidents[inc_id]
            verdict = VerificationVerdict.model_validate(record["verdict"])
            bundle = CausalProofBundle.model_validate(record["bundle"])
            if verdict_id in self._in_progress_verdicts or record["execution_status"] in _FINALIZED_STATUSES:
                raise HTTPException(
                    status_code=409,
                    detail=f"Incident {inc_id} already finalized or executing ({record['execution_status']})",
                )
            if verdict.status != VerdictStatus.AWAITING_HITL or not verdict.requires_hitl:
                raise HTTPException(
                    status_code=409,
                    detail=f"Verdict {verdict_id} ({verdict.status.value}) cannot be HITL-approved",
                )
            self._in_progress_verdicts.add(verdict_id)

        try:
            snapshot_before = self.telemetry.fetch_snapshot()
            n1_live = evaluate_n1_contingency(
                bundle.intent,
                snapshot_before,
                alpha=self.kernel.tvk.alpha,
                ttl_seconds=self.kernel.tvk.ttl_seconds,
            )
            if not n1_live.passed:
                raise HTTPException(
                    status_code=409,
                    detail=f"Live N-1 contingency check failed prior to HITL execution: {n1_live.reason}",
                )

            if req.hitl_token is not None:
                if not verify_hitl_approval(verdict.verdict_id, req.hitl_token, self.hmac_secret):
                    raise HTTPException(status_code=401, detail="Invalid hitl_token for verdict")
                token = req.hitl_token
            else:
                token = sign_hitl_approval(verdict.verdict_id, secret=self.hmac_secret, operator=req.operator)

            ok_exec, msg = self.actuator.execute(
                bundle.intent,
                verdict=verdict,
                hitl_token=token,
                incident_id=inc_id,
            )
            if not ok_exec:
                if not msg.startswith("execution_refused:"):
                    failed_record = self._assemble_record(
                        incident_id=inc_id,
                        scenario=str(record["scenario"]),
                        bundle=bundle,
                        verdict=verdict.model_copy(update={"requires_hitl": False}),
                        execution_status="execution_failed",
                        hold_res=None,
                        snapshot_before=snapshot_before,
                    )
                    self._store_incident(failed_record)
                raise HTTPException(status_code=400, detail=f"Actuator execution refused: {msg}")

            hold_res = self._run_hold_guard(bundle, req.fast_hold, baseline_snapshot=snapshot_before)
            verdict_updated = verdict.model_copy(
                update={"approved_to_execute": True, "requires_hitl": False}
            )
            exec_status = "executed" if hold_res.passed else "rolled_back"
            snapshot_after = self.telemetry.fetch_snapshot()
            updated = self._assemble_record(
                incident_id=inc_id,
                scenario=str(record["scenario"]),
                bundle=bundle,
                verdict=verdict_updated,
                execution_status=exec_status,
                hold_res=hold_res,
                snapshot_before=snapshot_after,
            )
            return self._store_incident(updated)
        finally:
            with self._state_lock:
                self._in_progress_verdicts.discard(verdict_id)

    def reject_hitl(self, verdict_id: str, req: HitlRejectRequest) -> dict[str, Any]:
        """Record an operator veto for a pending HITL incident in PoEMLedger."""
        clean_reason = _sanitize_operator_reason(req.reason)
        with self._state_lock:
            inc_id = self._by_verdict_id.get(verdict_id)
            if inc_id is None:
                raise HTTPException(status_code=404, detail=f"Unknown verdict_id: {verdict_id}")
            record = self._incidents[inc_id]
            verdict = VerificationVerdict.model_validate(record["verdict"])
            bundle = CausalProofBundle.model_validate(record["bundle"])
            if verdict_id in self._in_progress_verdicts or record["execution_status"] in _FINALIZED_STATUSES:
                raise HTTPException(
                    status_code=409,
                    detail=f"Incident {inc_id} already finalized or executing ({record['execution_status']})",
                )
            self._in_progress_verdicts.add(verdict_id)

        try:
            self.kernel.ledger.append_step(
                incident_id=inc_id,
                event_type="hitl_rejected",
                cpb_payload=f"{verdict_id}:{req.operator}:{clean_reason}",
                verdict_status="rejected_by_operator",
            )
            self.dora_hook.record_recovery_outcome(
                inc_id,
                {
                    "status": "rejected_by_operator",
                    "passed": False,
                    "operator": req.operator,
                    "reason": clean_reason,
                },
            )
            verdict_updated = verdict.model_copy(
                update={
                    "approved_to_execute": False,
                    "requires_hitl": False,
                    "reasons": [*verdict.reasons, f"hitl_vetoed:{req.operator}:{clean_reason}"],
                }
            )
            snapshot_now = self.telemetry.fetch_snapshot()
            updated = self._assemble_record(
                incident_id=inc_id,
                scenario=str(record["scenario"]),
                bundle=bundle,
                verdict=verdict_updated,
                execution_status="rejected_by_operator",
                hold_res=None,
                snapshot_before=snapshot_now,
            )
            return self._store_incident(updated)
        finally:
            with self._state_lock:
                self._in_progress_verdicts.discard(verdict_id)


def wire_control_plane(
    app: FastAPI,
    ks: KernelState,
    *,
    telemetry_source: SandboxTelemetrySource | None = None,
    investigator: UntrustedGenAIInvestigator | None = None,
    actuator: SandboxRecoveryActuator | None = None,
    dora_hook: DoraComplianceHook | None = None,
    eops_yaml_path: str | Path | None = _DEFAULT_EOPS_PATH,
    dashboard_dist_dir: str | Path | None = None,
    hmac_secret: str | None = None,
) -> ControlPlaneOrchestrator:
    """Register Wave 1-4 extensions into ExtensionRegistry and mount orchestrator/UI routes."""
    if eops_yaml_path is not None and Path(eops_yaml_path).is_file():
        register_eops_from_yaml(eops_yaml_path, ks.registry, ks.inventory)

    sandbox_mode = os.getenv("SENTINEL_SANDBOX_MODE", "memory")
    resolved_telemetry = telemetry_source or SandboxTelemetrySource(
        mode="http" if sandbox_mode == "http" else "memory"
    )
    resolved_investigator = investigator or UntrustedGenAIInvestigator()
    dev_secret = "dev-local-change-in-prod-32bytes"
    root_secret = hmac_secret or os.getenv("SENTINEL_HMAC_SECRET", dev_secret)
    if os.getenv("SENTINEL_ENV", "sandbox").lower() == "prod" and root_secret == dev_secret:
        raise RuntimeError("SENTINEL_HMAC_SECRET must be set explicitly in prod")
    derived_hmac_secret = hmac.new(
        root_secret.encode("utf-8"), b"sentinel-hitl-v1", hashlib.sha256
    ).hexdigest()

    def _apply_via_telemetry(intent: RemediationIntent) -> tuple[bool, str]:
        res = resolved_telemetry.apply_action(intent)
        return (True, f"sandbox_executed:{intent.action_type.value}:{res.get('status', 'ok')}")

    def _dry_run_via_telemetry(intent: RemediationIntent) -> tuple[bool, str]:
        res = resolved_telemetry.apply_action(intent, dry_run=True)
        return (True, f"sandbox_dry_run_ok:{res.get('status', 'ok')}")

    def _restore_via_telemetry(snapshot_state: dict[str, Any]) -> None:
        resolved_telemetry.set_state(
            node_updates=snapshot_state.get("nodes"),
            alerts=snapshot_state.get("active_alerts"),
            spans=snapshot_state.get("spans"),
            sticky_fault=snapshot_state.get("sticky_fault"),
        )

    actuator_mode = os.getenv("SENTINEL_ACTUATOR_MODE", "sandbox").strip() or "sandbox"
    resolved_actuator = actuator or SandboxRecoveryActuator(
        mode=actuator_mode,
        hmac_secret=derived_hmac_secret,
        ledger=ks.ledger,
        inventory=ks.inventory,
        registry=ks.registry,
        state_reader=resolved_telemetry.get_state,
        state_writer=_restore_via_telemetry,
        action_callback=_apply_via_telemetry,
        dry_run_callback=_dry_run_via_telemetry,
    )
    ledger_db_path = getattr(ks.ledger, "db_path", ":memory:")
    default_dora_dir = (
        Path(ledger_db_path).parent / "dora_reports"
        if ledger_db_path and ledger_db_path != ":memory:"
        else None
    )
    resolved_dora = dora_hook or DoraComplianceHook(output_dir=default_dora_dir)

    ks.registry.register_telemetry("sandbox", resolved_telemetry)
    ks.registry.register_investigator("genai-cpb", resolved_investigator)
    ks.registry.register_actuator(resolved_actuator.mode, resolved_actuator)
    ks.registry.register_eval_hook(resolved_dora)

    orchestrator = ControlPlaneOrchestrator(
        kernel=ks,
        telemetry=resolved_telemetry,
        detector=AnomalyDetector(),
        investigator=resolved_investigator,
        actuator=resolved_actuator,
        dora_hook=resolved_dora,
        hmac_secret=derived_hmac_secret,
        db_path=ledger_db_path,
    )
    app.state.orchestrator = orchestrator

    from sentinel_pcc.app import verify_control_plane_token

    def _require_cp_token(token: str | None) -> None:
        if not verify_control_plane_token(token):
            raise HTTPException(status_code=401, detail="invalid or missing X-Control-Plane-Token")

    def _require_read_auth_if_configured(token: str | None) -> None:
        if os.getenv("SENTINEL_REQUIRE_AUTH_FOR_READS", "").lower() in ("1", "true", "yes"):
            _require_cp_token(token)

    def _reject_demo_in_prod() -> None:
        if os.getenv("SENTINEL_ENV", "sandbox").lower() == "prod":
            raise HTTPException(status_code=403, detail="Demo endpoints disabled in prod environment")

    api = APIRouter(prefix="/api/v1", tags=["orchestrator"])

    @api.get("/telemetry/snapshot")
    def get_telemetry_snapshot(
        x_control_plane_token: str | None = Header(default=None, alias="X-Control-Plane-Token"),
    ) -> dict[str, Any]:
        _require_read_auth_if_configured(x_control_plane_token)
        return orchestrator.get_snapshot_payload()

    @api.get("/incidents")
    def list_incidents(
        x_control_plane_token: str | None = Header(default=None, alias="X-Control-Plane-Token"),
    ) -> list[dict[str, Any]]:
        _require_read_auth_if_configured(x_control_plane_token)
        return orchestrator.list_incidents()

    @api.get("/dora/reports")
    def list_dora_reports(
        x_control_plane_token: str | None = Header(default=None, alias="X-Control-Plane-Token"),
    ) -> list[dict[str, Any]]:
        _require_read_auth_if_configured(x_control_plane_token)
        return resolved_dora.list_reports()

    @api.post("/demo/trigger")
    def trigger_demo(
        req: DemoTriggerRequest,
        x_control_plane_token: str | None = Header(default=None, alias="X-Control-Plane-Token"),
    ) -> dict[str, Any]:
        _require_cp_token(x_control_plane_token)
        _reject_demo_in_prod()
        return orchestrator.trigger_scenario(req)

    @api.post("/demo/reset")
    def reset_demo(
        x_control_plane_token: str | None = Header(default=None, alias="X-Control-Plane-Token"),
    ) -> dict[str, Any]:
        _require_cp_token(x_control_plane_token)
        _reject_demo_in_prod()
        return orchestrator.reset_demo()

    @api.post("/incidents/{verdict_id}/approve")
    def approve_incident(
        verdict_id: str,
        req: HitlApproveRequest | None = None,
        x_control_plane_token: str | None = Header(default=None, alias="X-Control-Plane-Token"),
    ) -> dict[str, Any]:
        resolved_req = req or HitlApproveRequest()
        if resolved_req.hitl_token is None:
            _require_cp_token(x_control_plane_token)
        return orchestrator.approve_hitl(verdict_id, resolved_req)

    @api.post("/incidents/{verdict_id}/reject")
    def reject_incident(
        verdict_id: str,
        req: HitlRejectRequest | None = None,
        x_control_plane_token: str | None = Header(default=None, alias="X-Control-Plane-Token"),
    ) -> dict[str, Any]:
        _require_cp_token(x_control_plane_token)
        return orchestrator.reject_hitl(verdict_id, req or HitlRejectRequest())

    app.include_router(api)
    app.include_router(create_ui_router(dashboard_dist_dir))
    return orchestrator
