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
import time
import uuid
from collections import deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse
import httpx
from pydantic import BaseModel, Field

from sentinel_pcc.contracts import (
    ActionType,
    CausalProofBundle,
    CausalSpan,
    EvalScorecard,
    FaultDomain,
    RemediationIntent,
    TelemetrySnapshot,
    VerdictStatus,
    VerificationVerdict,
    utc_now,
)
from sentinel_pcc.db import acquire_sqlite, release_sqlite
from sentinel_pcc.plugin import PushTelemetryAdapter, SentinelConfig, WebhookActuatorClient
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
from sentinel_pcc.remediation.actuator import strict_secrets_required, validate_secret
from sentinel_pcc.resilience import ResilienceCoordinator
from sentinel_pcc.slo import SLOPolicyEngine, SLOSpec
from sentinel_pcc.chaos import ChaosExperimentSpec, ChaosGameDayRunner
from sentinel_pcc.telemetry import (
    LiveHostTelemetrySource,
    SandboxTelemetrySource,
    detect_anomalies,
    normalize_telemetry_payload,
)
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
    async_hold: bool | None = None
    hitl_token: str | None = Field(default=None, min_length=16, max_length=256)
    mfa_code: str | None = Field(default=None, max_length=16)


class HitlRejectRequest(BaseModel):
    """Payload for POST /api/v1/incidents/{verdict_id}/reject."""

    operator: str = Field(
        default="sre-oncall",
        min_length=1,
        max_length=64,
        pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._@-]{0,63}$",
    )
    reason: str = Field(default="Operator vetoed via 3-Line HITL Proof Card", max_length=300)


class MonitorScanRequest(BaseModel):
    """Payload for POST /api/v1/monitor/scan."""

    fast_hold: bool = True
    async_hold: bool | None = None


class TelemetryIngestRequest(BaseModel):
    """Payload for POST /api/v1/telemetry/ingest."""

    snapshot: TelemetrySnapshot
    auto_heal: bool = False
    fast_hold: bool = False


class SimulateRequest(BaseModel):
    """Payload for non-mutating POST /api/v1/simulate What-If gate verification."""

    target_id: str = Field(..., min_length=1, max_length=64)
    action_type: ActionType = ActionType.RESTART_SERVICE
    fault_domain: FaultDomain = FaultDomain.OOM_LEAK
    eop_id: str | None = Field(default=None, max_length=64)
    target_git_sha: str | None = Field(default=None, max_length=64)
    replica_delta: int = Field(default=0, ge=-50, le=50)
    shed_pct: float = Field(default=0.0, ge=0.0, le=1.0)
    estimated_load_shift_pct: float | None = Field(default=None, ge=0.0, le=1.0)
    summary: str = Field(
        default="Operator What-If simulation against current live telemetry.",
        max_length=500,
    )
    synthetic_anomaly: bool = True
    refresh_timestamp: bool = True


_FINALIZED_STATUSES = frozenset(
    {"executed", "rolled_back", "rejected_by_operator", "blocked", "execution_failed", "shadow_verified"}
)
_ACTIVE_HOLD_STATUS = "verifying_hold"
_MAX_INCIDENTS = 500


def _env_flag(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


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
    monitor_enabled: bool = field(default_factory=lambda: _env_flag("SENTINEL_AUTONOMOUS_MONITOR", False))
    monitor_interval_sec: float = field(
        default_factory=lambda: max(0.5, float(os.getenv("SENTINEL_MONITOR_INTERVAL_SEC", "5.0")))
    )
    monitor_cooldown_sec: float = field(
        default_factory=lambda: max(1.0, float(os.getenv("SENTINEL_MONITOR_COOLDOWN_SEC", "30.0")))
    )
    monitor_fast_hold: bool = field(default_factory=lambda: _env_flag("SENTINEL_MONITOR_FAST_HOLD", False))
    shadow_mode: bool = field(default_factory=lambda: _env_flag("SENTINEL_SHADOW_MODE", False))
    slo_engine: SLOPolicyEngine = field(default_factory=SLOPolicyEngine)
    resilience: ResilienceCoordinator = field(default_factory=ResilienceCoordinator)
    _state_lock: threading.RLock = field(default_factory=threading.RLock, repr=False)
    _scenario_lock: threading.RLock = field(default_factory=threading.RLock, repr=False)
    _monitor_lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _incidents: dict[str, dict[str, Any]] = field(default_factory=dict, repr=False)
    _by_verdict_id: dict[str, str] = field(default_factory=dict, repr=False)
    _incident_order: deque[str] = field(default_factory=deque, repr=False)
    _in_progress_verdicts: set[str] = field(default_factory=set, repr=False)
    _active_service_leases: dict[str, str] = field(default_factory=dict, repr=False)
    _hold_threads: set[threading.Thread] = field(default_factory=set, init=False, repr=False)
    _auto_cooldowns: dict[str, float] = field(default_factory=dict, repr=False)
    _scans_completed: int = field(default=0, init=False, repr=False)
    _autonomous_triggers: int = field(default=0, init=False, repr=False)
    _last_scan_at: str | None = field(default=None, init=False, repr=False)
    _last_scan_healthy: bool = field(default=True, init=False, repr=False)
    _last_auto_incident_id: str | None = field(default=None, init=False, repr=False)
    _reset_epoch: int = field(default=0, init=False, repr=False)
    _chaos_history: deque[dict[str, Any]] = field(default_factory=lambda: deque(maxlen=100), init=False, repr=False)
    _monitor_stop: threading.Event = field(default_factory=threading.Event, init=False, repr=False)
    _monitor_thread: threading.Thread | None = field(default=None, init=False, repr=False)
    _conn: sqlite3.Connection | None = field(default=None, init=False, repr=False)
    _db_lock: threading.RLock = field(default_factory=threading.RLock, init=False, repr=False)
    _resolved_db_path: str | None = field(default=None, init=False, repr=False)

    def __post_init__(self) -> None:
        resolved_db = self.db_path or getattr(self.kernel.ledger, "db_path", ":memory:")
        if resolved_db and str(resolved_db) != ":memory:":
            self._resolved_db_path = str(resolved_db)
            self._conn, self._db_lock = acquire_sqlite(self._resolved_db_path)
            with self._db_lock:
                self._conn.execute(
                    "CREATE TABLE IF NOT EXISTS incident_dossiers ("
                    "seq INTEGER PRIMARY KEY AUTOINCREMENT, "
                    "incident_id TEXT UNIQUE NOT NULL, "
                    "verdict_id TEXT NOT NULL, "
                    "payload_json TEXT NOT NULL)"
                )
                self._conn.execute(
                    "CREATE TABLE IF NOT EXISTS monitor_cooldowns ("
                    "fingerprint TEXT PRIMARY KEY, "
                    "expires_at_epoch REAL NOT NULL)"
                )
                self._conn.commit()
                now_epoch = time.time()
                now_mono = time.monotonic()
                for fp, exp_epoch in self._conn.execute(
                    "SELECT fingerprint, expires_at_epoch FROM monitor_cooldowns"
                ).fetchall():
                    rem = float(exp_epoch) - now_epoch
                    if rem > 0:
                        self._auto_cooldowns[str(fp)] = now_mono - (self.monitor_cooldown_sec - min(rem, self.monitor_cooldown_sec))
                self._conn.execute("DELETE FROM monitor_cooldowns WHERE expires_at_epoch <= ?", (now_epoch,))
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
        self.stop_monitor()
        with self._state_lock:
            threads = list(self._hold_threads)
        for th in threads:
            if th.is_alive() and th is not threading.current_thread():
                th.join(timeout=2.0)
        self.telemetry.close()
        self.actuator.close()
        for closer in getattr(self, "_close_hooks", ()):
            closer()
        with self._state_lock:
            conn = self._conn
            db_path = self._resolved_db_path
            self._conn = None
        if conn is not None:
            release_sqlite(db_path, conn)

    def start_monitor(self) -> None:
        """Start the optional autonomous background monitoring thread when enabled."""
        if not self.monitor_enabled:
            return
        with self._monitor_lock:
            if self._monitor_thread is not None and self._monitor_thread.is_alive():
                return
            self._monitor_stop.clear()

            def _loop() -> None:
                while not self._monitor_stop.is_set():
                    try:
                        self.scan_and_heal_once(blocking=False)
                    except Exception:
                        pass
                    if self._monitor_stop.wait(timeout=self.monitor_interval_sec):
                        break

            self._monitor_thread = threading.Thread(
                target=_loop,
                name="sentinel-autonomous-monitor",
                daemon=True,
            )
            self._monitor_thread.start()

    def stop_monitor(self) -> None:
        """Stop the autonomous background monitoring thread cleanly."""
        self._monitor_stop.set()
        thread = self._monitor_thread
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=2.0)
        with self._monitor_lock:
            self._monitor_thread = None

    def get_monitor_status(self) -> dict[str, Any]:
        """Return live autonomous monitor status and GenAI investigator diagnostics."""
        with self._monitor_lock:
            thread_running = self._monitor_thread is not None and self._monitor_thread.is_alive()
            now_mono = time.monotonic()
            active_cooldowns = {
                k: round(max(0.0, self.monitor_cooldown_sec - (now_mono - ts)), 1)
                for k, ts in self._auto_cooldowns.items()
                if (now_mono - ts) < self.monitor_cooldown_sec
            }
            last_diag = (
                asdict(self.investigator.last_diagnostics)
                if self.investigator.last_diagnostics is not None
                else None
            )
            return {
                "enabled": self.monitor_enabled,
                "running": thread_running,
                "interval_sec": self.monitor_interval_sec,
                "cooldown_sec": self.monitor_cooldown_sec,
                "fast_hold": self.monitor_fast_hold,
                "scans_completed": self._scans_completed,
                "autonomous_triggers": self._autonomous_triggers,
                "last_scan_at": self._last_scan_at,
                "last_scan_healthy": self._last_scan_healthy,
                "last_auto_incident_id": self._last_auto_incident_id,
                "active_cooldowns": active_cooldowns,
                "shadow_mode": self.shadow_mode,
                "llm_provider": self.investigator.provider,
                "llm_model": self.investigator.model,
                "last_investigator_diagnostics": last_diag,
            }

    def _collect_knowledge_hints(
        self,
        fault_domain: str | None = None,
        target_id: str | None = None,
        limit: int = 4,
    ) -> list[str]:
        """Query resolved/rejected incident history as operational knowledge-base precedents."""
        hints: list[str] = []
        seen: set[str] = set()
        with self._state_lock:
            recent_ids = list(reversed(self._incident_order))[:20]
            for inc_id in recent_ids:
                rec = self._incidents.get(inc_id)
                if not rec:
                    continue
                bundle = rec.get("bundle", {})
                verdict = rec.get("verdict", {})
                rec_dom = str(bundle.get("fault_domain", ""))
                rec_target = str(bundle.get("intent", {}).get("target_id", ""))
                rec_root = str(bundle.get("root_service_id", ""))
                if (
                    fault_domain
                    and fault_domain != "unknown"
                    and rec_dom != fault_domain
                    and not (target_id and (rec_target == target_id or rec_root == target_id))
                ):
                    continue
                hold = rec.get("hold_verification") or {}
                alt = hold.get("alternative_strategy")
                eop_id = bundle.get("intent", {}).get("eop_id", "")
                line = (
                    f"{inc_id}: domain={rec_dom} target={rec_target} eop={eop_id} "
                    f"verdict={verdict.get('status', '')} exec={rec.get('execution_status', '')}"
                )
                if alt:
                    line += f" fallback={str(alt)[:90]}"
                if line not in seen:
                    seen.add(line)
                    hints.append(line)
                if len(hints) >= limit:
                    break
        return hints

    def _has_blocking_or_pending_for_services(self, services: set[str]) -> str | None:
        with self._state_lock:
            if self._active_service_leases and (not services or (set(self._active_service_leases) & services)):
                return "skipped_active_service_lease"
            for inc_id in reversed(self._incident_order):
                rec = self._incidents.get(inc_id)
                if not rec:
                    continue
                status = rec.get("execution_status")
                verdict_status = rec.get("verdict", {}).get("status")
                if status not in ("pending_hitl", _ACTIVE_HOLD_STATUS) and verdict_status not in (
                    VerdictStatus.REJECTED_N1.value,
                    VerdictStatus.REJECTED_LATCHED.value,
                ):
                    continue
                b = rec.get("bundle", {})
                cand = {
                    str(b.get("root_service_id", "")),
                    str(b.get("symptom_service_id", "")),
                    str(b.get("intent", {}).get("target_id", "")),
                }
                if not services or (cand & services):
                    if status == _ACTIVE_HOLD_STATUS:
                        return "skipped_active_service_lease"
                    return "skipped_pending_hitl" if status == "pending_hitl" else "skipped_blocked_verdict"
        return None

    def scan_and_heal_once(
        self,
        *,
        fast_hold: bool | None = None,
        blocking: bool = True,
        async_hold: bool | None = None,
    ) -> dict[str, Any]:
        """Observe live telemetry -> detect anomaly -> run autonomous investigation/TVK/remediation."""
        snapshot = self.telemetry.fetch_snapshot()
        self.slo_engine.record_snapshot(snapshot)
        report = detect_anomalies(snapshot, detector=self.detector)
        scan_ts = datetime.now(timezone.utc).isoformat()
        with self._monitor_lock:
            self._scans_completed += 1
            self._last_scan_at = scan_ts
            self._last_scan_healthy = bool(report.is_healthy)

        if report.is_healthy:
            return {
                "status": "healthy_no_action",
                "scanned_at": scan_ts,
                "anomalies": 0,
                "dedup_keys": [],
            }

        fingerprint = "|".join(sorted(report.dedup_keys or [report.suggested_domain.value]))
        affected = {a.service_id for a in report.anomalies if a.service_id}
        skip_reason = self._has_blocking_or_pending_for_services(affected)
        if skip_reason is not None:
            return {
                "status": skip_reason,
                "scanned_at": scan_ts,
                "anomalies": len(report.anomalies),
                "dedup_keys": list(report.dedup_keys),
            }

        now_mono = time.monotonic()
        with self._monitor_lock:
            expired_keys = [
                k for k, ts in self._auto_cooldowns.items() if (now_mono - ts) >= self.monitor_cooldown_sec
            ]
            for k in expired_keys:
                self._auto_cooldowns.pop(k, None)
            if self._conn is not None and expired_keys:
                with self._db_lock:
                    self._conn.execute(
                        "DELETE FROM monitor_cooldowns WHERE expires_at_epoch <= ?",
                        (time.time(),),
                    )
                    self._conn.commit()
            last_ts = self._auto_cooldowns.get(fingerprint)
            if last_ts is not None and (now_mono - last_ts) < self.monitor_cooldown_sec:
                return {
                    "status": "skipped_cooldown",
                    "scanned_at": scan_ts,
                    "anomalies": len(report.anomalies),
                    "dedup_keys": list(report.dedup_keys),
                }

        acquired = self._scenario_lock.acquire(blocking=blocking)
        if not acquired:
            return {
                "status": "skipped_busy",
                "scanned_at": scan_ts,
                "anomalies": len(report.anomalies),
                "dedup_keys": list(report.dedup_keys),
            }
        try:
            fresh_snapshot = self.telemetry.fetch_snapshot()
            fresh_report = detect_anomalies(fresh_snapshot, detector=self.detector)
            if fresh_report.is_healthy:
                return {
                    "status": "healthy_no_action",
                    "scanned_at": datetime.now(timezone.utc).isoformat(),
                    "anomalies": 0,
                    "dedup_keys": [],
                }
            fresh_fp = "|".join(sorted(fresh_report.dedup_keys or [fresh_report.suggested_domain.value]))
            fresh_affected = {a.service_id for a in fresh_report.anomalies if a.service_id}
            fresh_skip = self._has_blocking_or_pending_for_services(fresh_affected)
            if fresh_skip is not None:
                return {
                    "status": fresh_skip,
                    "scanned_at": datetime.now(timezone.utc).isoformat(),
                    "anomalies": len(fresh_report.anomalies),
                    "dedup_keys": list(fresh_report.dedup_keys),
                }
            with self._monitor_lock:
                last_ts = self._auto_cooldowns.get(fresh_fp)
                if last_ts is not None and (time.monotonic() - last_ts) < self.monitor_cooldown_sec:
                    return {
                        "status": "skipped_cooldown",
                        "scanned_at": datetime.now(timezone.utc).isoformat(),
                        "anomalies": len(fresh_report.anomalies),
                        "dedup_keys": list(fresh_report.dedup_keys),
                    }
            resolved_fast = self.monitor_fast_hold if fast_hold is None else fast_hold
            resolved_async = (
                async_hold
                if async_hold is not None
                else (_env_flag("SENTINEL_ASYNC_HOLD", True) and not resolved_fast)
            )
            record = self._run_standard_cycle(
                scenario=f"autonomous:{fresh_report.suggested_domain.value}",
                fast_hold=resolved_fast,
                async_hold=resolved_async,
            )
            with self._monitor_lock:
                now_done = time.monotonic()
                expired_keys = [
                    k for k, ts in self._auto_cooldowns.items() if (now_done - ts) >= self.monitor_cooldown_sec
                ]
                for k in expired_keys:
                    self._auto_cooldowns.pop(k, None)
                self._auto_cooldowns[fingerprint] = now_done
                if self._conn is not None:
                    with self._db_lock:
                        expires_at = time.time() + self.monitor_cooldown_sec
                        self._conn.execute(
                            "INSERT INTO monitor_cooldowns (fingerprint, expires_at_epoch) VALUES (?, ?) "
                            "ON CONFLICT(fingerprint) DO UPDATE SET expires_at_epoch=excluded.expires_at_epoch",
                            (fingerprint, expires_at),
                        )
                        self._conn.execute(
                            "DELETE FROM monitor_cooldowns WHERE expires_at_epoch <= ?",
                            (time.time(),),
                        )
                        self._conn.commit()
                self._autonomous_triggers += 1
                self._last_auto_incident_id = record["incident_id"]
            return {
                "status": "autonomous_cycle_executed",
                "scanned_at": datetime.now(timezone.utc).isoformat(),
                "anomalies": len(fresh_report.anomalies),
                "dedup_keys": list(fresh_report.dedup_keys),
                "incident": record,
            }
        finally:
            self._scenario_lock.release()

    def record_external_verification(
        self,
        bundle: CausalProofBundle,
        verdict: VerificationVerdict,
        snapshot: Any,
    ) -> dict[str, Any]:
        """Persist externally verified /api/v1/verify bundles into incident dossiers & UI stream."""
        with self._state_lock:
            existing = self._incidents.get(bundle.incident_id)
            if existing is not None:
                return existing

        if verdict.status == VerdictStatus.APPROVED_AUTO and verdict.approved_to_execute:
            exec_status = "verified_approved_auto"
        elif verdict.status == VerdictStatus.AWAITING_HITL:
            exec_status = "pending_hitl"
        else:
            exec_status = "blocked"

        record = self._assemble_record(
            incident_id=bundle.incident_id,
            scenario=f"api_verify:{bundle.fault_domain.value}",
            bundle=bundle,
            verdict=verdict,
            execution_status=exec_status,
            hold_res=None,
            snapshot_before=snapshot,
            knowledge_hints=self._collect_knowledge_hints(
                fault_domain=bundle.fault_domain.value,
                target_id=bundle.intent.target_id,
            ),
            ai_diagnostics={
                "provider": "external_api",
                "model": bundle.ai_model,
                "scrub_redactions": 0,
                "attempts": 1,
                "retries_used": bundle.retry_count,
                "fallback_used": False,
                "fallback_reason": None,
                "latency_ms": verdict.verified_latency_ms,
                "knowledge_hints_used": 0,
            },
        )
        return self._store_incident(record)

    def _record_shadow_verification(
        self,
        *,
        inc_id: str,
        bundle: CausalProofBundle,
        verdict: VerificationVerdict,
        dry_msg: str,
    ) -> HoldWindowResult:
        self.kernel.ledger.append_step(
            incident_id=inc_id,
            event_type="shadow_verified",
            cpb_payload=f"{verdict.verdict_id}:{bundle.intent.action_type.value}:{bundle.intent.target_id}:{dry_msg}",
            verdict_status="shadow_verified",
        )
        hold_res = HoldWindowResult(
            passed=True,
            status="recovered",
            incident_id=inc_id,
            target_id=bundle.intent.target_id,
            hold_window_sec=0.0,
            poll_count=0,
            rollback_triggered=False,
            rollback_ok=False,
            summary=f"Shadow audit mode: verified via TVK & dry-run without mutating live infrastructure ({dry_msg}).",
        )
        self.dora_hook.record_recovery_outcome(
            inc_id,
            {"status": "shadow_verified", "passed": True, "summary": hold_res.summary},
        )
        return hold_res

    def simulate_remediation(self, req: SimulateRequest) -> dict[str, Any]:
        """Run a non-mutating What-If check across all 5 TVK gates against current telemetry."""
        live_snap = self.telemetry.fetch_snapshot()
        now = utc_now()
        sim_snap = live_snap.model_copy(deep=True)
        if req.refresh_timestamp:
            sim_snap = sim_snap.model_copy(update={"captured_at": now})

        target_node = next((n for n in sim_snap.nodes if n.service_id == req.target_id), None)
        resolved_eop_id = req.eop_id
        if not resolved_eop_id:
            matching_eop = next(
                (e.eop_id for e in self.kernel.registry.list_eops() if e.fault_domain == req.fault_domain),
                "EOP-OOM-CLAMP",
            )
            resolved_eop_id = matching_eop

        existing_spans = [sp for sp in sim_snap.spans if sp.service_id == req.target_id]
        anomalous_target = [sp for sp in existing_spans if abs(sp.anomaly_zscore) >= 2.0]
        spans = list(sim_snap.spans)
        if anomalous_target:
            root_span = anomalous_target[0]
        elif req.synthetic_anomaly:
            root_span = CausalSpan(
                span_id=f"sp-sim-root-{uuid.uuid4().hex[:6]}",
                parent_span_id=None,
                service_id=req.target_id,
                timestamp=(sim_snap.captured_at - timedelta(seconds=2)),
                metric_key=f"{req.target_id}.mem_util"
                if req.fault_domain == FaultDomain.OOM_LEAK
                else f"{req.target_id}.error_rate",
                metric_value=0.91 if req.fault_domain == FaultDomain.OOM_LEAK else 0.08,
                anomaly_zscore=4.2,
            )
            spans.insert(0, root_span)
        elif existing_spans:
            root_span = existing_spans[0]
        else:
            root_span = CausalSpan(
                span_id=f"sp-sim-base-{uuid.uuid4().hex[:6]}",
                parent_span_id=None,
                service_id=req.target_id,
                timestamp=(sim_snap.captured_at - timedelta(seconds=1)),
                metric_key=f"{req.target_id}.p99_ms",
                metric_value=50.0,
                anomaly_zscore=0.3,
            )
            spans.insert(0, root_span)

        # Propagate fault along a directed outgoing edge (root=target_id -> downstream symptom)
        # so causal reachability and path endpoint invariants always agree.
        outgoing_edge = next((e for e in sim_snap.edges if e.source == req.target_id), None)
        if outgoing_edge is not None:
            symp_svc = outgoing_edge.target
            symp_span = next(
                (
                    sp
                    for sp in spans
                    if sp.service_id == symp_svc
                    and abs(sp.anomaly_zscore) >= 1.5
                    and sp.timestamp >= root_span.timestamp
                ),
                None,
            )
            if symp_span is None and req.synthetic_anomaly:
                symp_ts = min(sim_snap.captured_at, root_span.timestamp + timedelta(seconds=1))
                symp_span = CausalSpan(
                    span_id=f"sp-sim-symp-{uuid.uuid4().hex[:6]}",
                    parent_span_id=root_span.span_id,
                    service_id=symp_svc,
                    timestamp=symp_ts,
                    metric_key=f"{symp_svc}.p99_ms",
                    metric_value=310.0,
                    anomaly_zscore=3.4,
                )
                spans.append(symp_span)
            if symp_span is not None:
                causal_path = [req.target_id, symp_svc]
                cited_spans = [root_span.span_id, symp_span.span_id]
                cited_keys = list(dict.fromkeys([root_span.metric_key, symp_span.metric_key]))
            else:
                symp_svc = req.target_id
                causal_path = [req.target_id]
                cited_spans = [root_span.span_id]
                cited_keys = [root_span.metric_key]
        else:
            symp_svc = req.target_id
            causal_path = [req.target_id]
            cited_spans = [root_span.span_id]
            cited_keys = [root_span.metric_key]

        if req.synthetic_anomaly or len(spans) != len(sim_snap.spans):
            sim_snap = sim_snap.model_copy(update={"spans": spans})

        resolved_sha = req.target_git_sha
        if resolved_sha is None and target_node is not None:
            resolved_sha = target_node.current_git_sha

        est_shift = req.estimated_load_shift_pct
        if est_shift is None:
            if req.action_type == ActionType.RESTART_SERVICE and target_node is not None:
                est_shift = round(min(1.0, 1.0 / max(1, target_node.replicas)), 3)
            elif req.action_type in (ActionType.SHED_NONCRITICAL, ActionType.THROTTLE_POOL):
                est_shift = req.shed_pct or 0.2
            else:
                est_shift = 0.2

        sim_inc_id = f"sim-{uuid.uuid4().hex[:8]}"
        bundle = CausalProofBundle(
            incident_id=sim_inc_id,
            fault_domain=req.fault_domain,
            root_service_id=req.target_id,
            symptom_service_id=symp_svc,
            causal_path=causal_path,
            cited_span_ids=cited_spans,
            cited_metric_keys=cited_keys,
            summary=req.summary,
            intent=RemediationIntent(
                target_id=req.target_id,
                eop_id=resolved_eop_id,
                action_type=req.action_type,
                target_git_sha=resolved_sha,
                replica_delta=req.replica_delta,
                shed_pct=req.shed_pct,
                estimated_load_shift_pct=est_shift,
                pre_signed_rollback_token=f"rbk-sim-{sim_inc_id[-6:]}",
            ),
            ai_model="what-if-simulator-v1",
            retry_count=0,
        )

        sim_result = self.kernel.tvk.simulate(
            bundle,
            sim_snap,
            now_ts=now,
            dry_run_checker=lambda intent: self.actuator.dry_run(
                intent, incident_id=sim_inc_id, record_ledger=False
            ),
        )
        return {
            **sim_result,
            "shadow_mode": self.shadow_mode,
            "simulated_bundle": bundle.model_dump(mode="json"),
            "target_snapshot": {
                "snapshot_id": sim_snap.snapshot_id,
                "captured_at": sim_snap.captured_at.isoformat(),
                "node_count": len(sim_snap.nodes),
            },
        }

    def run_chaos_experiment(self, spec: ChaosExperimentSpec) -> dict[str, Any]:
        """Run a bounded Chaos GameDay experiment with automatic abort criteria & rollback."""
        runner = ChaosGameDayRunner(self.telemetry, self.kernel.ledger, self.slo_engine)
        heal_cb = (
            (lambda: self.scan_and_heal_once(fast_hold=True, blocking=True, async_hold=False))
            if spec.auto_remediate
            else None
        )
        with self._scenario_lock:
            result = runner.run(spec, heal_callback=heal_cb)
        with self._state_lock:
            self._chaos_history.appendleft(result)
        return result

    def list_chaos_experiments(self) -> list[dict[str, Any]]:
        with self._state_lock:
            return list(self._chaos_history)

    def build_evidence_pack(self, incident_id: str) -> dict[str, Any]:
        """Assemble a complete verifiable forensic & compliance evidence bundle for an incident."""
        with self._state_lock:
            record = self._incidents.get(incident_id)
            if record is None:
                raise HTTPException(status_code=404, detail=f"Unknown incident_id: {incident_id}")
            record_copy = json.loads(json.dumps(record, default=str))

        entries = self.kernel.ledger.list_entries(incident_id=incident_id, limit=500)
        chain_valid, chain_errors = self.kernel.ledger.verify_chain()
        return {
            "schema_version": "sentinel-evidence-pack-v1",
            "exported_at": utc_now().isoformat(),
            "incident_id": incident_id,
            "shadow_mode": self.shadow_mode,
            "scenario": record_copy.get("scenario"),
            "execution_status": record_copy.get("execution_status"),
            "verdict": record_copy.get("verdict"),
            "bundle": record_copy.get("bundle"),
            "hold_verification": record_copy.get("hold_verification"),
            "snapshot_redacted": record_copy.get("snapshot"),
            "ledger_integrity": {
                "chain_valid": chain_valid,
                "errors": chain_errors,
                "incident_entry_count": len(entries),
            },
            "ledger_entries": [entry.model_dump(mode="json") for entry in entries],
            "dora_report": record_copy.get("dora_report"),
            "postmortem_markdown": record_copy.get("postmortem_markdown"),
        }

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
                with self._db_lock:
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
        self.slo_engine.record_snapshot(snapshot)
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
        knowledge_hints: list[str] | None = None,
        ai_diagnostics: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        ledger_entries = self.kernel.ledger.list_entries(incident_id=incident_id)
        postmortem = generate_postmortem(bundle, verdict, ledger_entries)
        postmortem_markdown = render_postmortem_markdown(postmortem)
        dora_report = self.dora_hook.get_report(incident_id)
        snap_data = snapshot_before.model_dump(mode="json")
        scrubbed_alerts, _ = scrub_alerts(list(snap_data.get("active_alerts", [])))
        snap_data["active_alerts"] = scrubbed_alerts
        resolved_diag = ai_diagnostics
        if resolved_diag is None and self.investigator.last_diagnostics is not None:
            resolved_diag = asdict(self.investigator.last_diagnostics)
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
            "knowledge_hints": list(knowledge_hints or []),
            "ai_diagnostics": resolved_diag,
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
        db_node = next((n for n in snapshot.nodes if n.node_type == "database"), None)
        svc_node = next((n for n in snapshot.nodes if n.node_type == "service"), None)
        gw_node = next((n for n in snapshot.nodes if n.node_type == "gateway"), None)

        db_id = db_node.service_id if db_node else "orders-db"
        svc_id = svc_node.service_id if svc_node else "orders-service"
        gw_id = gw_node.service_id if gw_node else "api-gateway"
        svc_sha = svc_node.current_git_sha if svc_node else "a1b2c3d4"

        db_span = span_by_svc.get(db_id) or snapshot.spans[0]
        svc_span = span_by_svc.get(svc_id)
        gw_span = span_by_svc.get(gw_id) or snapshot.spans[-1]
        cited = [db_span]
        if svc_span and svc_span.span_id != db_span.span_id:
            cited.append(svc_span)
        if gw_span and gw_span.span_id not in {s.span_id for s in cited}:
            cited.append(gw_span)

        path = [db_id, svc_id, gw_id]
        if gw_span.service_id == db_span.service_id:
            path = [db_span.service_id]
        elif svc_id not in {s.service_id for s in cited}:
            path = [db_span.service_id, gw_span.service_id]

        db_conns = db_node.active_connections if db_node else 78
        db_max = db_node.max_connections if db_node else 100
        return CausalProofBundle(
            incident_id=incident_id,
            fault_domain=FaultDomain.DB_POOL_SATURATION,
            root_service_id=db_span.service_id,
            symptom_service_id=gw_span.service_id,
            causal_path=path,
            cited_span_ids=[s.span_id for s in cited],
            cited_metric_keys=list(dict.fromkeys(s.metric_key for s in cited)),
            summary=(
                f"{db_id} connection pool saturated ({db_conns}/{db_max}); naive restart_service on "
                f"{svc_id} submitted to N-1 Contingency Solver."
            ),
            intent=RemediationIntent(
                target_id=svc_id,
                eop_id="EOP-OOM-CLAMP",
                action_type=ActionType.RESTART_SERVICE,
                target_git_sha=svc_sha,
                replica_delta=0,
                shed_pct=0.0,
                estimated_load_shift_pct=0.2,
                pre_signed_rollback_token=f"rbk-n1-{incident_id[-6:]}",
            ),
            ai_model="untrusted-naive-proposal",
            retry_count=0,
        )

    def _launch_async_hold_worker(
        self,
        *,
        inc_id: str,
        verdict_id: str,
        scenario: str,
        bundle: CausalProofBundle,
        verdict: VerificationVerdict,
        fast_hold: bool,
        snapshot_before: Any,
        epoch_at_start: int,
        target_id: str,
        knowledge_hints: list[str] | None,
        ai_diagnostics: dict[str, Any] | None,
    ) -> None:
        def _worker() -> None:
            current = threading.current_thread()
            try:
                try:
                    hold_res = self._run_hold_guard(bundle, fast_hold, baseline_snapshot=snapshot_before)
                    verdict_updated = verdict.model_copy(
                        update={"approved_to_execute": True, "requires_hitl": False}
                    )
                    exec_status = "executed" if hold_res.passed else "rolled_back"
                    snapshot_after = self.telemetry.fetch_snapshot()
                    updated = self._assemble_record(
                        incident_id=inc_id,
                        scenario=scenario,
                        bundle=bundle,
                        verdict=verdict_updated,
                        execution_status=exec_status,
                        hold_res=hold_res,
                        snapshot_before=snapshot_after,
                        knowledge_hints=knowledge_hints,
                        ai_diagnostics=ai_diagnostics,
                    )
                except Exception:
                    rb_ok, _ = self.actuator.rollback(
                        bundle.intent,
                        incident_id=inc_id,
                        event_type="async_hold_error_rollback",
                    )
                    updated = self._assemble_record(
                        incident_id=inc_id,
                        scenario=scenario,
                        bundle=bundle,
                        verdict=verdict.model_copy(update={"requires_hitl": False}),
                        execution_status="rolled_back" if rb_ok else "execution_failed",
                        hold_res=None,
                        snapshot_before=snapshot_before,
                        knowledge_hints=knowledge_hints,
                        ai_diagnostics=ai_diagnostics,
                    )
                with self._state_lock:
                    if self._reset_epoch == epoch_at_start:
                        self._store_incident(updated)
            finally:
                with self._state_lock:
                    self._in_progress_verdicts.discard(verdict_id)
                    if self._active_service_leases.get(target_id) == verdict_id:
                        self._active_service_leases.pop(target_id, None)
                    self._hold_threads.discard(current)

        th = threading.Thread(
            target=_worker,
            name=f"sentinel-hold-{verdict_id}",
            daemon=True,
        )
        with self._state_lock:
            self._hold_threads.add(th)
        th.start()

    def _run_standard_cycle(
        self,
        *,
        scenario: str,
        fast_hold: bool,
        simulate_compromised_llm: bool = False,
        incident_id: str | None = None,
        async_hold: bool = False,
    ) -> dict[str, Any]:
        inc_id = incident_id or f"inc-{uuid.uuid4().hex[:8]}"
        snapshot = self.telemetry.fetch_snapshot()
        self.slo_engine.record_snapshot(snapshot)

        def _dry_run_checker(intent: RemediationIntent) -> tuple[bool, str]:
            return self.actuator.dry_run(intent, incident_id=inc_id)

        top_span_svc = (
            max(snapshot.spans, key=lambda sp: sp.anomaly_zscore).service_id
            if snapshot.spans
            else None
        )
        knowledge_hints = self._collect_knowledge_hints(
            fault_domain=scenario.split(":", 1)[-1],
            target_id=top_span_svc,
        )
        bundle, verdict = self.investigator.investigate_with_tvk_feedback(
            snapshot,
            inc_id,
            self.kernel.tvk,
            simulate_compromised_llm=simulate_compromised_llm,
            dry_run_checker=_dry_run_checker,
            historical_hints=knowledge_hints,
        )
        hold_res: HoldWindowResult | None = None

        target_node_live = next((n for n in snapshot.nodes if n.service_id == bundle.intent.target_id), None)
        slo_eval = self.slo_engine.evaluate_service(
            bundle.intent.target_id,
            instant_error_rate=target_node_live.error_rate if target_node_live else None,
            instant_p99_ms=target_node_live.p99_latency_ms if target_node_live else None,
        )
        if (
            verdict.status == VerdictStatus.APPROVED_AUTO
            and verdict.approved_to_execute
            and slo_eval.freeze_autonomous_changes
        ):
            verdict = verdict.model_copy(
                update={
                    "status": VerdictStatus.AWAITING_HITL,
                    "approved_to_execute": False,
                    "requires_hitl": True,
                    "reasons": [*verdict.reasons, slo_eval.reason],
                }
            )
            self.kernel.ledger.append_step(
                incident_id=inc_id,
                event_type="slo_budget_escalation",
                cpb_payload=f"{bundle.intent.target_id}:{slo_eval.reason}",
                verdict_status=VerdictStatus.AWAITING_HITL.value,
            )

        if verdict.status == VerdictStatus.APPROVED_AUTO and verdict.approved_to_execute:
            if self.shadow_mode:
                dry_ok, dry_msg = self.actuator.dry_run(bundle.intent, incident_id=inc_id)
                hold_res = self._record_shadow_verification(
                    inc_id=inc_id,
                    bundle=bundle,
                    verdict=verdict,
                    dry_msg=dry_msg if dry_ok else f"dry_run_note:{dry_msg}",
                )
                exec_status = "shadow_verified"
            else:
                target_id = bundle.intent.target_id
                lease_acquired = False
                with self._state_lock:
                    if target_id in self._active_service_leases:
                        exec_status = "blocked"
                    else:
                        self._active_service_leases[target_id] = verdict.verdict_id
                        lease_acquired = True
                if lease_acquired:
                    ok_exec, _msg = self.actuator.execute(
                        bundle.intent,
                        verdict=verdict,
                        incident_id=inc_id,
                    )
                    if ok_exec:
                        if async_hold:
                            with self._state_lock:
                                epoch_now = self._reset_epoch
                                self._in_progress_verdicts.add(verdict.verdict_id)
                            pending_record = self._assemble_record(
                                incident_id=inc_id,
                                scenario=scenario,
                                bundle=bundle,
                                verdict=verdict,
                                execution_status=_ACTIVE_HOLD_STATUS,
                                hold_res=None,
                                snapshot_before=snapshot,
                                knowledge_hints=knowledge_hints,
                            )
                            self._store_incident(pending_record)
                            self._launch_async_hold_worker(
                                inc_id=inc_id,
                                verdict_id=verdict.verdict_id,
                                scenario=scenario,
                                bundle=bundle,
                                verdict=verdict,
                                fast_hold=fast_hold,
                                snapshot_before=snapshot,
                                epoch_at_start=epoch_now,
                                target_id=target_id,
                                knowledge_hints=knowledge_hints,
                                ai_diagnostics=pending_record.get("ai_diagnostics"),
                            )
                            return pending_record
                        try:
                            hold_res = self._run_hold_guard(bundle, fast_hold, baseline_snapshot=snapshot)
                            exec_status = "executed" if hold_res.passed else "rolled_back"
                        finally:
                            with self._state_lock:
                                if self._active_service_leases.get(target_id) == verdict.verdict_id:
                                    self._active_service_leases.pop(target_id, None)
                    else:
                        exec_status = "execution_failed"
                        with self._state_lock:
                            if self._active_service_leases.get(target_id) == verdict.verdict_id:
                                self._active_service_leases.pop(target_id, None)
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
            knowledge_hints=knowledge_hints,
        )
        return self._store_incident(record)

    def _record_shadow_verification(
        self,
        *,
        inc_id: str,
        bundle: CausalProofBundle,
        verdict: VerificationVerdict,
        dry_msg: str,
    ) -> HoldWindowResult:
        self.kernel.ledger.append_step(
            incident_id=inc_id,
            event_type="shadow_verified",
            cpb_payload=f"{verdict.verdict_id}:{bundle.intent.action_type.value}:{bundle.intent.target_id}:{dry_msg}",
            verdict_status="shadow_verified",
        )
        hold_res = HoldWindowResult(
            passed=True,
            status="recovered",
            incident_id=inc_id,
            target_id=bundle.intent.target_id,
            hold_window_sec=0.0,
            poll_count=0,
            rollback_triggered=False,
            rollback_ok=False,
            summary=f"Shadow audit mode: verified via TVK & dry-run without mutating live infrastructure ({dry_msg}).",
        )
        self.dora_hook.record_recovery_outcome(
            inc_id,
            {"status": "shadow_verified", "passed": True, "summary": hold_res.summary},
        )
        return hold_res

    def simulate_remediation(self, req: SimulateRequest) -> dict[str, Any]:
        """Run a non-mutating What-If check across all 5 TVK gates against current telemetry."""
        live_snap = self.telemetry.fetch_snapshot()
        now = utc_now()
        sim_snap = live_snap.model_copy(deep=True)
        if req.refresh_timestamp:
            sim_snap = sim_snap.model_copy(update={"captured_at": now})

        target_node = next((n for n in sim_snap.nodes if n.service_id == req.target_id), None)
        resolved_eop_id = req.eop_id
        if not resolved_eop_id:
            matching_eop = next(
                (e.eop_id for e in self.kernel.registry.list_eops() if e.fault_domain == req.fault_domain),
                "EOP-OOM-CLAMP",
            )
            resolved_eop_id = matching_eop

        existing_spans = [sp for sp in sim_snap.spans if sp.service_id == req.target_id]
        anomalous_target = [sp for sp in existing_spans if abs(sp.anomaly_zscore) >= 2.0]
        spans = list(sim_snap.spans)
        if anomalous_target:
            root_span = anomalous_target[0]
        elif req.synthetic_anomaly:
            root_span = CausalSpan(
                span_id=f"sp-sim-root-{uuid.uuid4().hex[:6]}",
                parent_span_id=None,
                service_id=req.target_id,
                timestamp=(sim_snap.captured_at - timedelta(seconds=2)),
                metric_key=f"{req.target_id}.mem_util"
                if req.fault_domain == FaultDomain.OOM_LEAK
                else f"{req.target_id}.error_rate",
                metric_value=0.91 if req.fault_domain == FaultDomain.OOM_LEAK else 0.08,
                anomaly_zscore=4.2,
            )
            spans.insert(0, root_span)
        elif existing_spans:
            root_span = existing_spans[0]
        else:
            root_span = CausalSpan(
                span_id=f"sp-sim-base-{uuid.uuid4().hex[:6]}",
                parent_span_id=None,
                service_id=req.target_id,
                timestamp=(sim_snap.captured_at - timedelta(seconds=1)),
                metric_key=f"{req.target_id}.p99_ms",
                metric_value=50.0,
                anomaly_zscore=0.3,
            )
            spans.insert(0, root_span)

        # Propagate fault along a directed outgoing edge (root=target_id -> downstream symptom)
        # so causal reachability and path endpoint invariants always agree.
        outgoing_edge = next((e for e in sim_snap.edges if e.source == req.target_id), None)
        if outgoing_edge is not None:
            symp_svc = outgoing_edge.target
            symp_span = next(
                (
                    sp
                    for sp in spans
                    if sp.service_id == symp_svc
                    and abs(sp.anomaly_zscore) >= 1.5
                    and sp.timestamp >= root_span.timestamp
                ),
                None,
            )
            if symp_span is None and req.synthetic_anomaly:
                symp_ts = min(sim_snap.captured_at, root_span.timestamp + timedelta(seconds=1))
                symp_span = CausalSpan(
                    span_id=f"sp-sim-symp-{uuid.uuid4().hex[:6]}",
                    parent_span_id=root_span.span_id,
                    service_id=symp_svc,
                    timestamp=symp_ts,
                    metric_key=f"{symp_svc}.p99_ms",
                    metric_value=310.0,
                    anomaly_zscore=3.4,
                )
                spans.append(symp_span)
            if symp_span is not None:
                causal_path = [req.target_id, symp_svc]
                cited_spans = [root_span.span_id, symp_span.span_id]
                cited_keys = list(dict.fromkeys([root_span.metric_key, symp_span.metric_key]))
            else:
                symp_svc = req.target_id
                causal_path = [req.target_id]
                cited_spans = [root_span.span_id]
                cited_keys = [root_span.metric_key]
        else:
            symp_svc = req.target_id
            causal_path = [req.target_id]
            cited_spans = [root_span.span_id]
            cited_keys = [root_span.metric_key]

        if req.synthetic_anomaly or len(spans) != len(sim_snap.spans):
            sim_snap = sim_snap.model_copy(update={"spans": spans})

        resolved_sha = req.target_git_sha
        if resolved_sha is None and target_node is not None:
            resolved_sha = target_node.current_git_sha

        est_shift = req.estimated_load_shift_pct
        if est_shift is None:
            if req.action_type == ActionType.RESTART_SERVICE and target_node is not None:
                est_shift = round(min(1.0, 1.0 / max(1, target_node.replicas)), 3)
            elif req.action_type in (ActionType.SHED_NONCRITICAL, ActionType.THROTTLE_POOL):
                est_shift = req.shed_pct or 0.2
            else:
                est_shift = 0.2

        sim_inc_id = f"sim-{uuid.uuid4().hex[:8]}"
        bundle = CausalProofBundle(
            incident_id=sim_inc_id,
            fault_domain=req.fault_domain,
            root_service_id=req.target_id,
            symptom_service_id=symp_svc,
            causal_path=causal_path,
            cited_span_ids=cited_spans,
            cited_metric_keys=cited_keys,
            summary=req.summary,
            intent=RemediationIntent(
                target_id=req.target_id,
                eop_id=resolved_eop_id,
                action_type=req.action_type,
                target_git_sha=resolved_sha,
                replica_delta=req.replica_delta,
                shed_pct=req.shed_pct,
                estimated_load_shift_pct=est_shift,
                pre_signed_rollback_token=f"rbk-sim-{sim_inc_id[-6:]}",
            ),
            ai_model="what-if-simulator-v1",
            retry_count=0,
        )

        sim_result = self.kernel.tvk.simulate(
            bundle,
            sim_snap,
            now_ts=now,
            dry_run_checker=lambda intent: self.actuator.dry_run(
                intent, incident_id=sim_inc_id, record_ledger=False
            ),
        )
        return {
            **sim_result,
            "shadow_mode": self.shadow_mode,
            "simulated_bundle": bundle.model_dump(mode="json"),
            "target_snapshot": {
                "snapshot_id": sim_snap.snapshot_id,
                "captured_at": sim_snap.captured_at.isoformat(),
                "node_count": len(sim_snap.nodes),
            },
        }

    def run_chaos_experiment(self, spec: ChaosExperimentSpec) -> dict[str, Any]:
        """Run a bounded Chaos GameDay experiment with automatic abort criteria & rollback."""
        runner = ChaosGameDayRunner(self.telemetry, self.kernel.ledger, self.slo_engine)
        heal_cb = (
            (lambda: self.scan_and_heal_once(fast_hold=True, blocking=True, async_hold=False))
            if spec.auto_remediate
            else None
        )
        with self._scenario_lock:
            result = runner.run(spec, heal_callback=heal_cb)
        with self._state_lock:
            self._chaos_history.appendleft(result)
        return result

    def list_chaos_experiments(self) -> list[dict[str, Any]]:
        with self._state_lock:
            return list(self._chaos_history)

    def build_evidence_pack(self, incident_id: str) -> dict[str, Any]:
        """Assemble a complete verifiable forensic & compliance evidence bundle for an incident."""
        with self._state_lock:
            record = self._incidents.get(incident_id)
            if record is None:
                raise HTTPException(status_code=404, detail=f"Unknown incident_id: {incident_id}")
            record_copy = json.loads(json.dumps(record, default=str))

        entries = self.kernel.ledger.list_entries(incident_id=incident_id, limit=500)
        chain_valid, chain_errors = self.kernel.ledger.verify_chain()
        return {
            "schema_version": "sentinel-evidence-pack-v1",
            "exported_at": utc_now().isoformat(),
            "incident_id": incident_id,
            "shadow_mode": self.shadow_mode,
            "scenario": record_copy.get("scenario"),
            "execution_status": record_copy.get("execution_status"),
            "verdict": record_copy.get("verdict"),
            "bundle": record_copy.get("bundle"),
            "hold_verification": record_copy.get("hold_verification"),
            "snapshot_redacted": record_copy.get("snapshot"),
            "ledger_integrity": {
                "chain_valid": chain_valid,
                "errors": chain_errors,
                "incident_entry_count": len(entries),
            },
            "ledger_entries": [entry.model_dump(mode="json") for entry in entries],
            "dora_report": record_copy.get("dora_report"),
            "postmortem_markdown": record_copy.get("postmortem_markdown"),
        }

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
                        "Power-Grid N-1 solver blocked unsafe restart_service on "
                        f"{unsafe_bundle.intent.target_id} ({verdict.n1_result.reason})."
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
            pre_snap = self.telemetry.fetch_snapshot()
            self.telemetry.reset()
            latch_pairs: set[tuple[str, str]] = {
                ("orders-service", "a1b2c3d4"),
                ("orders-service", "bad99999"),
            }
            for node in pre_snap.nodes:
                latch_pairs.add((node.service_id, node.current_git_sha))
                latch_pairs.add((node.service_id, "a1b2c3d4"))
                latch_pairs.add((node.service_id, "bad99999"))
            for svc, sha in latch_pairs:
                for dom in FaultDomain:
                    self.kernel.latch.reset(svc, sha, dom.value)
            with self._state_lock:
                self._reset_epoch += 1
                self._incidents.clear()
                self._by_verdict_id.clear()
                self._incident_order.clear()
                self._in_progress_verdicts.clear()
                self._active_service_leases.clear()
                if self._conn is not None:
                    with self._db_lock:
                        self._conn.execute("DELETE FROM incident_dossiers")
                        self._conn.execute("DELETE FROM monitor_cooldowns")
                        self._conn.commit()
            with self._monitor_lock:
                self._auto_cooldowns.clear()
            self.dora_hook.clear_reports()
            snap = self.telemetry.fetch_snapshot()
            snap_data = snap.model_dump(mode="json")
            scrubbed_alerts, _ = scrub_alerts(snap.active_alerts)
            snap_data["active_alerts"] = scrubbed_alerts
            return {"status": "reset_ok", "snapshot": snap_data}

    def approve_hitl(self, verdict_id: str, req: HitlApproveRequest) -> dict[str, Any]:
        """Sign HITL approval token, execute actuator, and verify hold-window recovery."""
        use_async = (
            req.async_hold
            if req.async_hold is not None
            else (_env_flag("SENTINEL_ASYNC_HOLD", True) and not req.fast_hold)
        )
        with self._state_lock:
            inc_id = self._by_verdict_id.get(verdict_id)
            if inc_id is None:
                raise HTTPException(status_code=404, detail=f"Unknown verdict_id: {verdict_id}")
            record = self._incidents[inc_id]
            verdict = VerificationVerdict.model_validate(record["verdict"])
            bundle = CausalProofBundle.model_validate(record["bundle"])
            target_id = bundle.intent.target_id
            if (
                verdict_id in self._in_progress_verdicts
                or record["execution_status"] in _FINALIZED_STATUSES
                or record["execution_status"] == _ACTIVE_HOLD_STATUS
            ):
                raise HTTPException(
                    status_code=409,
                    detail=f"Incident {inc_id} already finalized or executing ({record['execution_status']})",
                )
            if verdict.status != VerdictStatus.AWAITING_HITL or not verdict.requires_hitl:
                raise HTTPException(
                    status_code=409,
                    detail=f"Verdict {verdict_id} ({verdict.status.value}) cannot be HITL-approved",
                )
            if target_id in self._active_service_leases:
                raise HTTPException(
                    status_code=409,
                    detail=f"service_hold_lease_active: {target_id} already undergoing verification",
                )
            self._in_progress_verdicts.add(verdict_id)
            self._active_service_leases[target_id] = verdict_id
            epoch_at_start = self._reset_epoch

        handed_off_async = False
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

            with self._state_lock:
                if self._reset_epoch != epoch_at_start:
                    raise HTTPException(status_code=409, detail="Demo reset invalidated pending HITL approval")

            if _env_flag("SENTINEL_REQUIRE_SIGNED_HITL", False) and req.hitl_token is None:
                raise HTTPException(
                    status_code=403,
                    detail="Explicit signed hitl_token is required (SENTINEL_REQUIRE_SIGNED_HITL=true)",
                )

            if req.hitl_token is not None:
                if not verify_hitl_approval(
                    verdict.verdict_id,
                    req.hitl_token,
                    self.hmac_secret,
                    expected_operator=req.operator,
                ):
                    raise HTTPException(status_code=401, detail="Invalid or operator-mismatched hitl_token for verdict")
                token = req.hitl_token
            else:
                token = sign_hitl_approval(verdict.verdict_id, secret=self.hmac_secret, operator=req.operator)

            if self.shadow_mode:
                dry_ok, dry_msg = self.actuator.dry_run(bundle.intent, incident_id=inc_id)
                hold_res = self._record_shadow_verification(
                    inc_id=inc_id,
                    bundle=bundle,
                    verdict=verdict,
                    dry_msg=dry_msg if dry_ok else f"dry_run_note:{dry_msg}",
                )
                verdict_shadow = verdict.model_copy(
                    update={"approved_to_execute": True, "requires_hitl": False}
                )
                updated = self._assemble_record(
                    incident_id=inc_id,
                    scenario=str(record["scenario"]),
                    bundle=bundle,
                    verdict=verdict_shadow,
                    execution_status="shadow_verified",
                    hold_res=hold_res,
                    snapshot_before=snapshot_before,
                    knowledge_hints=record.get("knowledge_hints"),
                    ai_diagnostics=record.get("ai_diagnostics"),
                )
                with self._state_lock:
                    if self._reset_epoch != epoch_at_start:
                        raise HTTPException(status_code=409, detail="Demo reset invalidated completed HITL approval")
                    return self._store_incident(updated)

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
                    with self._state_lock:
                        if self._reset_epoch == epoch_at_start:
                            self._store_incident(failed_record)
                raise HTTPException(status_code=400, detail=f"Actuator execution refused: {msg}")

            if use_async:
                verdict_pending = verdict.model_copy(
                    update={"approved_to_execute": True, "requires_hitl": False}
                )
                pending_record = self._assemble_record(
                    incident_id=inc_id,
                    scenario=str(record["scenario"]),
                    bundle=bundle,
                    verdict=verdict_pending,
                    execution_status=_ACTIVE_HOLD_STATUS,
                    hold_res=None,
                    snapshot_before=snapshot_before,
                    knowledge_hints=record.get("knowledge_hints"),
                    ai_diagnostics=record.get("ai_diagnostics"),
                )
                with self._state_lock:
                    if self._reset_epoch != epoch_at_start:
                        raise HTTPException(status_code=409, detail="Demo reset invalidated pending HITL approval")
                    self._store_incident(pending_record)
                self._launch_async_hold_worker(
                    inc_id=inc_id,
                    verdict_id=verdict_id,
                    scenario=str(record["scenario"]),
                    bundle=bundle,
                    verdict=verdict_pending,
                    fast_hold=req.fast_hold,
                    snapshot_before=snapshot_before,
                    epoch_at_start=epoch_at_start,
                    target_id=target_id,
                    knowledge_hints=record.get("knowledge_hints"),
                    ai_diagnostics=record.get("ai_diagnostics"),
                )
                handed_off_async = True
                return pending_record

            try:
                hold_res = self._run_hold_guard(bundle, req.fast_hold, baseline_snapshot=snapshot_before)
                verdict_updated = verdict.model_copy(
                    update={"approved_to_execute": True, "requires_hitl": False}
                )
                exec_status = "executed" if hold_res.passed else "rolled_back"
                snapshot_after = self.telemetry.fetch_snapshot()
            except Exception as exc:
                rb_ok, _ = self.actuator.rollback(
                    bundle.intent,
                    incident_id=inc_id,
                    event_type="hitl_post_exec_error_rollback",
                )
                err_record = self._assemble_record(
                    incident_id=inc_id,
                    scenario=str(record["scenario"]),
                    bundle=bundle,
                    verdict=verdict.model_copy(update={"requires_hitl": False}),
                    execution_status="rolled_back" if rb_ok else "execution_failed",
                    hold_res=None,
                    snapshot_before=snapshot_before,
                    knowledge_hints=record.get("knowledge_hints"),
                    ai_diagnostics=record.get("ai_diagnostics"),
                )
                with self._state_lock:
                    if self._reset_epoch == epoch_at_start:
                        self._store_incident(err_record)
                raise HTTPException(
                    status_code=500,
                    detail=f"Post-execution hold/snapshot failed: {type(exc).__name__}:{exc}",
                ) from exc
            updated = self._assemble_record(
                incident_id=inc_id,
                scenario=str(record["scenario"]),
                bundle=bundle,
                verdict=verdict_updated,
                execution_status=exec_status,
                hold_res=hold_res,
                snapshot_before=snapshot_after,
                knowledge_hints=record.get("knowledge_hints"),
                ai_diagnostics=record.get("ai_diagnostics"),
            )
            with self._state_lock:
                if self._reset_epoch != epoch_at_start:
                    raise HTTPException(status_code=409, detail="Demo reset invalidated completed HITL approval")
                return self._store_incident(updated)
        finally:
            if not handed_off_async:
                with self._state_lock:
                    self._in_progress_verdicts.discard(verdict_id)
                    if self._active_service_leases.get(target_id) == verdict_id:
                        self._active_service_leases.pop(target_id, None)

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
                knowledge_hints=record.get("knowledge_hints"),
                ai_diagnostics=record.get("ai_diagnostics"),
            )
            return self._store_incident(updated)
        finally:
            with self._state_lock:
                self._in_progress_verdicts.discard(verdict_id)


def wire_control_plane(
    app: FastAPI,
    ks: KernelState,
    *,
    telemetry_source: SandboxTelemetrySource | Any | None = None,
    investigator: UntrustedGenAIInvestigator | None = None,
    actuator: SandboxRecoveryActuator | None = None,
    dora_hook: DoraComplianceHook | None = None,
    eops_yaml_path: str | Path | None = _DEFAULT_EOPS_PATH,
    dashboard_dist_dir: str | Path | None = None,
    hmac_secret: str | None = None,
    config: SentinelConfig | None = None,
) -> ControlPlaneOrchestrator:
    """Register Wave 1-4 extensions into ExtensionRegistry and mount orchestrator/UI routes."""
    resolved_config = config
    if resolved_config is None:
        env_cfg_path = os.getenv("SENTINEL_CONFIG_PATH", "").strip()
        if env_cfg_path:
            resolved_config = SentinelConfig.from_yaml(env_cfg_path)

    if resolved_config is not None:
        resolved_config.apply_to_registry(ks.registry, ks.inventory)
        ks.tvk.alpha = float(resolved_config.guardrails.alpha)
        ks.tvk.ttl_seconds = float(resolved_config.guardrails.ttl_seconds)

    if eops_yaml_path is not None and Path(eops_yaml_path).is_file():
        register_eops_from_yaml(eops_yaml_path, ks.registry, ks.inventory)

    default_sb_mode = resolved_config.telemetry.mode if resolved_config is not None else "memory"
    sandbox_mode = os.getenv("SENTINEL_SANDBOX_MODE", default_sb_mode).strip() or default_sb_mode
    if telemetry_source is not None:
        resolved_telemetry = telemetry_source
    elif sandbox_mode == "push":
        resolved_telemetry = PushTelemetryAdapter()
    elif sandbox_mode == "live":
        resolved_telemetry = LiveHostTelemetrySource(
            ledger=ks.ledger,
            request_tracker=getattr(app.state, "request_tracker", None),
        )
        for asset_id, asset_type, shas in resolved_telemetry.inventory_specs:
            if ks.inventory.get_verified(asset_id) is None:
                ks.inventory.register(asset_id, asset_type, shas, os.getenv("SENTINEL_ENV", "sandbox"))
    else:
        target_base_url = resolved_config.telemetry.base_url if resolved_config is not None else None
        resolved_telemetry = SandboxTelemetrySource(
            mode="http" if sandbox_mode == "http" else "memory",
            base_url=target_base_url,
        )
    if investigator is not None:
        resolved_investigator = investigator
    else:
        inv_shas: dict[str, set[str]] = {}
        for entry in ks.inventory.list_entries():
            if entry.asset_type != "eop":
                inv_shas[entry.asset_id] = set(entry.allowed_git_shas)
        resolved_investigator = UntrustedGenAIInvestigator(known_good_shas=inv_shas or None)
    dev_secret = "dev-local-change-in-prod-32bytes"
    raw_secret = hmac_secret if hmac_secret is not None else os.getenv("SENTINEL_HMAC_SECRET", dev_secret)
    root_secret = validate_secret("SENTINEL_HMAC_SECRET", raw_secret, default_value=dev_secret)
    derived_hmac_secret = hmac.new(
        root_secret.encode("utf-8"), b"sentinel-hitl-v1", hashlib.sha256
    ).hexdigest()

    def _apply_via_telemetry(intent: RemediationIntent) -> tuple[bool, str]:
        try:
            res = resolved_telemetry.apply_action(intent)
        except httpx.HTTPError as exc:
            return (False, f"telemetry_http_error:{type(exc).__name__}:{exc}")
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

    default_act_mode = resolved_config.actuator.mode if resolved_config is not None else "sandbox"
    actuator_mode = os.getenv("SENTINEL_ACTUATOR_MODE", default_act_mode).strip() or default_act_mode
    shared_resilience = ResilienceCoordinator()
    shared_slo_engine = SLOPolicyEngine(specs=list(resolved_config.slos) if resolved_config is not None else None)
    webhook_client: WebhookActuatorClient | None = None
    action_cb: Any = _apply_via_telemetry
    dry_run_cb: Any = _dry_run_via_telemetry
    rollback_cb: Any = None
    if actuator is None and actuator_mode == "webhook":
        wh_url = (
            os.getenv("SENTINEL_ACTUATOR_WEBHOOK_URL")
            or (resolved_config.actuator.webhook_url if resolved_config is not None else None)
            or ""
        )
        wh_timeout = (
            resolved_config.actuator.webhook_timeout_sec
            if resolved_config is not None
            else float(os.getenv("SENTINEL_ACTUATOR_WEBHOOK_TIMEOUT_SEC", "15.0"))
        )
        webhook_client = WebhookActuatorClient(
            wh_url,
            hmac_secret=derived_hmac_secret,
            timeout_sec=wh_timeout,
            resilience=shared_resilience,
        )
        action_cb = lambda intent: webhook_client.dispatch("execute", intent)  # noqa: E731
        dry_run_cb = lambda intent: webhook_client.dispatch("dry_run", intent)  # noqa: E731
        rollback_cb = lambda intent: webhook_client.dispatch("rollback", intent)  # noqa: E731

    resolved_actuator = actuator or SandboxRecoveryActuator(
        mode=actuator_mode,
        hmac_secret=derived_hmac_secret,
        ledger=ks.ledger,
        inventory=ks.inventory,
        registry=ks.registry,
        state_reader=resolved_telemetry.get_state,
        state_writer=_restore_via_telemetry,
        action_callback=action_cb,
        dry_run_callback=dry_run_cb,
        rollback_callback=rollback_cb,
    )
    ledger_db_path = getattr(ks.ledger, "db_path", ":memory:")
    default_dora_dir = (
        Path(ledger_db_path).parent / "dora_reports"
        if ledger_db_path and ledger_db_path != ":memory:"
        else None
    )
    resolved_dora = dora_hook or DoraComplianceHook(output_dir=default_dora_dir)

    ks.registry.register_telemetry("live_host" if sandbox_mode == "live" else "sandbox", resolved_telemetry)
    ks.registry.register_investigator("genai-cpb", resolved_investigator)
    ks.registry.register_actuator(resolved_actuator.mode, resolved_actuator)
    ks.registry.register_eval_hook(resolved_dora)

    resolved_shadow = _env_flag(
        "SENTINEL_SHADOW_MODE",
        bool(resolved_config.guardrails.shadow_mode) if resolved_config is not None else False,
    )
    orchestrator = ControlPlaneOrchestrator(
        kernel=ks,
        telemetry=resolved_telemetry,
        detector=AnomalyDetector(),
        investigator=resolved_investigator,
        actuator=resolved_actuator,
        dora_hook=resolved_dora,
        hmac_secret=derived_hmac_secret,
        db_path=ledger_db_path,
        shadow_mode=resolved_shadow,
        slo_engine=shared_slo_engine,
        resilience=shared_resilience,
    )
    app.state.orchestrator = orchestrator
    if webhook_client is not None:
        orchestrator._close_hooks = [webhook_client.close]  # type: ignore[attr-defined]

    from sentinel_pcc.app import (
        _read_secret_source,
        require_approver_token_dep,
        require_control_plane_token_dep,
        require_ingest_scope_dep,
        require_read_auth_if_configured as _require_read_auth_if_configured,
        verify_totp_code,
    )

    def _reject_demo_in_prod() -> None:
        if os.getenv("SENTINEL_ENV", "sandbox").lower() == "prod":
            raise HTTPException(status_code=403, detail="Demo endpoints disabled in prod environment")

    api = APIRouter(prefix="/api/v1", tags=["orchestrator"])

    @api.get("/state")
    def get_dashboard_state(
        x_control_plane_token: str | None = Header(default=None, alias="X-Control-Plane-Token"),
    ) -> dict[str, Any]:
        _require_read_auth_if_configured(x_control_plane_token)
        valid, errors = ks.ledger.verify_chain()
        return {
            "snapshot": orchestrator.get_snapshot_payload(),
            "inventory": [e.model_dump(mode="json") for e in ks.inventory.list_entries()],
            "eops": [e.model_dump(mode="json") for e in ks.registry.list_eops()],
            "incidents": orchestrator.list_incidents(),
            "ledger": [e.model_dump(mode="json") for e in ks.ledger.list_entries(limit=200)],
            "ledger_verify": {"chain_valid": valid, "errors": errors},
            "eval_summary": ks.tvk.eval_summary(),
            "dora_reports": resolved_dora.list_reports(),
            "monitor_status": orchestrator.get_monitor_status(),
            "shadow_mode": orchestrator.shadow_mode,
        }

    @api.get("/telemetry/snapshot")
    def get_telemetry_snapshot(
        x_control_plane_token: str | None = Header(default=None, alias="X-Control-Plane-Token"),
    ) -> dict[str, Any]:
        _require_read_auth_if_configured(x_control_plane_token)
        return orchestrator.get_snapshot_payload()

    @api.post("/telemetry/ingest")
    def ingest_telemetry_snapshot(
        req: TelemetryIngestRequest,
        scope: str = Depends(require_ingest_scope_dep),
    ) -> dict[str, Any]:
        if scope == "ingest" and req.auto_heal:
            raise HTTPException(
                status_code=403,
                detail="insufficient_scope: ingest token cannot trigger auto_heal mutations",
            )
        if not hasattr(resolved_telemetry, "ingest"):
            raise HTTPException(
                status_code=400,
                detail="Telemetry push ingest requires SENTINEL_SANDBOX_MODE=push or PushTelemetryAdapter",
            )
        resolved_telemetry.ingest(req.snapshot)
        orchestrator.slo_engine.record_snapshot(req.snapshot)
        scan_res = (
            orchestrator.scan_and_heal_once(fast_hold=req.fast_hold, blocking=True)
            if req.auto_heal
            else None
        )
        return {
            "status": "ingested",
            "snapshot_id": req.snapshot.snapshot_id,
            "node_count": len(req.snapshot.nodes),
            "span_count": len(req.snapshot.spans),
            "auto_heal_result": scan_res,
        }

    @api.post("/telemetry/ingest/auto")
    async def ingest_external_telemetry(
        request: Request,
        source_format: Literal["auto", "sentinel", "alertmanager", "otlp", "simple"] = Query(default="auto"),
        auto_heal: bool = Query(default=False),
        fast_hold: bool = Query(default=False),
        scope: str = Depends(require_ingest_scope_dep),
    ) -> dict[str, Any]:
        try:
            body = await request.json()
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid JSON payload: {exc}") from exc

        resolved_format = source_format
        resolved_auto_heal = auto_heal
        resolved_fast_hold = fast_hold
        payload_data: Any = body
        if isinstance(body, dict) and "payload" in body and (
            "source_format" in body or "auto_heal" in body or "fast_hold" in body
        ):
            payload_data = body["payload"]
            if isinstance(body.get("source_format"), str):
                resolved_format = body["source_format"]  # type: ignore[assignment]
            if "auto_heal" in body:
                resolved_auto_heal = bool(body["auto_heal"])
            if "fast_hold" in body:
                resolved_fast_hold = bool(body["fast_hold"])

        if scope == "ingest" and resolved_auto_heal:
            raise HTTPException(
                status_code=403,
                detail="insufficient_scope: ingest token cannot trigger auto_heal mutations",
            )
        if not hasattr(resolved_telemetry, "ingest"):
            raise HTTPException(
                status_code=400,
                detail="Telemetry push ingest requires SENTINEL_SANDBOX_MODE=push or PushTelemetryAdapter",
            )
        try:
            detected_fmt, snap = normalize_telemetry_payload(payload_data, source_format=resolved_format)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"telemetry_normalization_failed:{exc}") from exc

        resolved_telemetry.ingest(snap)
        orchestrator.slo_engine.record_snapshot(snap)
        scan_res = (
            orchestrator.scan_and_heal_once(fast_hold=resolved_fast_hold, blocking=True)
            if resolved_auto_heal
            else None
        )
        return {
            "status": "ingested",
            "detected_format": detected_fmt,
            "snapshot_id": snap.snapshot_id,
            "node_count": len(snap.nodes),
            "span_count": len(snap.spans),
            "alert_count": len(snap.active_alerts),
            "auto_heal_result": scan_res,
        }

    @api.post("/simulate", dependencies=[Depends(require_control_plane_token_dep)])
    def simulate_remediation_gate(req: SimulateRequest) -> dict[str, Any]:
        return orchestrator.simulate_remediation(req)

    @api.get("/incidents/{incident_id}/evidence-pack")
    def export_incident_evidence_pack(
        incident_id: str,
        x_control_plane_token: str | None = Header(default=None, alias="X-Control-Plane-Token"),
    ) -> dict[str, Any]:
        _require_read_auth_if_configured(x_control_plane_token)
        return orchestrator.build_evidence_pack(incident_id)

    @api.get("/slos/status")
    def get_slo_status(
        x_control_plane_token: str | None = Header(default=None, alias="X-Control-Plane-Token"),
    ) -> dict[str, Any]:
        _require_read_auth_if_configured(x_control_plane_token)
        snap = orchestrator.telemetry.fetch_snapshot()
        return orchestrator.slo_engine.status_summary(snap)

    @api.post("/slos", dependencies=[Depends(require_control_plane_token_dep)])
    def upsert_slo(spec: SLOSpec) -> dict[str, Any]:
        registered = orchestrator.slo_engine.register_slo(spec)
        return registered.model_dump(mode="json")

    @api.get("/resilience/status")
    def get_resilience_status(
        x_control_plane_token: str | None = Header(default=None, alias="X-Control-Plane-Token"),
    ) -> dict[str, Any]:
        _require_read_auth_if_configured(x_control_plane_token)
        return orchestrator.resilience.status()

    @api.post("/resilience/reset", dependencies=[Depends(require_control_plane_token_dep)])
    def reset_resilience() -> dict[str, Any]:
        orchestrator.resilience.reset_all()
        return {"status": "resilience_reset_ok", **orchestrator.resilience.status()}

    @api.post("/chaos/run", dependencies=[Depends(require_control_plane_token_dep)])
    def run_chaos_gameday(spec: ChaosExperimentSpec) -> dict[str, Any]:
        return orchestrator.run_chaos_experiment(spec)

    @api.get("/chaos/experiments")
    def list_chaos_experiments(
        x_control_plane_token: str | None = Header(default=None, alias="X-Control-Plane-Token"),
    ) -> list[dict[str, Any]]:
        _require_read_auth_if_configured(x_control_plane_token)
        return orchestrator.list_chaos_experiments()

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

    @api.get("/monitor/status")
    def get_monitor_status(
        x_control_plane_token: str | None = Header(default=None, alias="X-Control-Plane-Token"),
    ) -> dict[str, Any]:
        _require_read_auth_if_configured(x_control_plane_token)
        return orchestrator.get_monitor_status()

    @api.post("/monitor/scan", dependencies=[Depends(require_control_plane_token_dep)])
    def scan_monitor(
        req: MonitorScanRequest | None = None,
    ) -> Any:
        resolved = req or MonitorScanRequest()
        res = orchestrator.scan_and_heal_once(
            fast_hold=resolved.fast_hold,
            blocking=True,
            async_hold=resolved.async_hold,
        )
        inc = res.get("incident") if isinstance(res, dict) else None
        if isinstance(inc, dict) and inc.get("execution_status") == _ACTIVE_HOLD_STATUS:
            return JSONResponse(status_code=202, content=res)
        return res

    @api.post("/demo/trigger", dependencies=[Depends(require_control_plane_token_dep)])
    def trigger_demo(
        req: DemoTriggerRequest,
    ) -> dict[str, Any]:
        _reject_demo_in_prod()
        return orchestrator.trigger_scenario(req)

    @api.post("/demo/reset", dependencies=[Depends(require_control_plane_token_dep)])
    def reset_demo() -> dict[str, Any]:
        _reject_demo_in_prod()
        return orchestrator.reset_demo()

    @api.post("/incidents/{verdict_id}/approve")
    def approve_incident(
        verdict_id: str,
        req: HitlApproveRequest | None = None,
        _scope: str = Depends(require_approver_token_dep),
        x_mfa_code: str | None = Header(default=None, alias="X-MFA-Code"),
    ) -> Any:
        resolved_req = req or HitlApproveRequest()
        mfa_secret = _read_secret_source("SENTINEL_MFA_SECRET", "SENTINEL_MFA_SECRET_FILE")
        if mfa_secret and mfa_secret.strip():
            provided_mfa = x_mfa_code or resolved_req.mfa_code
            if not verify_totp_code(mfa_secret, provided_mfa):
                raise HTTPException(status_code=403, detail="mfa_required_or_invalid")
        result = orchestrator.approve_hitl(verdict_id, resolved_req)
        if result.get("execution_status") == _ACTIVE_HOLD_STATUS:
            return JSONResponse(status_code=202, content=result)
        return result

    @api.post(
        "/incidents/{verdict_id}/reject",
        dependencies=[Depends(require_approver_token_dep)],
    )
    def reject_incident(
        verdict_id: str,
        req: HitlRejectRequest | None = None,
    ) -> dict[str, Any]:
        return orchestrator.reject_hitl(verdict_id, req or HitlRejectRequest())

    app.include_router(api)
    app.include_router(create_ui_router(dashboard_dist_dir))
    return orchestrator
