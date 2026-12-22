"""Orchestration engine coordinating telemetry, GenAI, TVK, remediation, and live state."""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
import time
import uuid
from collections import deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any

import httpx
from fastapi import HTTPException

from sentinel_pcc.api_schemas import (
    DemoTriggerRequest,
    HitlApproveRequest,
    HitlRejectRequest,
    SimulateRequest,
    _env_flag,
    _sanitize_operator_reason,
)
from sentinel_pcc.chaos import ChaosExperimentSpec, ChaosGameDayRunner
from sentinel_pcc.contracts import (
    ActionType,
    CausalProofBundle,
    CausalSpan,
    EvalScorecard,
    FaultDomain,
    RemediationIntent,
    VerdictStatus,
    VerificationVerdict,
    utc_now,
)
from sentinel_pcc.db import acquire_sqlite, release_sqlite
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
    sign_hitl_approval,
    verify_hitl_approval,
    verify_recovery_and_guard,
)
from sentinel_pcc.resilience import ResilienceCoordinator
from sentinel_pcc.runtime_caps import inspect_runtime_capabilities
from sentinel_pcc.slo import SLOPolicyEngine
from sentinel_pcc.telemetry import SandboxTelemetrySource, detect_anomalies
from sentinel_pcc.telemetry.anomaly import AnomalyDetector

if TYPE_CHECKING:
    from sentinel_pcc.app import KernelState

_FINALIZED_STATUSES = frozenset(
    {"executed", "rolled_back", "rejected_by_operator", "blocked", "execution_failed", "shadow_verified"}
)
_ACTIVE_HOLD_STATUS = "verifying_hold"
_MAX_INCIDENTS = 500
_MAX_TELEMETRY_HISTORY = 40
_logger = logging.getLogger(__name__)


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
    _telemetry_history: deque[dict[str, Any]] = field(
        default_factory=lambda: deque(maxlen=_MAX_TELEMETRY_HISTORY), init=False, repr=False
    )
    _last_history_key: tuple[str, str] | None = field(default=None, init=False, repr=False)
    _state_version: int = field(default=1, init=False, repr=False)
    _state_cond: threading.Condition = field(default_factory=threading.Condition, init=False, repr=False)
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
                        self._auto_cooldowns[str(fp)] = now_mono - (
                            self.monitor_cooldown_sec - min(rem, self.monitor_cooldown_sec)
                        )
                self._conn.execute("DELETE FROM monitor_cooldowns WHERE expires_at_epoch <= ?", (now_epoch,))
                self._conn.commit()
                rows = self._conn.execute(
                    "SELECT payload_json FROM incident_dossiers ORDER BY seq DESC LIMIT ?",
                    (_MAX_INCIDENTS,),
                ).fetchall()
            restored_evals: list[EvalScorecard] = []
            interrupted_records: list[dict[str, Any]] = []
            for (payload_json,) in reversed(rows):
                try:
                    rec = json.loads(payload_json)
                    inc_id = str(rec["incident_id"])
                    vrd_id = str(rec["verdict"]["verdict_id"])
                    if rec.get("execution_status") == _ACTIVE_HOLD_STATUS:
                        rec["execution_status"] = "execution_failed"
                        if isinstance(rec.get("verdict"), dict):
                            reasons = list(rec["verdict"].get("reasons") or [])
                            reasons.append("hold_verification_interrupted_by_restart")
                            rec["verdict"]["reasons"] = reasons
                        interrupted_records.append(rec)
                    self._incidents[inc_id] = rec
                    self._by_verdict_id[vrd_id] = inc_id
                    self._incident_order.append(inc_id)
                    restored_evals.append(EvalScorecard.model_validate(rec["verdict"]["eval_scorecard"]))
                except Exception as exc:
                    _logger.warning("Failed to hydrate incident dossier from SQLite: %s", exc)
                    continue
            if interrupted_records and self._conn is not None:
                with self._db_lock:
                    for irec in interrupted_records:
                        self._conn.execute(
                            "UPDATE incident_dossiers SET payload_json = ? WHERE incident_id = ?",
                            (json.dumps(irec, default=str), str(irec["incident_id"])),
                        )
                    self._conn.commit()
            if restored_evals and self.kernel.tvk.eval_summary()["total_evaluated"] == 0:
                self.kernel.tvk.hydrate_eval_history(restored_evals)

    def notify_state_changed(self) -> int:
        """Advance state version and wake up any SSE stream subscribers."""
        with self._state_cond:
            self._state_version += 1
            ver = self._state_version
            self._state_cond.notify_all()
            return ver

    def current_state_version(self) -> int:
        with self._state_cond:
            return self._state_version

    def wait_for_state_change(self, since_version: int, timeout_sec: float = 2.5) -> tuple[bool, int]:
        """Block up to timeout_sec until state_version exceeds since_version."""
        with self._state_cond:
            if self._state_version > since_version or self._monitor_stop.is_set():
                return (True, self._state_version)
            changed = self._state_cond.wait_for(
                lambda: self._state_version > since_version or self._monitor_stop.is_set(),
                timeout=max(0.05, timeout_sec),
            )
            return (changed, self._state_version)

    def _record_telemetry_sample(self, snapshot: Any, max_zscore: float = 0.0) -> None:
        captured_iso = snapshot.captured_at.isoformat()
        sample_key = (str(snapshot.snapshot_id), captured_iso)
        nodes = list(snapshot.nodes or [])
        total = len(nodes)
        healthy = sum(1 for n in nodes if n.healthy_replicas > 0 and n.error_rate < 0.05)
        avg_cpu = round(sum(float(n.cpu_util) for n in nodes) / total, 4) if total else 0.0
        max_mem = round(max((float(n.mem_util) for n in nodes), default=0.0), 4)
        max_p99 = round(max((float(n.p99_latency_ms) for n in nodes), default=0.0), 2)
        db_ratios = [
            float(n.active_connections) / float(n.max_connections)
            for n in nodes
            if float(n.max_connections) > 0
        ]
        max_pool = round(max(db_ratios, default=0.0), 4)
        point = {
            "captured_at": captured_iso,
            "avg_cpu_util": avg_cpu,
            "max_mem_util": max_mem,
            "max_p99_ms": max_p99,
            "max_pool_ratio": max_pool,
            "healthy_services": healthy,
            "total_services": total,
            "max_zscore": round(float(max_zscore), 2),
        }
        with self._state_lock:
            if self._last_history_key == sample_key:
                return
            self._last_history_key = sample_key
            self._telemetry_history.append(point)

    def get_telemetry_history(self) -> list[dict[str, Any]]:
        """Return bounded ring buffer of recently observed telemetry aggregate points."""
        with self._state_lock:
            return list(self._telemetry_history)

    def get_capabilities(self) -> dict[str, Any]:
        """Return live truthful capability flags for UI & diagnostics."""
        return inspect_runtime_capabilities(orch=self, kernel=self.kernel)

    def close(self) -> None:
        """Close persistent HTTP and SQLite resources held by orchestrator components."""
        self.stop_monitor()
        self.notify_state_changed()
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
                    except Exception as exc:
                        _logger.warning("Autonomous monitor scan iteration failed: %s", exc)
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
        self.notify_state_changed()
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
        self._record_telemetry_sample(snapshot, max_zscore=report.max_zscore)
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
                self._auto_cooldowns[fresh_fp] = now_done
                if self._conn is not None:
                    with self._db_lock:
                        expires_at = time.time() + self.monitor_cooldown_sec
                        self._conn.execute(
                            "INSERT INTO monitor_cooldowns (fingerprint, expires_at_epoch) VALUES (?, ?) "
                            "ON CONFLICT(fingerprint) DO UPDATE SET expires_at_epoch=excluded.expires_at_epoch",
                            (fresh_fp, expires_at),
                        )
                        self._conn.execute(
                            "DELETE FROM monitor_cooldowns WHERE expires_at_epoch <= ?",
                            (time.time(),),
                        )
                        self._conn.commit()
                self._autonomous_triggers += 1
                self._last_auto_incident_id = record["incident_id"]
            self.notify_state_changed()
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
        self.notify_state_changed()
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
        self._record_telemetry_sample(snapshot, max_zscore=report.max_zscore)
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
                self.notify_state_changed()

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
        self._record_telemetry_sample(snapshot)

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
        self.notify_state_changed()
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
                self._telemetry_history.clear()
                self._last_history_key = None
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
            self.notify_state_changed()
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

            target_node_live = next((n for n in snapshot_before.nodes if n.service_id == target_id), None)
            live_sha = target_node_live.current_git_sha if target_node_live else "unknown"
            latch_domain = bundle.fault_domain.value
            if bundle.intent.action_type in (ActionType.RESTART_SERVICE, ActionType.ROLLBACK_SHA):
                latch_now = self.kernel.latch.check_status(target_id, live_sha, latch_domain)
                if latch_now.tripped:
                    raise HTTPException(
                        status_code=409,
                        detail=f"Erlang latch tripped ({latch_now.key}): repeat mutation frozen; escalate to defect PR",
                    )

            ok_exec, msg = self.actuator.execute(
                bundle.intent,
                verdict=verdict,
                hitl_token=token,
                incident_id=inc_id,
            )
            if ok_exec and bundle.intent.action_type in (ActionType.RESTART_SERVICE, ActionType.ROLLBACK_SHA):
                self.kernel.latch.record_mutating_attempt(target_id, live_sha, latch_domain)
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
