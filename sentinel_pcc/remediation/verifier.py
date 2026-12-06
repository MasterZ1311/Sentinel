"""Post-remediation hold-window verifier, auto-rollback & alternative fallback (§3.5)."""

from __future__ import annotations

import json
import os
import time
from collections.abc import Callable
from typing import Literal

from pydantic import BaseModel, Field

from sentinel_pcc.contracts import (
    ActionType,
    FaultDomain,
    RemediationIntent,
    ServiceNode,
    SymptomEOP,
    TelemetrySnapshot,
    TelemetrySource,
)
from sentinel_pcc.ledger import PoEMLedger
from sentinel_pcc.remediation.actuator import SandboxRecoveryActuator

MAX_TARGET_ERROR_RATE = 0.03
MAX_TARGET_P99_MS = 250.0
MAX_TARGET_MEM_UTIL = 0.80
MAX_TARGET_CPU_UTIL = 0.85
MAX_DOWNSTREAM_POOL_RATIO = 0.75
MAX_DOWNSTREAM_CPU_UTIL = 0.90

_ALTERNATIVE_STRATEGIES: dict[tuple[FaultDomain, ActionType], tuple[str, bool]] = {
    (FaultDomain.OOM_LEAK, ActionType.RESTART_SERVICE): (
        "Switch to SHED_NONCRITICAL (shed 25% non-critical load via EOP-OOM-CLAMP) and escalate to memory-leak defect PR.",
        True,
    ),
    (FaultDomain.OOM_LEAK, ActionType.SHED_NONCRITICAL): (
        "Freeze restarts, scale bounded capacity via SCALE_REPLICAS (EOP-TRAFFIC-SCALE), and escalate to memory-leak defect PR.",
        True,
    ),
    (FaultDomain.BAD_DEPLOY_SHA, ActionType.ROLLBACK_SHA): (
        "Propose bounded SCALE_REPLICAS (EOP-TRAFFIC-SCALE) to absorb load or invoke manual break-glass HITL isolation + defect PR.",
        True,
    ),
    (FaultDomain.DB_POOL_SATURATION, ActionType.THROTTLE_POOL): (
        "Escalate to SHED_NONCRITICAL (50% non-critical shedding via EOP-DB-POOL-THROTTLE) and manual HITL DB pool inspection.",
        True,
    ),
    (FaultDomain.DB_POOL_SATURATION, ActionType.SHED_NONCRITICAL): (
        "Hold mutations and escalate to manual break-glass HITL DB failover / pool resize + defect PR.",
        True,
    ),
    (FaultDomain.TRAFFIC_SPIKE, ActionType.SCALE_REPLICAS): (
        "Switch to SHED_NONCRITICAL (graceful non-critical load shedding via EOP-TRAFFIC-SCALE) and activate edge rate-limiting.",
        False,
    ),
    (FaultDomain.TRAFFIC_SPIKE, ActionType.SHED_NONCRITICAL): (
        "Escalate to manual break-glass HITL traffic shaping and capacity reservation.",
        True,
    ),
}


class HoldWindowResult(BaseModel):
    """Audited outcome of the post-remediation SLO hold-window verification (§3.5)."""

    passed: bool
    status: Literal["recovered", "recovery_failed_rolled_back", "recovery_failed_rollback_error"]
    incident_id: str
    target_id: str
    hold_window_sec: float
    poll_count: int
    rollback_triggered: bool = False
    rollback_ok: bool = False
    rollback_message: str | None = None
    alternative_strategy: str | None = None
    escalate_defect_pr: bool = False
    failure_reasons: list[str] = Field(default_factory=list)
    final_metrics: dict[str, float] = Field(default_factory=dict)
    downstream_checks: dict[str, float] = Field(default_factory=dict)
    ledger_entry_hmac: str | None = None
    summary: str


def propose_alternative_strategy(
    intent: RemediationIntent,
    fault_domain: FaultDomain,
    failure_reasons: list[str],
    eop: SymptomEOP | None = None,
) -> tuple[str, bool]:
    """Recommend a concrete fallback remediation strategy when primary EOP fails."""
    if any("downstream_pool_saturated" in r for r in failure_reasons):
        return (
            "Switch to EOP-DB-POOL-THROTTLE (throttle_pool + shed_noncritical at 30%) to relieve downstream DB saturation; escalate to defect PR.",
            True,
        )
    if any("secondary_downstream_spike" in r for r in failure_reasons):
        return (
            "Halt cascading action and switch to SHED_NONCRITICAL (edge load shedding) with manual HITL downstream dependency audit.",
            True,
        )

    resolved_domain = eop.fault_domain if (fault_domain == FaultDomain.UNKNOWN and eop is not None) else fault_domain
    mapped = _ALTERNATIVE_STRATEGIES.get((resolved_domain, intent.action_type))
    if mapped is not None:
        return mapped

    if intent.action_type == ActionType.RESTART_SERVICE:
        return (
            "Switch to SHED_NONCRITICAL (graceful load shedding) and escalate to root-cause defect PR.",
            True,
        )
    if intent.action_type == ActionType.ROLLBACK_SHA:
        return (
            "Propose bounded SCALE_REPLICAS or manual break-glass HITL isolation + defect PR.",
            True,
        )
    return (
        "Escalate to manual break-glass HITL triage and open root-cause defect PR.",
        True,
    )


def _fetch_snapshot(source: TelemetrySource | Callable[[], TelemetrySnapshot]) -> TelemetrySnapshot:
    if isinstance(source, TelemetrySource) or hasattr(source, "fetch_snapshot"):
        return source.fetch_snapshot()  # type: ignore[union-attr]
    return source()


def _evaluate_snapshot(
    intent: RemediationIntent,
    snapshot: TelemetrySnapshot,
    baseline_snapshot: TelemetrySnapshot | None = None,
) -> tuple[bool, list[str], dict[str, float], dict[str, float]]:
    reasons: list[str] = []
    nodes_by_id: dict[str, ServiceNode] = {n.service_id: n for n in snapshot.nodes}
    base_by_id: dict[str, ServiceNode] = (
        {n.service_id: n for n in baseline_snapshot.nodes} if baseline_snapshot is not None else {}
    )

    target = nodes_by_id.get(intent.target_id)
    if target is None:
        return (False, [f"target_missing:{intent.target_id}"], {}, {})

    metrics = {
        "error_rate": round(target.error_rate, 5),
        "p99_latency_ms": round(target.p99_latency_ms, 2),
        "mem_util": round(target.mem_util, 4),
        "cpu_util": round(target.cpu_util, 4),
        "healthy_replicas": float(target.healthy_replicas),
    }

    if target.healthy_replicas < 1:
        reasons.append(f"target_zero_healthy_replicas:{target.service_id}")
    elif target.healthy_replicas < target.replicas:
        reasons.append(f"target_degraded_replicas:{target.healthy_replicas}/{target.replicas}")
    if target.error_rate > MAX_TARGET_ERROR_RATE:
        reasons.append(f"target_error_rate_high:{target.error_rate:.4f}>{MAX_TARGET_ERROR_RATE}")
    if target.p99_latency_ms > MAX_TARGET_P99_MS:
        reasons.append(f"target_p99_high:{target.p99_latency_ms:.1f}>{MAX_TARGET_P99_MS}")
    if target.mem_util > MAX_TARGET_MEM_UTIL:
        reasons.append(f"target_mem_util_high:{target.mem_util:.3f}>{MAX_TARGET_MEM_UTIL}")
    if target.cpu_util > MAX_TARGET_CPU_UTIL:
        reasons.append(f"target_cpu_util_high:{target.cpu_util:.3f}>{MAX_TARGET_CPU_UTIL}")
    if (
        intent.action_type == ActionType.ROLLBACK_SHA
        and intent.target_git_sha
        and target.current_git_sha != intent.target_git_sha
    ):
        reasons.append(f"target_sha_mismatch:{target.current_git_sha}!={intent.target_git_sha}")
    if target.node_type in ("database", "cache") and target.max_connections > 0:
        target_pool_ratio = target.active_connections / target.max_connections
        metrics["pool_ratio"] = round(target_pool_ratio, 4)
        if target_pool_ratio > MAX_DOWNSTREAM_POOL_RATIO:
            reasons.append(
                f"target_pool_saturated:{target.service_id}:{target_pool_ratio:.3f}>{MAX_DOWNSTREAM_POOL_RATIO}"
            )

    downstream_ids = {e.target for e in snapshot.edges if e.source == intent.target_id}
    if not downstream_ids:
        downstream_ids = {
            n.service_id
            for n in snapshot.nodes
            if n.service_id != intent.target_id and n.node_type in ("database", "cache")
        }

    ds_checks: dict[str, float] = {}
    for ds_id in sorted(downstream_ids):
        ds = nodes_by_id.get(ds_id)
        if ds is None:
            continue
        if ds.node_type in ("database", "cache"):
            pool_ratio = ds.active_connections / ds.max_connections if ds.max_connections > 0 else 1.0
            ds_checks[f"{ds.service_id}.pool_ratio"] = round(pool_ratio, 4)
            if pool_ratio > MAX_DOWNSTREAM_POOL_RATIO:
                reasons.append(
                    f"downstream_pool_saturated:{ds.service_id}:{pool_ratio:.3f}>{MAX_DOWNSTREAM_POOL_RATIO}"
                )

        ds_checks[f"{ds.service_id}.p99_latency_ms"] = round(ds.p99_latency_ms, 2)
        ds_checks[f"{ds.service_id}.error_rate"] = round(ds.error_rate, 5)
        base_ds = base_by_id.get(ds_id)
        spike_vs_base = (
            base_ds is not None
            and ds.p99_latency_ms > max(MAX_TARGET_P99_MS, base_ds.p99_latency_ms * 1.5)
        )
        if (
            ds.error_rate > MAX_TARGET_ERROR_RATE
            or ds.p99_latency_ms > MAX_TARGET_P99_MS
            or ds.mem_util > MAX_TARGET_MEM_UTIL
            or ds.cpu_util > MAX_DOWNSTREAM_CPU_UTIL
            or spike_vs_base
        ):
            reasons.append(f"secondary_downstream_spike:{ds.service_id}")

    return (len(reasons) == 0, reasons, metrics, ds_checks)


def verify_recovery_and_guard(
    intent: RemediationIntent,
    telemetry_source: TelemetrySource | Callable[[], TelemetrySnapshot],
    actuator: SandboxRecoveryActuator,
    ledger: PoEMLedger | None = None,
    eop: SymptomEOP | None = None,
    fault_domain: FaultDomain = FaultDomain.UNKNOWN,
    incident_id: str | None = None,
    hold_window_sec: float | None = None,
    poll_interval_sec: float | None = None,
    baseline_snapshot: TelemetrySnapshot | None = None,
) -> HoldWindowResult:
    """Poll telemetry over the hold window, auto-rollback on failure, and propose fallback."""
    inc_id = incident_id or f"hold:{intent.eop_id}:{intent.target_id}"
    resolved_eop = eop or (actuator.registry.get_eop(intent.eop_id) if actuator.registry is not None else None)
    resolved_domain = (
        resolved_eop.fault_domain
        if (fault_domain == FaultDomain.UNKNOWN and resolved_eop is not None)
        else fault_domain
    )

    window = (
        max(0.0, float(os.getenv("SENTINEL_HOLD_WINDOW_SEC", "30.0")))
        if hold_window_sec is None
        else max(0.0, float(hold_window_sec))
    )
    interval = (
        min(2.0, max(0.005, window / 4.0))
        if poll_interval_sec is None
        else max(0.001, float(poll_interval_sec))
    )

    t_start = time.monotonic()
    poll_count = 0
    saw_healthy = False
    regressed_after_healthy = False
    regression_reasons: list[str] = []

    last_ok = False
    last_reasons: list[str] = []
    last_metrics: dict[str, float] = {}
    last_ds_checks: dict[str, float] = {}
    consecutive_scrape_errors = 0

    while True:
        try:
            snap = _fetch_snapshot(telemetry_source)
            poll_count += 1
            consecutive_scrape_errors = 0
            last_ok, last_reasons, last_metrics, last_ds_checks = _evaluate_snapshot(
                intent, snap, baseline_snapshot=baseline_snapshot
            )
            if last_ok:
                saw_healthy = True
            elif saw_healthy and not regressed_after_healthy:
                regressed_after_healthy = True
                regression_reasons = list(last_reasons)
        except Exception as exc:
            consecutive_scrape_errors += 1
            last_ok = False
            last_reasons = [f"telemetry_scrape_error:{type(exc).__name__}:{exc}"]
            if consecutive_scrape_errors >= 2:
                break

        elapsed = time.monotonic() - t_start
        if elapsed >= window:
            break
        remaining = window - elapsed
        time.sleep(min(interval, remaining))

    passed = last_ok and not regressed_after_healthy
    active_ledger = ledger or actuator.ledger

    if passed:
        entry_hmac: str | None = None
        if active_ledger is not None:
            entry = active_ledger.append_step(
                incident_id=inc_id,
                event_type="recovery_verified",
                cpb_payload=json.dumps(
                    {
                        "intent": intent.model_dump(mode="json"),
                        "metrics": last_metrics,
                        "downstream_checks": last_ds_checks,
                        "hold_window_sec": window,
                        "poll_count": poll_count,
                    },
                    sort_keys=True,
                ),
                verdict_status="recovered",
            )
            entry_hmac = entry.entry_hmac

        return HoldWindowResult(
            passed=True,
            status="recovered",
            incident_id=inc_id,
            target_id=intent.target_id,
            hold_window_sec=window,
            poll_count=poll_count,
            rollback_triggered=False,
            rollback_ok=False,
            failure_reasons=[],
            final_metrics=last_metrics,
            downstream_checks=last_ds_checks,
            ledger_entry_hmac=entry_hmac,
            summary=(
                f"Hold-window verified over {window:.2f}s ({poll_count} polls): "
                f"{intent.target_id} SLOs healthy without downstream cascade."
            ),
        )

    failure_reasons = last_reasons if not last_ok else regression_reasons
    rb_ok, rb_msg = actuator.rollback(
        intent,
        eop=resolved_eop,
        incident_id=inc_id,
        event_type="recovery_failed_rollback",
    )

    entry_hmac = actuator.last_ledger_entry.entry_hmac if actuator.last_ledger_entry is not None else None
    if ledger is not None and ledger is not actuator.ledger:
        entry = ledger.append_step(
            incident_id=inc_id,
            event_type="recovery_failed_rollback",
            cpb_payload=json.dumps(
                {
                    "intent": intent.model_dump(mode="json"),
                    "failure_reasons": failure_reasons,
                    "rollback_ok": rb_ok,
                    "rollback_message": rb_msg,
                },
                sort_keys=True,
            ),
            verdict_status="rolled_back" if rb_ok else "rollback_failed",
        )
        entry_hmac = entry.entry_hmac

    alt_strategy, escalate_pr = propose_alternative_strategy(
        intent=intent,
        fault_domain=resolved_domain,
        failure_reasons=failure_reasons,
        eop=resolved_eop,
    )

    return HoldWindowResult(
        passed=False,
        status="recovery_failed_rolled_back" if rb_ok else "recovery_failed_rollback_error",
        incident_id=inc_id,
        target_id=intent.target_id,
        hold_window_sec=window,
        poll_count=poll_count,
        rollback_triggered=True,
        rollback_ok=rb_ok,
        rollback_message=rb_msg,
        alternative_strategy=alt_strategy,
        escalate_defect_pr=escalate_pr,
        failure_reasons=failure_reasons,
        final_metrics=last_metrics,
        downstream_checks=last_ds_checks,
        ledger_entry_hmac=entry_hmac,
        summary=(
            f"Recovery failed during {window:.2f}s hold window ({', '.join(failure_reasons)}); "
            f"auto-rollback={'succeeded' if rb_ok else 'failed'}. Alternative: {alt_strategy}"
        ),
    )
