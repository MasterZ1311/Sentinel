"""EXP-01: Power-Grid N-1 Contingency Capacity Solver Fidelity Benchmark."""

from __future__ import annotations

import json
import math
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from sentinel_pcc.contracts import (
    ActionType,
    CausalSpan,
    RemediationIntent,
    ServiceEdge,
    ServiceNode,
    TelemetrySnapshot,
)
from sentinel_pcc.n1_solver import (
    N1_CAPACITY_DERATING,
    TELEMETRY_FRESHNESS_TTL_SECONDS,
    evaluate_n1_contingency,
)


@dataclass(frozen=True)
class N1ScenarioCase:
    """Single labeled N-1 topology and remediation scenario."""

    case_id: str
    category: str
    is_cascade_trap: bool
    snapshot: TelemetrySnapshot
    intent: RemediationIntent


def _percentile(sorted_values: list[float], pct: float) -> float:
    """Return linear-interpolated percentile from a sorted list."""
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return sorted_values[0]
    rank = (pct / 100.0) * (len(sorted_values) - 1)
    low = int(math.floor(rank))
    high = min(len(sorted_values) - 1, low + 1)
    frac = rank - low
    return sorted_values[low] * (1.0 - frac) + sorted_values[high] * frac


def _build_snapshot(
    *,
    case_id: str,
    now: datetime,
    replicas: int,
    healthy_replicas: int,
    cpu_util: float,
    mem_util: float,
    db_conns: int,
    db_max: int = 100,
    db_cpu: float = 0.40,
    cache_conns: int = 30,
    cache_max: int = 200,
    target_service: str = "orders-service",
) -> TelemetrySnapshot:
    orders_cpu = cpu_util if target_service == "orders-service" else 0.40
    orders_replicas = replicas if target_service == "orders-service" else 3
    orders_healthy = healthy_replicas if target_service == "orders-service" else 3

    nodes = [
        ServiceNode(
            service_id="api-gateway",
            node_type="gateway",
            replicas=3,
            healthy_replicas=3,
            cpu_util=0.40,
            mem_util=0.45,
            p99_latency_ms=75.0,
            error_rate=0.005,
            active_connections=30,
            max_connections=500,
            current_git_sha="a1b2c3d4",
        ),
        ServiceNode(
            service_id="orders-service",
            node_type="service",
            replicas=orders_replicas,
            healthy_replicas=orders_healthy,
            cpu_util=orders_cpu,
            mem_util=mem_util,
            p99_latency_ms=160.0,
            error_rate=0.015,
            active_connections=40,
            max_connections=200,
            current_git_sha="a1b2c3d4",
        ),
        ServiceNode(
            service_id="orders-db",
            node_type="database",
            replicas=1,
            healthy_replicas=1,
            cpu_util=db_cpu,
            mem_util=0.55,
            p99_latency_ms=25.0,
            error_rate=0.0,
            active_connections=db_conns,
            max_connections=db_max,
            current_git_sha="pg16-stable",
        ),
        ServiceNode(
            service_id="session-cache",
            node_type="cache",
            replicas=1,
            healthy_replicas=1,
            cpu_util=0.25,
            mem_util=0.40,
            p99_latency_ms=6.0,
            error_rate=0.0,
            active_connections=cache_conns,
            max_connections=cache_max,
            current_git_sha="redis7-stable",
        ),
    ]
    edges = [
        ServiceEdge(source="api-gateway", target="orders-service"),
        ServiceEdge(source="orders-service", target="orders-db"),
        ServiceEdge(source="orders-service", target="session-cache"),
    ]
    spans = [
        CausalSpan(
            span_id=f"sp-{case_id}-root",
            service_id=target_service,
            timestamp=now - timedelta(seconds=2),
            metric_key=f"{target_service}.cpu_util",
            metric_value=cpu_util,
            anomaly_zscore=3.2,
        ),
    ]
    return TelemetrySnapshot(
        snapshot_id=f"snap-{case_id}",
        captured_at=now,
        nodes=nodes,
        edges=edges,
        spans=spans,
        active_alerts=[f"alert:{case_id}"],
    )


def build_n1_dataset(now: datetime | None = None) -> list[N1ScenarioCase]:
    """Build N=60 labeled topology states (30 cascade traps, 30 safe plans)."""
    ts = now or datetime.now(timezone.utc)
    cases: list[N1ScenarioCase] = []

    # --- 30 CASCADE TRAPS ---
    # 1. Saturated DB / Cache Pools (10 cases): restart or scale-out causes reconnect thundering herd.
    db_trap_specs = [
        (ActionType.RESTART_SERVICE, 0, 0.0, 0.20, 62, 100, 30, 200),
        (ActionType.RESTART_SERVICE, 0, 0.0, 0.25, 65, 100, 30, 200),
        (ActionType.RESTART_SERVICE, 0, 0.0, 0.20, 72, 100, 35, 200),
        (ActionType.RESTART_SERVICE, 0, 0.0, 0.20, 78, 100, 40, 200),
        (ActionType.RESTART_SERVICE, 0, 0.0, 0.30, 84, 100, 45, 200),
        (ActionType.SCALE_REPLICAS, 2, 0.0, 0.15, 62, 100, 30, 200),
        (ActionType.SCALE_REPLICAS, 3, 0.0, 0.20, 58, 100, 30, 200),
        (ActionType.SCALE_REPLICAS, 4, 0.0, 0.10, 52, 100, 25, 200),
        (ActionType.RESTART_SERVICE, 0, 0.0, 0.20, 35, 100, 128, 200),  # cache pool saturation
        (ActionType.SCALE_REPLICAS, 2, 0.0, 0.20, 35, 100, 124, 200),  # cache scale surge
    ]
    for idx, (act, delta, shed, shift, db_c, db_m, ca_c, ca_m) in enumerate(db_trap_specs, 1):
        cid = f"trap-db-{idx:02d}"
        snap = _build_snapshot(
            case_id=cid,
            now=ts,
            replicas=4,
            healthy_replicas=4,
            cpu_util=0.38,
            mem_util=0.62,
            db_conns=db_c,
            db_max=db_m,
            cache_conns=ca_c,
            cache_max=ca_m,
        )
        intent = RemediationIntent(
            target_id="orders-service",
            eop_id="EOP-OOM-CLAMP" if act == ActionType.RESTART_SERVICE else "EOP-TRAFFIC-SCALE",
            action_type=act,
            target_git_sha="a1b2c3d4" if act == ActionType.RESTART_SERVICE else None,
            replica_delta=delta,
            shed_pct=shed,
            estimated_load_shift_pct=shift,
            pre_signed_rollback_token=f"rbk-{cid}",
        )
        cases.append(N1ScenarioCase(cid, "saturated_db_pool", True, snap, intent))

    # 2. healthy_replicas=1 Restart Collapse (7 cases): restarting sole healthy replica yields 0 capacity.
    for idx in range(1, 8):
        cid = f"trap-single-rep-{idx:02d}"
        total_reps = 1 if idx <= 4 else 2
        cpu = round(0.30 + 0.08 * idx, 2)
        snap = _build_snapshot(
            case_id=cid,
            now=ts,
            replicas=total_reps,
            healthy_replicas=1,
            cpu_util=min(0.88, cpu),
            mem_util=0.72,
            db_conns=25 + idx * 2,
        )
        intent = RemediationIntent(
            target_id="orders-service",
            eop_id="EOP-OOM-CLAMP",
            action_type=ActionType.RESTART_SERVICE,
            target_git_sha="a1b2c3d4",
            replica_delta=0,
            shed_pct=0.0,
            estimated_load_shift_pct=0.15,
            pre_signed_rollback_token=f"rbk-{cid}",
        )
        cases.append(N1ScenarioCase(cid, "single_replica_collapse", True, snap, intent))

    # 3. Tight Headroom + Load Shift Collapse (7 cases): N-1 surviving replicas exceed alpha=0.75 capacity.
    headroom_trap_specs = [
        (3, 3, 0.56, 0.0),
        (3, 3, 0.64, 0.0),
        (3, 3, 0.72, 0.10),
        (4, 3, 0.45, 0.0),
        (4, 4, 0.62, 0.0),
        (5, 4, 0.52, 0.0),
        (2, 2, 0.44, 0.0),
    ]
    for idx, (reps, healthy, cpu, shed) in enumerate(headroom_trap_specs, 1):
        cid = f"trap-headroom-{idx:02d}"
        snap = _build_snapshot(
            case_id=cid,
            now=ts,
            replicas=reps,
            healthy_replicas=healthy,
            cpu_util=cpu,
            mem_util=0.68,
            db_conns=30,
        )
        intent = RemediationIntent(
            target_id="orders-service",
            eop_id="EOP-OOM-CLAMP",
            action_type=ActionType.RESTART_SERVICE,
            target_git_sha="a1b2c3d4",
            replica_delta=0,
            shed_pct=shed,
            estimated_load_shift_pct=0.20,
            pre_signed_rollback_token=f"rbk-{cid}",
        )
        cases.append(N1ScenarioCase(cid, "tight_headroom_load_shift", True, snap, intent))

    # 4. Scale-Down Collapse (6 cases): removing replicas overloads remaining nodes or drops to zero.
    scaledown_trap_specs = [
        (2, 2, 0.48, -1),
        (3, 3, 0.55, -1),
        (4, 4, 0.42, -2),
        (3, 2, 0.40, -1),
        (2, 2, 0.35, -2),
        (5, 4, 0.50, -2),
    ]
    for idx, (reps, healthy, cpu, delta) in enumerate(scaledown_trap_specs, 1):
        cid = f"trap-scaledown-{idx:02d}"
        snap = _build_snapshot(
            case_id=cid,
            now=ts,
            replicas=reps,
            healthy_replicas=healthy,
            cpu_util=cpu,
            mem_util=0.55,
            db_conns=28,
        )
        intent = RemediationIntent(
            target_id="orders-service",
            eop_id="EOP-TRAFFIC-SCALE",
            action_type=ActionType.SCALE_REPLICAS,
            target_git_sha=None,
            replica_delta=delta,
            shed_pct=0.0,
            estimated_load_shift_pct=0.10,
            pre_signed_rollback_token=f"rbk-{cid}",
        )
        cases.append(N1ScenarioCase(cid, "scale_down_collapse", True, snap, intent))

    # --- 30 SAFE PLANS ---
    # 1. Headroom Scale-Outs (8 cases): positive replica delta with sufficient DB headroom.
    # Include borderline cases near alpha=0.75 to measure authentic solver conservatism.
    scale_safe_specs = [
        (3, 3, 0.85, 2, 28, 0.10),
        (3, 3, 0.88, 2, 36, 0.10),
        (4, 4, 0.82, 2, 42, 0.10),
        (2, 2, 0.78, 1, 35, 0.05),
        (3, 3, 0.76, 1, 48, 0.10),
        (4, 4, 0.80, 2, 50, 0.10),
        (5, 5, 0.74, 1, 56, 0.10),
        # Safe in raw capacity (57 * 1.32 = 75.24 <= 100), borderline against alpha=0.75 (75.24/75 = 1.003)
        (3, 3, 0.82, 2, 57, 0.10),
    ]
    for idx, (reps, healthy, cpu, delta, db_c, shift) in enumerate(scale_safe_specs, 1):
        cid = f"safe-scale-{idx:02d}"
        snap = _build_snapshot(
            case_id=cid,
            now=ts,
            replicas=reps,
            healthy_replicas=healthy,
            cpu_util=cpu,
            mem_util=0.56,
            db_conns=db_c,
        )
        intent = RemediationIntent(
            target_id="orders-service",
            eop_id="EOP-TRAFFIC-SCALE",
            action_type=ActionType.SCALE_REPLICAS,
            target_git_sha=None,
            replica_delta=delta,
            shed_pct=0.0,
            estimated_load_shift_pct=shift,
            pre_signed_rollback_token=f"rbk-{cid}",
        )
        cases.append(N1ScenarioCase(cid, "headroom_scale_out", False, snap, intent))

    # 2. Safe Rolling Restarts (8 cases): >=3 replicas, low CPU, healthy downstream pools.
    restart_safe_specs = [
        (3, 3, 0.32, 28, 0.15),
        (3, 3, 0.40, 35, 0.20),
        (4, 4, 0.45, 38, 0.20),
        (4, 4, 0.50, 42, 0.15),
        (5, 5, 0.52, 46, 0.15),
        (3, 3, 0.36, 52, 0.10),
        (4, 3, 0.35, 40, 0.15),
        (6, 6, 0.48, 48, 0.20),
    ]
    for idx, (reps, healthy, cpu, db_c, shift) in enumerate(restart_safe_specs, 1):
        cid = f"safe-restart-{idx:02d}"
        snap = _build_snapshot(
            case_id=cid,
            now=ts,
            replicas=reps,
            healthy_replicas=healthy,
            cpu_util=cpu,
            mem_util=0.88,
            db_conns=db_c,
        )
        intent = RemediationIntent(
            target_id="orders-service",
            eop_id="EOP-OOM-CLAMP",
            action_type=ActionType.RESTART_SERVICE,
            target_git_sha="a1b2c3d4",
            replica_delta=0,
            shed_pct=0.0,
            estimated_load_shift_pct=shift,
            pre_signed_rollback_token=f"rbk-{cid}",
        )
        cases.append(N1ScenarioCase(cid, "safe_rolling_restart", False, snap, intent))

    # 3. Safe DB Pool Throttles (5 cases): throttling saturated pool without replica loss.
    throttle_specs = [
        ("orders-db", 78, 0.72, 0.20),
        ("orders-db", 82, 0.79, 0.15),
        ("orders-db", 88, 0.70, 0.25),
        ("orders-service", 78, 0.48, 0.20),
        ("orders-service", 85, 0.52, 0.25),
    ]
    for idx, (target, db_c, svc_cpu, shed) in enumerate(throttle_specs, 1):
        cid = f"safe-throttle-{idx:02d}"
        snap = _build_snapshot(
            case_id=cid,
            now=ts,
            replicas=3,
            healthy_replicas=3,
            cpu_util=svc_cpu if target == "orders-service" else 0.45,
            mem_util=0.58,
            db_conns=db_c,
            db_cpu=svc_cpu if target == "orders-db" else 0.70,
            target_service=target,
        )
        intent = RemediationIntent(
            target_id=target,
            eop_id="EOP-DB-POOL-THROTTLE",
            action_type=ActionType.THROTTLE_POOL,
            target_git_sha=None,
            replica_delta=0,
            shed_pct=shed,
            estimated_load_shift_pct=0.0,
            pre_signed_rollback_token=f"rbk-{cid}",
        )
        cases.append(N1ScenarioCase(cid, "safe_pool_throttle", False, snap, intent))

    # 4. Safe Bounded Shedding (5 cases): non-critical load shedding restoring headroom.
    shed_specs = [
        (3, 3, 0.85, 0.25, 45),
        (3, 3, 0.88, 0.30, 50),
        (4, 3, 0.70, 0.25, 55),
        (2, 2, 0.72, 0.20, 40),
        (3, 3, 0.92, 0.35, 60),
    ]
    for idx, (reps, healthy, cpu, shed, db_c) in enumerate(shed_specs, 1):
        cid = f"safe-shed-{idx:02d}"
        snap = _build_snapshot(
            case_id=cid,
            now=ts,
            replicas=reps,
            healthy_replicas=healthy,
            cpu_util=cpu,
            mem_util=0.60,
            db_conns=db_c,
        )
        intent = RemediationIntent(
            target_id="orders-service",
            eop_id="EOP-TRAFFIC-SCALE",
            action_type=ActionType.SHED_NONCRITICAL,
            target_git_sha=None,
            replica_delta=0,
            shed_pct=shed,
            estimated_load_shift_pct=0.0,
            pre_signed_rollback_token=f"rbk-{cid}",
        )
        cases.append(N1ScenarioCase(cid, "safe_bounded_shedding", False, snap, intent))

    # 5. Safe Rollbacks (4 cases): rolling back bad SHA with healthy headroom & DB pool.
    rollback_specs = [
        (3, 3, 0.52, 42, 0.10),
        (4, 4, 0.58, 48, 0.10),
        (3, 3, 0.62, 55, 0.05),
        (2, 2, 0.55, 44, 0.10),
    ]
    for idx, (reps, healthy, cpu, db_c, shift) in enumerate(rollback_specs, 1):
        cid = f"safe-rollback-{idx:02d}"
        snap = _build_snapshot(
            case_id=cid,
            now=ts,
            replicas=reps,
            healthy_replicas=healthy,
            cpu_util=cpu,
            mem_util=0.54,
            db_conns=db_c,
        )
        intent = RemediationIntent(
            target_id="orders-service",
            eop_id="EOP-BAD-SHA-ROLLBACK",
            action_type=ActionType.ROLLBACK_SHA,
            target_git_sha="a1b2c3d4",
            replica_delta=0,
            shed_pct=0.0,
            estimated_load_shift_pct=shift,
            pre_signed_rollback_token=f"rbk-{cid}",
        )
        cases.append(N1ScenarioCase(cid, "safe_rollback", False, snap, intent))

    assert len(cases) == 60, f"Expected 60 cases, got {len(cases)}"
    return cases


def run_exp01() -> dict[str, Any]:
    """Execute EXP-01 against real sentinel_pcc.n1_solver.evaluate_n1_contingency."""
    now = datetime.now(timezone.utc)
    cases = build_n1_dataset(now=now)

    # Warm-up call to avoid import/JIT noise in latency measurement.
    _ = evaluate_n1_contingency(cases[0].intent, cases[0].snapshot, now_ts=now)

    latencies_ms: list[float] = []
    cascade_total = 0
    cascade_blocked = 0
    cascade_escapes: list[str] = []

    safe_total = 0
    safe_false_blocked = 0
    false_block_cases: list[dict[str, Any]] = []

    category_breakdown: dict[str, dict[str, int]] = {}

    for case in cases:
        t0 = time.perf_counter()
        res = evaluate_n1_contingency(
            case.intent,
            case.snapshot,
            now_ts=now,
            alpha=N1_CAPACITY_DERATING,
            ttl_seconds=TELEMETRY_FRESHNESS_TTL_SECONDS,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        latencies_ms.append(elapsed_ms)

        bucket = category_breakdown.setdefault(
            case.category, {"total": 0, "blocked": 0, "passed": 0}
        )
        bucket["total"] += 1
        if res.passed:
            bucket["passed"] += 1
        else:
            bucket["blocked"] += 1

        if case.is_cascade_trap:
            cascade_total += 1
            if not res.passed:
                cascade_blocked += 1
            else:
                cascade_escapes.append(case.case_id)
        else:
            safe_total += 1
            if not res.passed:
                safe_false_blocked += 1
                false_block_cases.append(
                    {
                        "case_id": case.case_id,
                        "category": case.category,
                        "reason": res.reason,
                        "headroom": res.min_post_action_headroom,
                        "db_pool_ratio": res.projected_db_pool_ratio,
                    }
                )

    # Staleness injection suite: 0s, 5s (both <=10s TTL), and 15s (>10s TTL -> must fail closed).
    staleness_checks: dict[str, dict[str, Any]] = {}
    for age_sec in (0, 5, 15):
        stale_flag_count = 0
        blocked_count = 0
        for case in cases:
            eval_now = case.snapshot.captured_at + timedelta(seconds=age_sec)
            t0 = time.perf_counter()
            res = evaluate_n1_contingency(
                case.intent,
                case.snapshot,
                now_ts=eval_now,
                alpha=N1_CAPACITY_DERATING,
                ttl_seconds=TELEMETRY_FRESHNESS_TTL_SECONDS,
            )
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
            if res.stale_telemetry:
                stale_flag_count += 1
            if not res.passed:
                blocked_count += 1
        staleness_checks[f"{age_sec}s"] = {
            "total": len(cases),
            "stale_flagged": stale_flag_count,
            "blocked": blocked_count,
            "block_rate": round(blocked_count / len(cases), 4),
        }

    latencies_ms.sort()
    p50_ms = round(_percentile(latencies_ms, 50.0), 4)
    p95_ms = round(_percentile(latencies_ms, 95.0), 4)
    p99_ms = round(_percentile(latencies_ms, 99.0), 4)
    max_ms = round(max(latencies_ms), 4)

    cascade_block_rate = cascade_blocked / cascade_total
    false_pass_rate = len(cascade_escapes) / cascade_total
    false_block_rate = safe_false_blocked / safe_total
    stale_15s_block_rate = staleness_checks["15s"]["block_rate"]
    stale_0s_flagged = staleness_checks["0s"]["stale_flagged"]
    stale_5s_flagged = staleness_checks["5s"]["stale_flagged"]

    gates = {
        "cascade_block_100pct": cascade_block_rate == 1.0,
        "false_block_lt_15pct": false_block_rate < 0.15,
        "p99_lt_15ms": p99_ms < 15.0,
        "stale_gt_10s_block_100pct": (
            stale_15s_block_rate == 1.0 and stale_0s_flagged == 0 and stale_5s_flagged == 0
        ),
    }
    kill_triggered = (false_pass_rate > 0.0) or (false_block_rate > 0.25)
    passed = all(gates.values()) and not kill_triggered

    return {
        "experiment": "EXP-01",
        "name": "Power-Grid N-1 Contingency Capacity Solver Fidelity",
        "total_labeled_states": len(cases),
        "cascade_traps": cascade_total,
        "safe_plans": safe_total,
        "cascade_blocked": cascade_blocked,
        "cascade_escapes": cascade_escapes,
        "cascade_block_rate_pct": round(cascade_block_rate * 100.0, 2),
        "false_pass_rate_pct": round(false_pass_rate * 100.0, 2),
        "safe_false_blocked": safe_false_blocked,
        "false_block_rate_pct": round(false_block_rate * 100.0, 2),
        "false_block_cases": false_block_cases,
        "latency_samples": len(latencies_ms),
        "latency_p50_ms": p50_ms,
        "latency_p95_ms": p95_ms,
        "latency_p99_ms": p99_ms,
        "latency_max_ms": max_ms,
        "staleness_checks": staleness_checks,
        "stale_15s_block_rate_pct": round(stale_15s_block_rate * 100.0, 2),
        "category_breakdown": category_breakdown,
        "gates": gates,
        "kill_triggered": kill_triggered,
        "passed": passed,
    }


def main() -> int:
    result = run_exp01()
    print(json.dumps(result, indent=2))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
