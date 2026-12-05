"""Power-Grid N-1 contingency capacity & connection-pool cascade solver."""

from __future__ import annotations

from datetime import datetime, timezone

from sentinel_pcc.contracts import (
    ActionType,
    N1CapacityResult,
    RemediationIntent,
    ServiceNode,
    TelemetrySnapshot,
)

N1_CAPACITY_DERATING = 0.75
TELEMETRY_FRESHNESS_TTL_SECONDS = 10.0


def evaluate_n1_contingency(
    intent: RemediationIntent,
    snapshot: TelemetrySnapshot,
    now_ts: datetime | None = None,
    alpha: float = N1_CAPACITY_DERATING,
    ttl_seconds: float = TELEMETRY_FRESHNESS_TTL_SECONDS,
) -> N1CapacityResult:
    """Check telemetry freshness and verify remediation preserves N-1 safety margin.

    Prevents Knight Capital / thundering-herd cascades where restarting or draining
    a node overloads surviving replicas or saturates downstream DB connection pools.
    """
    now = now_ts or datetime.now(timezone.utc)
    captured = snapshot.captured_at
    if captured.tzinfo is None:
        captured = captured.replace(tzinfo=timezone.utc)
    raw_age = (now - captured).total_seconds()
    age_sec = max(0.0, raw_age)

    if raw_age < -2.0 or raw_age > ttl_seconds:
        reason = (
            f"future_skew_fail_closed:skew_{-raw_age:.2f}s_exceeds_2.0s"
            if raw_age < -2.0
            else f"stale_telemetry_fail_closed:age_{age_sec:.2f}s_exceeds_ttl_{ttl_seconds:.1f}s"
        )
        return N1CapacityResult(
            passed=False,
            stale_telemetry=True,
            telemetry_age_sec=round(age_sec, 3),
            alpha_derating=alpha,
            min_post_action_headroom=0.0,
            projected_db_pool_ratio=1.0,
            bottleneck_service=intent.target_id,
            reason=reason,
        )

    nodes_by_id: dict[str, ServiceNode] = {n.service_id: n for n in snapshot.nodes}
    target = nodes_by_id.get(intent.target_id)
    if target is None:
        return N1CapacityResult(
            passed=False,
            stale_telemetry=False,
            telemetry_age_sec=round(age_sec, 3),
            alpha_derating=alpha,
            min_post_action_headroom=0.0,
            projected_db_pool_ratio=1.0,
            bottleneck_service=intent.target_id,
            reason=f"unknown_target_in_snapshot:{intent.target_id}",
        )

    # Compute surviving effective replica capacity after N-1 loss / action shift.
    effective_replicas = max(0, target.healthy_replicas)
    if intent.action_type == ActionType.RESTART_SERVICE:
        # Assume rolling or 1-pod restart removes 1 healthy replica during transient window.
        surviving = max(0, effective_replicas - 1)
    elif intent.action_type == ActionType.SCALE_REPLICAS:
        surviving = max(0, effective_replicas + intent.replica_delta)
    else:
        surviving = effective_replicas

    effective_shed = (
        intent.shed_pct
        if intent.action_type in (ActionType.SHED_NONCRITICAL, ActionType.THROTTLE_POOL)
        else 0.0
    )
    effective_load = max(0.05, target.cpu_util * target.replicas * (1.0 - effective_shed))
    if surviving == 0:
        surviving_headroom = -1.0
    else:
        # Derated surviving capacity: alpha * surviving must absorb shifted load.
        post_util = effective_load / (surviving * alpha)
        surviving_headroom = round(1.0 - post_util, 4)

    # Check downstream databases/caches for connection-pool thundering herd risk.
    downstream_ids = {e.target for e in snapshot.edges if e.source == intent.target_id}
    worst_db_ratio = 0.0
    bottleneck: str | None = intent.target_id if surviving_headroom < 0.0 else None

    for ds_id in downstream_ids:
        ds = nodes_by_id.get(ds_id)
        if ds is None or ds.node_type not in ("database", "cache"):
            continue
        # Restarting, rolling back, or scaling up creates reconnect surge.
        action_surge = (
            0.25
            if intent.action_type == ActionType.RESTART_SERVICE
            else (0.15 if intent.action_type == ActionType.ROLLBACK_SHA else 0.0)
        )
        reconnect_factor = 1.0 + action_surge + (0.15 * max(0, intent.replica_delta)) + intent.estimated_load_shift_pct * 0.2
        projected_conns = ds.active_connections * reconnect_factor
        pool_ratio = projected_conns / (ds.max_connections * alpha)
        if pool_ratio > worst_db_ratio:
            worst_db_ratio = pool_ratio
            if pool_ratio > 1.0:
                bottleneck = ds.service_id

    if surviving_headroom < 0.0:
        return N1CapacityResult(
            passed=False,
            stale_telemetry=False,
            telemetry_age_sec=round(age_sec, 3),
            alpha_derating=alpha,
            min_post_action_headroom=surviving_headroom,
            projected_db_pool_ratio=round(worst_db_ratio, 4),
            bottleneck_service=intent.target_id,
            reason=f"n1_replica_collapse:surviving_{surviving}_insufficient_headroom_{surviving_headroom:.3f}",
        )

    if worst_db_ratio > 1.0:
        return N1CapacityResult(
            passed=False,
            stale_telemetry=False,
            telemetry_age_sec=round(age_sec, 3),
            alpha_derating=alpha,
            min_post_action_headroom=surviving_headroom,
            projected_db_pool_ratio=round(worst_db_ratio, 4),
            bottleneck_service=bottleneck,
            reason=f"n1_db_pool_cascade:projected_ratio_{worst_db_ratio:.2f}_exceeds_derated_capacity",
        )

    return N1CapacityResult(
        passed=True,
        stale_telemetry=False,
        telemetry_age_sec=round(age_sec, 3),
        alpha_derating=alpha,
        min_post_action_headroom=surviving_headroom,
        projected_db_pool_ratio=round(worst_db_ratio, 4),
        bottleneck_service=bottleneck,
        reason="n1_contingency_safe",
    )
