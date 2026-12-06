"""Power-Grid N-1 contingency capacity & connection-pool cascade solver."""

from __future__ import annotations

import math
from collections import deque
from datetime import datetime, timezone

from sentinel_pcc.contracts import (
    ActionType,
    N1CapacityResult,
    RemediationIntent,
    ServiceNode,
    TelemetrySnapshot,
    utc_normalize,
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
    now = utc_normalize(now_ts) if now_ts is not None else datetime.now(timezone.utc)
    captured = utc_normalize(snapshot.captured_at)
    raw_age = (now - captured).total_seconds()
    age_sec = max(0.0, raw_age)

    if not math.isfinite(alpha) or alpha <= 0.0:
        return N1CapacityResult(
            passed=False,
            stale_telemetry=False,
            telemetry_age_sec=round(age_sec, 3),
            alpha_derating=alpha if math.isfinite(alpha) else 0.0,
            min_post_action_headroom=0.0,
            projected_db_pool_ratio=1.0,
            bottleneck_service=intent.target_id,
            reason="invalid_alpha_derating",
        )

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

    # Check transitive downstream databases, caches, intermediate tiers & retry cycles.
    adj: dict[str, list[str]] = {}
    for e in snapshot.edges:
        adj.setdefault(e.source, []).append(e.target)
    downstream_ids: set[str] = set()
    queue: deque[str] = deque([intent.target_id])
    visited: set[str] = {intent.target_id}
    cycle_detected = False
    if target.node_type in ("database", "cache"):
        downstream_ids.add(target.service_id)
    while queue:
        curr = queue.popleft()
        for nxt in adj.get(curr, ()):
            if nxt == intent.target_id:
                cycle_detected = True
            if nxt not in visited:
                visited.add(nxt)
                downstream_ids.add(nxt)
                queue.append(nxt)

    cycle_penalty = 0.25 if (cycle_detected and intent.action_type in (ActionType.RESTART_SERVICE, ActionType.ROLLBACK_SHA)) else 0.0
    worst_db_ratio = 0.0
    bottleneck: str | None = intent.target_id if surviving_headroom < 0.0 else None
    downstream_tier_overflow: tuple[str, float] | None = None

    for ds_id in downstream_ids:
        ds = nodes_by_id.get(ds_id)
        if ds is None:
            continue
        if ds.node_type in ("database", "cache"):
            # Restarting/rolling back/scaling up creates reconnect surge; throttling/shedding reduces load.
            if intent.action_type in (ActionType.THROTTLE_POOL, ActionType.SHED_NONCRITICAL):
                reconnect_factor = max(0.1, 1.0 - max(intent.shed_pct, intent.estimated_load_shift_pct))
            else:
                action_surge = (
                    0.25
                    if intent.action_type == ActionType.RESTART_SERVICE
                    else (0.15 if intent.action_type == ActionType.ROLLBACK_SHA else 0.0)
                )
                reconnect_factor = (
                    1.0
                    + action_surge
                    + cycle_penalty
                    + (0.15 * max(0, intent.replica_delta))
                    + intent.estimated_load_shift_pct * 0.2
                )
            projected_conns = ds.active_connections * reconnect_factor
            pool_ratio = projected_conns / max(1e-6, ds.max_connections * alpha)
            if pool_ratio > worst_db_ratio:
                worst_db_ratio = pool_ratio
                if pool_ratio > 1.0:
                    bottleneck = ds.service_id
            continue

        # Transitive intermediate compute/gateway dependency saturation check during traffic shifts or cycles.
        if ds_id != intent.target_id and intent.action_type in (
            ActionType.RESTART_SERVICE,
            ActionType.ROLLBACK_SHA,
        ):
            ds_healthy = max(0, ds.healthy_replicas)
            if ds_healthy == 0:
                downstream_tier_overflow = (ds.service_id, -1.0)
                bottleneck = ds.service_id
            else:
                shifted_load = max(0.0, target.cpu_util * intent.estimated_load_shift_pct)
                ds_load = max(0.05, ds.cpu_util * ds.replicas + shifted_load * (1.0 + cycle_penalty))
                ds_util = ds_load / (ds_healthy * alpha)
                if ds_util > 1.15 and intent.estimated_load_shift_pct >= 0.25:
                    tier_headroom = round(1.0 - ds_util, 4)
                    if downstream_tier_overflow is None or tier_headroom < downstream_tier_overflow[1]:
                        downstream_tier_overflow = (ds.service_id, tier_headroom)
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

    if downstream_tier_overflow is not None:
        ds_svc, tier_hr = downstream_tier_overflow
        return N1CapacityResult(
            passed=False,
            stale_telemetry=False,
            telemetry_age_sec=round(age_sec, 3),
            alpha_derating=alpha,
            min_post_action_headroom=min(surviving_headroom, tier_hr),
            projected_db_pool_ratio=round(worst_db_ratio, 4),
            bottleneck_service=ds_svc,
            reason=f"n1_downstream_tier_cascade:{ds_svc}_headroom_{tier_hr:.3f}",
        )

    if cycle_detected and cycle_penalty > 0.0 and surviving_headroom < 0.20:
        return N1CapacityResult(
            passed=False,
            stale_telemetry=False,
            telemetry_age_sec=round(age_sec, 3),
            alpha_derating=alpha,
            min_post_action_headroom=surviving_headroom,
            projected_db_pool_ratio=round(worst_db_ratio, 4),
            bottleneck_service=intent.target_id,
            reason=f"n1_cyclic_retry_amplification:headroom_{surviving_headroom:.3f}_below_0.20",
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
