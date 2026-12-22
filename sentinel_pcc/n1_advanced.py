"""Phase 2 advanced stochastic capacity, queueing & N-1 contingency math."""

from __future__ import annotations

import math
import random

from pydantic import BaseModel, Field

DEFAULT_ALPHA = 0.75
DEFAULT_MAX_LATENCY_MS = 60_000.0
DEFAULT_TAIL_FACTOR = 3.5


class MonteCarloN1Result(BaseModel):
    """Outcome of a deterministic seeded Monte Carlo chance-constrained N-1 check."""

    passed: bool
    confidence: float = Field(ge=0.0, le=1.0)
    target_confidence: float = Field(gt=0.0, le=1.0)
    p95_pool_ratio: float = Field(ge=0.0)
    p99_pool_ratio: float = Field(ge=0.0)
    mean_pool_ratio: float = Field(ge=0.0)
    samples: int = Field(ge=1)
    seed: int
    alpha: float = Field(gt=0.0)


class RemediationMixResult(BaseModel):
    """Minimal-blast-radius (replica_delta, shed_pct) remediation plan."""

    feasible: bool
    replica_delta: int = Field(ge=0)
    shed_pct: float = Field(ge=0.0, le=1.0)
    blast_radius: float = Field(ge=0.0)
    projected_headroom: float
    projected_db_pool_ratio: float = Field(ge=0.0)
    reason: str


def kingman_queue_latency_ms(
    utilization: float,
    service_time_ms: float,
    cv_arrival: float = 1.0,
    cv_service: float = 1.0,
    tail_factor: float = DEFAULT_TAIL_FACTOR,
    max_latency_ms: float = DEFAULT_MAX_LATENCY_MS,
) -> float:
    """Estimate tail latency using Kingman's G/G/1 queueing approximation.

    Models nonlinear p99 latency explosion as utilization approaches 1.0:
        Wq = ((cv_a^2 + cv_s^2) / 2) * (rho / (1 - rho)) * S
        L_tail = S + tail_factor * Wq

    Gracefully caps at ``max_latency_ms`` when ``utilization >= 1.0``.
    """
    if not math.isfinite(service_time_ms) or service_time_ms <= 0.0:
        raise ValueError(f"service_time_ms must be finite and > 0, got {service_time_ms}")
    if not math.isfinite(cv_arrival) or cv_arrival < 0.0:
        raise ValueError(f"cv_arrival must be finite and >= 0, got {cv_arrival}")
    if not math.isfinite(cv_service) or cv_service < 0.0:
        raise ValueError(f"cv_service must be finite and >= 0, got {cv_service}")
    if not math.isfinite(tail_factor) or tail_factor < 0.0:
        raise ValueError(f"tail_factor must be finite and >= 0, got {tail_factor}")
    if not math.isfinite(max_latency_ms) or max_latency_ms <= 0.0:
        raise ValueError(f"max_latency_ms must be finite and > 0, got {max_latency_ms}")

    if not math.isfinite(utilization) or utilization >= 1.0:
        return float(max_latency_ms)
    if utilization <= 0.0:
        return float(min(max_latency_ms, service_time_ms))

    variability_term = (cv_arrival * cv_arrival + cv_service * cv_service) / 2.0
    congestion_term = utilization / (1.0 - utilization)
    mean_wait_ms = variability_term * congestion_term * service_time_ms
    tail_latency_ms = service_time_ms + tail_factor * mean_wait_ms
    return float(min(max_latency_ms, tail_latency_ms))


def _percentile(sorted_values: list[float], pct: float) -> float:
    """Compute linear-interpolated percentile on a non-empty sorted list."""
    n = len(sorted_values)
    if n == 1:
        return sorted_values[0]
    rank = (pct / 100.0) * (n - 1)
    lo = int(math.floor(rank))
    hi = int(math.ceil(rank))
    if lo == hi:
        return sorted_values[lo]
    weight = rank - lo
    return sorted_values[lo] + weight * (sorted_values[hi] - sorted_values[lo])


def monte_carlo_n1_check(
    base_db_ratio: float,
    load_shift_pct: float = 0.0,
    shed_pct: float = 0.0,
    alpha: float = DEFAULT_ALPHA,
    samples: int = 1000,
    jitter_std: float = 0.08,
    seed: int = 42,
    target_confidence: float = 0.99,
) -> MonteCarloN1Result:
    """Run a deterministic seeded Monte Carlo chance-constrained N-1 DB pool check.

    Computes P(pool_ratio <= 1.0) under Gaussian multiplicative demand jitter,
    returning p95/p99 pool ratios and pass/fail against ``target_confidence``.
    """
    if not math.isfinite(base_db_ratio) or base_db_ratio < 0.0:
        raise ValueError(f"base_db_ratio must be finite and >= 0, got {base_db_ratio}")
    if not math.isfinite(load_shift_pct):
        raise ValueError(f"load_shift_pct must be finite, got {load_shift_pct}")
    if not math.isfinite(shed_pct) or not (0.0 <= shed_pct <= 1.0):
        raise ValueError(f"shed_pct must be in [0.0, 1.0], got {shed_pct}")
    if not math.isfinite(alpha) or alpha <= 0.0:
        raise ValueError(f"alpha must be finite and > 0, got {alpha}")
    if samples < 1:
        raise ValueError(f"samples must be >= 1, got {samples}")
    if not math.isfinite(jitter_std) or jitter_std < 0.0:
        raise ValueError(f"jitter_std must be finite and >= 0, got {jitter_std}")
    if not math.isfinite(target_confidence) or not (0.0 < target_confidence <= 1.0):
        raise ValueError(f"target_confidence must be in (0.0, 1.0], got {target_confidence}")

    rng = random.Random(seed)
    nominal_ratio = (base_db_ratio * max(0.0, 1.0 + load_shift_pct) * (1.0 - shed_pct)) / alpha

    ratios: list[float] = []
    safe_count = 0
    total = 0.0
    for _ in range(samples):
        jitter = max(0.0, 1.0 + rng.gauss(0.0, jitter_std)) if jitter_std > 0.0 else 1.0
        sample_ratio = nominal_ratio * jitter
        ratios.append(sample_ratio)
        total += sample_ratio
        if sample_ratio <= 1.0:
            safe_count += 1

    ratios.sort()
    confidence = safe_count / samples
    p95 = _percentile(ratios, 95.0)
    p99 = _percentile(ratios, 99.0)
    mean_ratio = total / samples

    return MonteCarloN1Result(
        passed=confidence >= target_confidence,
        confidence=round(confidence, 6),
        target_confidence=target_confidence,
        p95_pool_ratio=round(p95, 4),
        p99_pool_ratio=round(p99, 4),
        mean_pool_ratio=round(mean_ratio, 4),
        samples=samples,
        seed=seed,
        alpha=alpha,
    )


def optimize_remediation_mix(
    current_cpu: float,
    base_db_ratio: float,
    replicas: int,
    max_replica_delta: int = 4,
    max_shed_pct: float = 0.50,
    alpha: float = DEFAULT_ALPHA,
    shed_step: float = 0.05,
    min_headroom: float = 0.0,
    max_db_ratio: float = 1.0,
    reconnect_surge_per_replica: float = 0.05,
    shed_cost_weight: float = 10.0,
    replica_cost_weight: float = 1.0,
) -> RemediationMixResult:
    """Choose the minimal-blast-radius (replica_delta, shed_pct) satisfying N-1 & DB bounds.

    Uses grid search with branch-and-bound pruning on the blast-radius objective:
        cost = shed_cost_weight * shed_pct + replica_cost_weight * replica_delta

    Surviving capacity assumes an N-1 loss of 1 replica during transient rollout.
    """
    if not math.isfinite(current_cpu) or current_cpu < 0.0:
        raise ValueError(f"current_cpu must be finite and >= 0, got {current_cpu}")
    if not math.isfinite(base_db_ratio) or base_db_ratio < 0.0:
        raise ValueError(f"base_db_ratio must be finite and >= 0, got {base_db_ratio}")
    if replicas < 1:
        raise ValueError(f"replicas must be >= 1, got {replicas}")
    if max_replica_delta < 0:
        raise ValueError(f"max_replica_delta must be >= 0, got {max_replica_delta}")
    if not math.isfinite(max_shed_pct) or not (0.0 <= max_shed_pct <= 1.0):
        raise ValueError(f"max_shed_pct must be in [0.0, 1.0], got {max_shed_pct}")
    if not math.isfinite(alpha) or alpha <= 0.0:
        raise ValueError(f"alpha must be finite and > 0, got {alpha}")
    if not math.isfinite(shed_step) or shed_step <= 0.0:
        raise ValueError(f"shed_step must be finite and > 0, got {shed_step}")

    shed_candidates: list[float] = []
    step_idx = 0
    while True:
        val = round(step_idx * shed_step, 6)
        if val > max_shed_pct + 1e-9:
            break
        shed_candidates.append(min(max_shed_pct, val))
        step_idx += 1
    if not shed_candidates or shed_candidates[-1] < max_shed_pct - 1e-9:
        shed_candidates.append(round(max_shed_pct, 6))

    best: RemediationMixResult | None = None
    best_cost = math.inf
    last_headroom = -1.0
    last_db_ratio = math.inf

    for shed_pct in shed_candidates:
        shed_cost = shed_cost_weight * shed_pct
        if shed_cost >= best_cost:
            # Remaining shed values only increase cost (branch-and-bound prune).
            break
        effective_load = max(0.05, current_cpu * replicas * (1.0 - shed_pct))
        for replica_delta in range(0, max_replica_delta + 1):
            cost = shed_cost + replica_cost_weight * replica_delta
            if cost >= best_cost:
                # Larger replica_delta only increases cost for fixed shed_pct.
                break

            surviving = max(0, replicas + replica_delta - 1)
            if surviving == 0:
                headroom = -1.0
            else:
                post_util = effective_load / (surviving * alpha)
                headroom = 1.0 - post_util

            db_ratio = (
                base_db_ratio
                * (1.0 + reconnect_surge_per_replica * replica_delta)
                * (1.0 - shed_pct)
            ) / alpha

            last_headroom = headroom
            last_db_ratio = db_ratio

            if headroom >= min_headroom and db_ratio <= max_db_ratio:
                best_cost = cost
                best = RemediationMixResult(
                    feasible=True,
                    replica_delta=replica_delta,
                    shed_pct=round(shed_pct, 4),
                    blast_radius=round(cost, 4),
                    projected_headroom=round(headroom, 4),
                    projected_db_pool_ratio=round(db_ratio, 4),
                    reason="optimal_feasible_mix",
                )
                break  # First feasible replica_delta for this shed_pct is cheapest.

    if best is not None:
        return best

    return RemediationMixResult(
        feasible=False,
        replica_delta=max_replica_delta,
        shed_pct=round(max_shed_pct, 4),
        blast_radius=round(shed_cost_weight * max_shed_pct + replica_cost_weight * max_replica_delta, 4),
        projected_headroom=round(last_headroom, 4),
        projected_db_pool_ratio=round(last_db_ratio if math.isfinite(last_db_ratio) else 999.0, 4),
        reason="no_feasible_remediation_mix",
    )
