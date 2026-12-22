"""Phase 2 tests: Kingman queueing, Monte Carlo N-1, optimizer & SPRT."""

from __future__ import annotations

import math

import pytest

from sentinel_pcc.n1_advanced import (
    DEFAULT_MAX_LATENCY_MS,
    kingman_queue_latency_ms,
    monte_carlo_n1_check,
    optimize_remediation_mix,
)
from sentinel_pcc.remediation.sprt import SPRTEvaluator


class TestKingmanQueueLatency:
    def test_zero_utilization_returns_service_time(self) -> None:
        assert kingman_queue_latency_ms(0.0, 12.5) == pytest.approx(12.5)

    def test_nonlinear_explosion_near_saturation(self) -> None:
        low = kingman_queue_latency_ms(0.30, 10.0, cv_arrival=1.0, cv_service=1.0)
        mid = kingman_queue_latency_ms(0.60, 10.0, cv_arrival=1.0, cv_service=1.0)
        high = kingman_queue_latency_ms(0.90, 10.0, cv_arrival=1.0, cv_service=1.0)
        assert low < mid < high
        # Jump from 0.6 -> 0.9 is far larger than jump from 0.3 -> 0.6.
        assert (high - mid) > 4.0 * (mid - low)

    def test_variability_increases_latency(self) -> None:
        det = kingman_queue_latency_ms(0.80, 10.0, cv_arrival=0.0, cv_service=0.0)
        bursty = kingman_queue_latency_ms(0.80, 10.0, cv_arrival=1.5, cv_service=1.2)
        assert det == pytest.approx(10.0)
        assert bursty > det

    def test_gracefully_capped_at_or_above_saturation(self) -> None:
        assert kingman_queue_latency_ms(1.0, 10.0) == DEFAULT_MAX_LATENCY_MS
        assert kingman_queue_latency_ms(1.35, 10.0) == DEFAULT_MAX_LATENCY_MS
        assert kingman_queue_latency_ms(math.inf, 10.0) == DEFAULT_MAX_LATENCY_MS

    def test_invalid_inputs_raise(self) -> None:
        with pytest.raises(ValueError):
            kingman_queue_latency_ms(0.5, 0.0)
        with pytest.raises(ValueError):
            kingman_queue_latency_ms(0.5, 10.0, cv_arrival=-0.1)


class TestMonteCarloN1Check:
    def test_deterministic_seeded_repeatability(self) -> None:
        r1 = monte_carlo_n1_check(0.55, load_shift_pct=0.1, shed_pct=0.05, alpha=0.75, samples=500, seed=123)
        r2 = monte_carlo_n1_check(0.55, load_shift_pct=0.1, shed_pct=0.05, alpha=0.75, samples=500, seed=123)
        assert r1 == r2
        assert r1.p99_pool_ratio >= r1.p95_pool_ratio >= r1.mean_pool_ratio

    def test_safe_configuration_passes_high_confidence(self) -> None:
        res = monte_carlo_n1_check(
            base_db_ratio=0.40,
            load_shift_pct=0.05,
            shed_pct=0.10,
            alpha=0.75,
            samples=1000,
            jitter_std=0.06,
            seed=42,
            target_confidence=0.99,
        )
        assert res.passed is True
        assert res.confidence >= 0.99
        assert res.p99_pool_ratio <= 1.0

    def test_unsafe_configuration_rejected(self) -> None:
        res = monte_carlo_n1_check(
            base_db_ratio=0.80,
            load_shift_pct=0.20,
            shed_pct=0.0,
            alpha=0.75,
            samples=1000,
            jitter_std=0.08,
            seed=42,
            target_confidence=0.99,
        )
        assert res.passed is False
        assert res.confidence < 0.99
        assert res.p99_pool_ratio > 1.0

    def test_shedding_improves_confidence(self) -> None:
        no_shed = monte_carlo_n1_check(0.68, load_shift_pct=0.10, shed_pct=0.0, alpha=0.75, samples=1000, seed=7)
        with_shed = monte_carlo_n1_check(0.68, load_shift_pct=0.10, shed_pct=0.25, alpha=0.75, samples=1000, seed=7)
        assert with_shed.confidence > no_shed.confidence
        assert with_shed.p99_pool_ratio < no_shed.p99_pool_ratio


class TestOptimizeRemediationMix:
    def test_already_safe_returns_zero_blast_radius(self) -> None:
        res = optimize_remediation_mix(current_cpu=0.40, base_db_ratio=0.45, replicas=4, alpha=0.75)
        assert res.feasible is True
        assert res.replica_delta == 0
        assert res.shed_pct == 0.0
        assert res.blast_radius == 0.0
        assert res.projected_headroom >= 0.0
        assert res.projected_db_pool_ratio <= 1.0

    def test_prefers_bounded_scale_over_shedding_when_db_safe(self) -> None:
        res = optimize_remediation_mix(
            current_cpu=0.75,
            base_db_ratio=0.45,
            replicas=3,
            max_replica_delta=4,
            max_shed_pct=0.50,
            alpha=0.75,
        )
        assert res.feasible is True
        assert res.replica_delta >= 1
        assert res.shed_pct == 0.0
        assert res.projected_headroom >= 0.0
        assert res.projected_db_pool_ratio <= 1.0

    def test_uses_shedding_when_db_pool_near_limit(self) -> None:
        res = optimize_remediation_mix(
            current_cpu=0.60,
            base_db_ratio=0.82,
            replicas=4,
            max_replica_delta=4,
            max_shed_pct=0.50,
            alpha=0.75,
        )
        assert res.feasible is True
        assert res.shed_pct > 0.0
        assert res.projected_db_pool_ratio <= 1.0

    def test_infeasible_returns_feasible_false(self) -> None:
        res = optimize_remediation_mix(
            current_cpu=0.95,
            base_db_ratio=1.80,
            replicas=2,
            max_replica_delta=1,
            max_shed_pct=0.10,
            alpha=0.75,
        )
        assert res.feasible is False
        assert res.reason == "no_feasible_remediation_mix"


class TestSPRTEvaluator:
    def test_wald_bounds_match_formula(self) -> None:
        ev = SPRTEvaluator(alpha=0.05, beta=0.10)
        assert ev.upper_bound == pytest.approx(math.log(0.90 / 0.05))
        assert ev.lower_bound == pytest.approx(math.log(0.10 / 0.95))

    def test_bernoulli_early_accept_recovered(self) -> None:
        ev = SPRTEvaluator(alpha=0.05, beta=0.05, mode="bernoulli", p0=0.50, p1=0.95)
        res = ev.evaluate_batch([True] * 20)
        assert res.decision == "accept_recovered"
        assert res.llr >= res.upper_bound
        assert res.sample_count < 20  # Early stopping triggered.

    def test_bernoulli_early_reject_rollback(self) -> None:
        ev = SPRTEvaluator(alpha=0.05, beta=0.05, mode="bernoulli", p0=0.50, p1=0.95)
        res = ev.evaluate_batch([False] * 10)
        assert res.decision == "reject_rollback"
        assert res.llr <= res.lower_bound
        assert res.sample_count < 10

    def test_bernoulli_continue_and_reset(self) -> None:
        ev = SPRTEvaluator(alpha=0.05, beta=0.05, mode="bernoulli", p0=0.50, p1=0.95)
        res = ev.update(True)
        assert res.decision == "continue"
        assert res.sample_count == 1
        assert res.lower_bound < res.llr < res.upper_bound
        ev.reset()
        state = ev.state()
        assert state.sample_count == 0
        assert state.llr == 0.0
        assert state.decision == "continue"

    def test_normal_mode_accept_and_rollback(self) -> None:
        ev = SPRTEvaluator(alpha=0.05, beta=0.05, mode="normal", mu0=0.08, mu1=0.01, sigma=0.03)
        acc = ev.evaluate_batch([0.008, 0.012, 0.005, 0.010, 0.009])
        assert acc.decision == "accept_recovered"
        assert acc.llr >= acc.upper_bound

        ev.reset()
        rej = ev.evaluate_batch([0.09, 0.11, 0.085, 0.10, 0.095])
        assert rej.decision == "reject_rollback"
        assert rej.llr <= rej.lower_bound

    def test_normal_mode_continue_on_ambiguous_samples(self) -> None:
        ev = SPRTEvaluator(alpha=0.01, beta=0.01, mode="normal", mu0=0.08, mu1=0.01, sigma=0.05)
        res = ev.evaluate_batch([0.045, 0.044, 0.046])
        assert res.decision == "continue"
        assert res.sample_count == 3
