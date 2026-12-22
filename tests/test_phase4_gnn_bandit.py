"""Tests for Phase 4 causal ranker, shielded bandit, PID controller, and SimHash."""

from __future__ import annotations

import math

import pytest

from sentinel_pcc.investigator.causal_ranker import (
    DirectedCausalEdge,
    discover_lagged_causal_edges,
    rank_root_causes,
)
from sentinel_pcc.remediation.shielded_bandit import (
    PIDController,
    ShieldedBandit,
    compute_fault_simhash,
    hamming_distance,
)


class TestCausalDiscovery:
    def test_lagged_edge_directionality_and_lag(self) -> None:
        # Base spike wave on db; checkout lags by 2, api lags by 4.
        n = 40
        db = [math.sin(i * 0.45) + (3.0 if 10 <= i <= 14 else 0.0) for i in range(n)]
        checkout = [0.0, 0.0] + db[:-2]
        api = [0.0, 0.0] + checkout[:-2]

        edges = discover_lagged_causal_edges(
            {"db": db, "checkout": checkout, "api": api},
            max_lag=5,
            min_corr=0.75,
        )
        edge_map = {(e.source, e.target): e for e in edges}

        assert ("db", "checkout") in edge_map
        assert edge_map[("db", "checkout")].best_lag == 2
        assert edge_map[("db", "checkout")].correlation > 0.9

        assert ("checkout", "api") in edge_map
        assert edge_map[("checkout", "api")].best_lag == 2
        assert edge_map[("checkout", "api")].correlation > 0.9

        assert ("db", "api") in edge_map
        assert edge_map[("db", "api")].best_lag == 4

        # No reverse edges should be emitted.
        assert ("checkout", "db") not in edge_map
        assert ("api", "checkout") not in edge_map
        assert ("api", "db") not in edge_map

    def test_handles_constant_and_short_series(self) -> None:
        edges = discover_lagged_causal_edges(
            {"a": [1.0, 1.0, 1.0, 1.0, 1.0], "b": [1.0, 2.0], "c": [0.0, 1.0, 2.0, 3.0, 4.0]},
            max_lag=3,
            min_corr=0.5,
        )
        assert edges == []

    def test_validates_parameters(self) -> None:
        with pytest.raises(ValueError):
            discover_lagged_causal_edges({}, max_lag=0)
        with pytest.raises(ValueError):
            discover_lagged_causal_edges({}, min_corr=1.5)


class TestRootCauseRanker:
    def test_ranks_true_upstream_root_above_downstream_symptoms(self) -> None:
        nodes = ["api", "checkout", "payments", "db"]
        edges = [
            DirectedCausalEdge(source="db", target="payments", best_lag=1, correlation=0.95),
            DirectedCausalEdge(source="db", target="checkout", best_lag=1, correlation=0.93),
            DirectedCausalEdge(source="payments", target="api", best_lag=1, correlation=0.90),
            DirectedCausalEdge(source="checkout", target="api", best_lag=1, correlation=0.89),
        ]
        # Downstream symptoms have higher z-scores than the root db.
        zscores = {"api": 6.5, "checkout": 5.0, "payments": 4.8, "db": 2.5}

        ranked = rank_root_causes(nodes, edges, zscores, damping=0.85, iterations=40, top_k=4)
        assert len(ranked) == 4
        assert ranked[0].service == "db"
        assert ranked[0].rank == 1
        assert ranked[0].score > ranked[1].score

    def test_deterministic_and_handles_tuple_edges_and_empty_inputs(self) -> None:
        assert rank_root_causes([], [], {}) == []
        nodes = ["svc_a", "svc_b"]
        edges = [("svc_a", "svc_b")]
        zscores = {"svc_a": 0.0, "svc_b": 0.0}
        first = rank_root_causes(nodes, edges, zscores)
        second = rank_root_causes(nodes, edges, zscores)
        assert first == second
        assert first[0].service == "svc_a"


class TestShieldedBandit:
    def test_converges_to_best_safe_action(self) -> None:
        bandit = ShieldedBandit(seed=123)
        candidates = ["eop_scale", "eop_restart", "eop_shed"]
        shield = lambda action: True  # noqa: E731

        # Train: eop_scale succeeds fast; others mostly fail.
        for _ in range(30):
            bandit.update("cpu_saturation", "eop_scale", success=True, latency_norm=0.1)
            bandit.update("cpu_saturation", "eop_restart", success=False, latency_norm=0.8)
            bandit.update("cpu_saturation", "eop_shed", success=False, latency_norm=0.5)

        picks = [bandit.select_action("cpu_saturation", candidates, shield) for _ in range(25)]
        assert picks.count("eop_scale") >= 22

    def test_never_returns_shielded_action_even_with_highest_posterior(self) -> None:
        bandit = ShieldedBandit(seed=7)
        # Give "unsafe_action" an overwhelming reward history.
        for _ in range(60):
            bandit.update("db_pool", "unsafe_action", success=True, latency_norm=0.0)
            bandit.update("db_pool", "safe_a", success=False, latency_norm=1.0)
            bandit.update("db_pool", "safe_b", success=False, latency_norm=1.0)

        assert bandit.posterior_mean("db_pool", "unsafe_action") > 0.95
        shield = lambda action: action != "unsafe_action"  # noqa: E731

        for _ in range(100):
            chosen = bandit.select_action(
                "db_pool",
                ["unsafe_action", "safe_a", "safe_b"],
                shield,
            )
            assert chosen in {"safe_a", "safe_b"}
            assert chosen != "unsafe_action"

    def test_returns_none_when_all_shielded_and_is_deterministic(self) -> None:
        b1 = ShieldedBandit(seed=99)
        b2 = ShieldedBandit(seed=99)
        assert b1.select_action("d", ["a", "b"], lambda _: False) is None
        for _ in range(10):
            assert b1.select_action("d", ["a", "b", "c"], lambda _: True) == b2.select_action(
                "d", ["a", "b", "c"], lambda _: True
            )


class TestPIDController:
    def test_stabilizes_toward_setpoint_and_clamps_output(self) -> None:
        pid = PIDController(kp=0.6, ki=0.08, kd=0.1, output_min=-0.5, output_max=0.5)
        measured = 0.0
        setpoint = 10.0

        for _ in range(60):
            delta = pid.update(setpoint=setpoint, measured=measured, dt=1.0)
            assert -0.5 <= delta <= 0.5
            measured += delta

        assert abs(measured - setpoint) < 0.25

    def test_anti_windup_prevents_integral_explosion(self) -> None:
        pid = PIDController(
            kp=0.5,
            ki=0.2,
            kd=0.0,
            output_min=-1.0,
            output_max=1.0,
            integral_min=-2.0,
            integral_max=2.0,
        )
        # Sustained huge positive error saturates output immediately.
        for _ in range(50):
            out = pid.update(setpoint=100.0, measured=0.0, dt=1.0)
            assert out == 1.0
        assert abs(pid.integral) <= 2.0

        # When error reverses slightly, controller responds promptly without huge windup lag.
        out_rev = pid.update(setpoint=0.0, measured=10.0, dt=1.0)
        assert out_rev < 0.0

        pid.reset()
        assert pid.integral == 0.0

    def test_rejects_non_positive_dt(self) -> None:
        pid = PIDController()
        with pytest.raises(ValueError):
            pid.update(1.0, 0.0, dt=0.0)


class TestFaultSimHash:
    def test_near_duplicates_have_small_hamming_distance(self) -> None:
        a = "Timeout connecting to primary postgres database pool in checkout service"
        b = "Timeout connecting to primary postgres database pool in checkout svc"
        unrelated = "TLS certificate expired on public ingress gateway edge router"

        ha = compute_fault_simhash(a, bits=64)
        hb = compute_fault_simhash(b, bits=64)
        hu = compute_fault_simhash(unrelated, bits=64)

        assert hamming_distance(ha, ha) == 0
        dist_near = hamming_distance(ha, hb)
        dist_far = hamming_distance(ha, hu)
        assert dist_near < 15
        assert dist_near < dist_far

    def test_supports_wider_bit_lengths(self) -> None:
        h128_a = compute_fault_simhash("redis cache eviction storm on shard 1", bits=128)
        h128_b = compute_fault_simhash("redis cache eviction storm on shard 2", bits=128)
        assert hamming_distance(h128_a, h128_b) < 32
        assert compute_fault_simhash("   ") == 0
