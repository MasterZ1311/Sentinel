"""Property-based invariants, chaos GameDays, circuit breakers, bulkheads, SLO burn-rates & cyclic N-1 tests."""

from __future__ import annotations

import json
import math
import random
import sqlite3
import threading
import time
from datetime import timedelta
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from sentinel_pcc import (
    ActionType,
    ChaosAbortCriteria,
    ChaosExperimentSpec,
    ChaosGameDayRunner,
    FaultDomain,
    PoEMLedger,
    RemediationIntent,
    ResilienceCoordinator,
    SLOPolicyEngine,
    SLOSpec,
    ServiceEdge,
    ServiceNode,
    TargetCircuitBreaker,
    TelemetrySnapshot,
    VerdictStatus,
    WebhookActuatorClient,
    calculate_blast_radius,
    generate_promql_rules,
    normalize_telemetry_payload,
)
from sentinel_pcc.app import create_app
from sentinel_pcc.cli import main as cli_main
from sentinel_pcc.n1_solver import evaluate_n1_contingency
from sentinel_pcc.net_utils import validate_webhook_url
from sentinel_pcc.resilience import BulkheadPool, BulkheadRejectedError, compute_backoff_delay


def _node(
    svc: str,
    node_type: str = "service",
    *,
    replicas: int = 3,
    healthy: int = 3,
    cpu: float = 0.45,
    mem: float = 0.45,
    p99: float = 75.0,
    err: float = 0.004,
    active_conn: int = 30,
    max_conn: int = 200,
) -> ServiceNode:
    return ServiceNode(
        service_id=svc,
        node_type=node_type,  # type: ignore[arg-type]
        replicas=replicas,
        healthy_replicas=healthy,
        cpu_util=cpu,
        mem_util=mem,
        p99_latency_ms=p99,
        error_rate=err,
        active_connections=active_conn,
        max_connections=max_conn,
        current_git_sha="a1b2c3d4",
    )


def test_pbt_n1_solver_monotonicity_and_cyclic_multi_tier_cascades() -> None:
    rng = random.Random(20261206)
    now = TelemetrySnapshot(
        snapshot_id="seed",
        nodes=[],
        edges=[],
        spans=[],
        active_alerts=[],
    ).captured_at

    # 1. Explicit multi-tier saturation & cyclic retry amplification blocks
    cyclic_snap = TelemetrySnapshot(
        snapshot_id="snap-cycle",
        captured_at=now,
        nodes=[
            _node("svc-a", replicas=4, healthy=4, cpu=0.42),
            _node("svc-b", replicas=2, healthy=2, cpu=0.88),
            _node("orders-db", "database", replicas=1, healthy=1, active_conn=75, max_conn=100),
        ],
        edges=[
            ServiceEdge(source="svc-a", target="svc-b"),
            ServiceEdge(source="svc-b", target="svc-a"),
            ServiceEdge(source="svc-b", target="orders-db"),
        ],
        spans=[],
        active_alerts=[],
    )
    cycle_res = evaluate_n1_contingency(
        RemediationIntent(
            target_id="svc-a",
            eop_id="EOP-OOM-CLAMP",
            action_type=ActionType.RESTART_SERVICE,
            replica_delta=0,
            shed_pct=0.0,
            estimated_load_shift_pct=0.35,
            pre_signed_rollback_token="rbk-cycle",
        ),
        cyclic_snap,
        now_ts=now,
    )
    assert cycle_res.passed is False
    assert (
        "n1_db_pool_cascade" in cycle_res.reason
        or "n1_downstream_tier_cascade" in cycle_res.reason
        or "n1_cyclic_retry_amplification" in cycle_res.reason
    )

    # Also explicitly test cyclic retry amplification when headroom < 0.20 despite healthy DB
    pure_cycle_snap = TelemetrySnapshot(
        snapshot_id="snap-pure-cycle",
        captured_at=now,
        nodes=[
            _node("svc-a", replicas=3, healthy=3, cpu=0.42),
            _node("svc-b", replicas=4, healthy=4, cpu=0.25),
        ],
        edges=[
            ServiceEdge(source="svc-a", target="svc-b"),
            ServiceEdge(source="svc-b", target="svc-a"),
        ],
        spans=[],
        active_alerts=[],
    )
    pure_cycle_res = evaluate_n1_contingency(
        RemediationIntent(
            target_id="svc-a",
            eop_id="EOP-OOM-CLAMP",
            action_type=ActionType.RESTART_SERVICE,
            replica_delta=0,
            shed_pct=0.0,
            estimated_load_shift_pct=0.10,
            pre_signed_rollback_token="rbk-pure-cycle",
        ),
        pure_cycle_snap,
        now_ts=now,
    )
    assert pure_cycle_res.passed is False
    assert "n1_cyclic_retry_amplification" in pure_cycle_res.reason

    # 2. Seeded 150-case property sweep verifying N-1 invariants & monotonicity
    for _ in range(150):
        replicas = rng.randint(1, 8)
        healthy = rng.randint(1, replicas)
        cpu = round(rng.uniform(0.05, 0.98), 3)
        active_conn = rng.randint(0, 120)
        max_conn = rng.randint(50, 200)
        age = rng.choice([0.0, 2.0, 9.5, 12.0, -3.5])
        action = rng.choice(
            [
                ActionType.RESTART_SERVICE,
                ActionType.SCALE_REPLICAS,
                ActionType.SHED_NONCRITICAL,
                ActionType.THROTTLE_POOL,
            ]
        )
        delta = rng.randint(max(-4, -replicas), 4) if action == ActionType.SCALE_REPLICAS else 0
        shed = round(rng.uniform(0.0, 0.5), 2)

        snap = TelemetrySnapshot(
            snapshot_id="snap-pbt",
            captured_at=now - timedelta(seconds=age),
            nodes=[
                _node("svc-x", replicas=replicas, healthy=healthy, cpu=cpu),
                _node("db-x", "database", replicas=1, healthy=1, active_conn=active_conn, max_conn=max_conn),
            ],
            edges=[ServiceEdge(source="svc-x", target="db-x")],
            spans=[],
            active_alerts=[],
        )
        intent = RemediationIntent(
            target_id="svc-x",
            eop_id="EOP-TEST",
            action_type=action,
            replica_delta=delta,
            shed_pct=shed,
            estimated_load_shift_pct=min(0.5, shed or 0.2),
            pre_signed_rollback_token="rbk-pbt",
        )
        res = evaluate_n1_contingency(intent, snap, now_ts=now)

        # Invariant A: Stale or future-skewed telemetry ALWAYS fails closed
        if age > 10.0 or age < -2.0:
            assert res.stale_telemetry is True
            assert res.passed is False
            continue

        # Invariant B: Zero surviving capacity ALWAYS fails
        surv = (
            max(0, healthy - 1)
            if action == ActionType.RESTART_SERVICE
            else (max(0, healthy + delta) if action == ActionType.SCALE_REPLICAS else healthy)
        )
        if surv == 0:
            assert res.passed is False
            assert res.min_post_action_headroom == -1.0

        # Invariant C: Monotonicity — worsening CPU load or dropping healthy replicas cannot fix a failed check
        if not res.passed:
            worse_snap = snap.model_copy(
                update={
                    "nodes": [
                        _node(
                            "svc-x",
                            replicas=replicas,
                            healthy=max(0, healthy - 1),
                            cpu=min(1.0, cpu + 0.1),
                        ),
                        snap.nodes[1],
                    ]
                }
            )
            worse_res = evaluate_n1_contingency(intent, worse_snap, now_ts=now)
            assert worse_res.passed is False


def test_pbt_external_telemetry_normalizer_invariants() -> None:
    rng = random.Random(4242)
    weird_floats = [0.0, 0.5, 1.0, -5.0, 999.0, float("nan"), float("inf"), None, "bad"]
    for i in range(120):
        mode = i % 3
        if mode == 0:
            payload = {
                "services": [
                    {
                        "id": f"svc-{rng.randint(1, 5)}",
                        "cpu": rng.choice(weird_floats),
                        "mem": rng.choice(weird_floats),
                        "p99_ms": rng.choice(weird_floats),
                        "error_rate": rng.choice(weird_floats),
                        "replicas": rng.randint(-2, 6),
                        "healthy_replicas": rng.randint(-1, 8),
                        "depends_on": [f"db-{rng.randint(1, 2)}"],
                    },
                    {"id": "db-1", "type": "database", "max_connections": rng.randint(0, 100)},
                ]
            }
            fmt, snap = normalize_telemetry_payload(payload)
            assert fmt == "simple"
        elif mode == 1:
            payload = {
                "alerts": [
                    {
                        "status": rng.choice(["firing", "resolved"]),
                        "labels": {"service": "orders-service", "alertname": rng.choice(["OOMHigh", "DBPool", "Latency"])},
                        "annotations": {"summary": "Generated chaos alert"},
                        "startsAt": rng.choice(["2026-12-06T00:00:00Z", "bad-ts", None]),
                    }
                ]
            }
            fmt, snap = normalize_telemetry_payload(payload)
            assert fmt == "alertmanager"
        else:
            payload = {
                "resourceSpans": [
                    {
                        "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "gw"}}]},
                        "scopeSpans": [
                            {
                                "spans": [
                                    {
                                        "spanId": f"sp-{i}",
                                        "status": {"code": rng.choice(["OK", "ERROR"])},
                                        "attributes": [{"key": "latency_ms", "value": {"doubleValue": float(rng.randint(10, 900))}}],
                                    }
                                ]
                            }
                        ],
                    }
                ]
            }
            fmt, snap = normalize_telemetry_payload(payload)
            assert fmt == "otlp"

        # Output bounds invariant: every metric finite and normalized
        for n in snap.nodes:
            assert 0.0 <= n.cpu_util <= 1.0
            assert 0.0 <= n.mem_util <= 1.0
            assert 0.0 <= n.error_rate <= 1.0
            assert 0 <= n.healthy_replicas <= n.replicas
            assert math.isfinite(n.p99_latency_ms)


def test_pbt_ledger_tamper_and_ssrf_properties(tmp_path: Path) -> None:
    rng = random.Random(9001)
    # Property: arbitrary ledger chains always verify until tampered
    for trial in range(10):
        db = tmp_path / f"pbt_{trial}.db"
        ledger = PoEMLedger(db_path=str(db), hmac_secret="pbt-hmac-secret-32-bytes-minimum!!")
        count = rng.randint(3, 8)
        for j in range(count):
            ledger.append_step(f"inc-{j}", "tvk_verification", f"payload-{rng.random()}", "approved_auto")
        ok, errs = ledger.verify_chain()
        assert ok is True and errs == []
        ledger.close()

        # Mutate a random row -> verify_chain MUST fail
        victim = rng.randint(1, count)
        conn = sqlite3.connect(str(db))
        conn.execute("UPDATE poem_ledger SET verdict_status = 'forged' WHERE seq = ?", (victim,))
        conn.commit()
        conn.close()

        ledger2 = PoEMLedger(db_path=str(db), hmac_secret="pbt-hmac-secret-32-bytes-minimum!!")
        ok2, _errs2 = ledger2.verify_chain()
        assert ok2 is False
        ledger2.close()

    # Property: SSRF blocker catches generated IMDS, private CIDRs, plaintext, and userinfo URLs in prod
    bad_hosts = [
        f"http://169.254.{rng.randint(0, 255)}.{rng.randint(1, 254)}/meta",
        f"https://169.254.169.254/token-{rng.randint(1, 99)}",
        f"https://10.{rng.randint(0, 255)}.{rng.randint(0, 255)}.10/hook",
        f"https://192.168.{rng.randint(0, 255)}.5/hook",
        "https://[fe80::1]/hook",
        "https://hooks.ops.example.com@127.0.0.1/hook",
        "http://hooks.ops.example.com/hook",
    ]
    for url in bad_hosts:
        with pytest.raises(ValueError, match="webhook_ssrf_blocked"):
            validate_webhook_url(
                url,
                require_https=True,
                allowed_hosts=("hooks.ops.example.com",),
                block_private_ips=True,
                resolve_dns=False,
            )


def test_slo_multi_window_burn_rates_promql_and_budget_freeze(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SENTINEL_ENV", "staging")
    monkeypatch.setenv("SENTINEL_SANDBOX_MODE", "push")
    monkeypatch.setenv("SENTINEL_LEDGER_PATH", str(tmp_path / "slo.db"))
    monkeypatch.setenv("SENTINEL_HMAC_SECRET", "staging-hmac-secret-32-bytes-min!!")
    monkeypatch.setenv("SENTINEL_CONTROL_PLANE_TOKEN", "staging-cp-token-16c")

    # PromQL rule synthesis + burn-rate classification
    spec = SLOSpec(
        service_id="orders-service",
        target_availability=0.999,
        window_days=30,
        max_p99_latency_ms=250.0,
        enforce_budget_freeze=True,
    )
    rules = generate_promql_rules(spec)
    assert "fast_burn_page_1h_5m" in rules
    assert "14.4" in rules["fast_burn_page_1h_5m"]

    engine = SLOPolicyEngine([spec])
    hot_st = engine.evaluate_service("orders-service", instant_error_rate=0.05, instant_p99_ms=340.0)
    assert hot_st.fast_burn_alert is True
    assert hot_st.latency_slo_breached is True
    assert hot_st.freeze_autonomous_changes is True

    # End-to-end API SLO registration + forced escalation to HITL when error budget freezes auto-heal
    headers = {"X-Control-Plane-Token": "staging-cp-token-16c"}
    with TestClient(create_app()) as client:
        r_slo = client.post(
            "/api/v1/slos",
            json=spec.model_dump(mode="json"),
            headers=headers,
        )
        assert r_slo.status_code == 200

        # Push high-error-rate telemetry that would normally auto-restart OOM,
        # but SLO freeze escalates it to AWAITING_HITL instead of unattended mutation!
        r_push = client.post(
            "/api/v1/telemetry/ingest/auto",
            json={
                "source_format": "simple",
                "auto_heal": True,
                "fast_hold": True,
                "payload": {
                    "services": [
                        {
                            "id": "orders-service",
                            "mem": 0.92,
                            "cpu": 0.45,
                            "p99_ms": 360.0,
                            "error_rate": 0.12,
                            "replicas": 3,
                            "healthy_replicas": 3,
                            "git_sha": "a1b2c3d4",
                            "depends_on": ["orders-db"],
                        },
                        {
                            "id": "orders-db",
                            "type": "database",
                            "replicas": 1,
                            "healthy_replicas": 1,
                            "active_connections": 25,
                            "max_connections": 100,
                            "git_sha": "pg16-stable",
                        },
                    ]
                },
            },
            headers=headers,
        )
        assert r_push.status_code == 200
        inc = r_push.json()["auto_heal_result"]["incident"]
        assert inc["verdict"]["status"] == VerdictStatus.AWAITING_HITL.value
        assert any("slo_budget_freeze" in r for r in inc["verdict"]["reasons"])

        r_stat = client.get("/api/v1/slos/status", headers=headers)
        assert r_stat.status_code == 200
        assert "orders-service" in r_stat.json()["frozen_services"]


def test_circuit_breaker_bulkhead_backoff_and_webhook_integration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Backoff bounds
    for attempt in range(4):
        d = compute_backoff_delay(attempt, base_delay_sec=0.05, max_delay_sec=0.2)
        assert 0.0 <= d <= 0.2

    # 2. Bulkhead isolation test
    bh = BulkheadPool(default_max_concurrent=1, acquire_timeout_sec=0.05)
    entered = threading.Event()
    release = threading.Event()
    rejected = [False]

    def _holder() -> None:
        with bh.guard("orders-service"):
            entered.set()
            release.wait(timeout=2.0)

    t = threading.Thread(target=_holder, daemon=True)
    t.start()
    assert entered.wait(timeout=2.0)
    try:
        with bh.guard("orders-service"):
            pass
    except BulkheadRejectedError:
        rejected[0] = True
    release.set()
    t.join(timeout=2.0)
    assert rejected[0] is True
    assert bh.status()["orders-service"]["rejected"] == 1

    # 3. WebhookActuatorClient retry + CircuitBreaker state transitions + identical nonce on retries
    calls: list[dict[str, str]] = []
    attempt_num = [0]

    def _handler(req: httpx.Request) -> httpx.Response:
        attempt_num[0] += 1
        body = json.loads(req.content.decode("utf-8"))
        calls.append({"attempt": str(attempt_num[0]), "nonce": body["nonce"]})
        # First request: 503 then 200 (proves transient retry with identical nonce!)
        if attempt_num[0] == 1:
            return httpx.Response(503, json={"err": "transient"})
        if attempt_num[0] == 2:
            return httpx.Response(200, json={"ok": True})
        # Subsequent requests fail with 500 to trip circuit breaker (threshold=2)
        return httpx.Response(500, json={"err": "down"})

    resilience = ResilienceCoordinator(failure_threshold=2, recovery_timeout_sec=0.1)
    client_http = httpx.Client(transport=httpx.MockTransport(_handler))
    wh = WebhookActuatorClient(
        "https://hooks.ops.example.com/actuate",
        hmac_secret="prod-hmac-secret-32-bytes-minimum!",
        http_client=client_http,
        allowed_hosts=("hooks.ops.example.com",),
        resilience=resilience,
        max_retries=1,
    )
    intent = RemediationIntent(
        target_id="orders-service",
        eop_id="EOP-OOM-CLAMP",
        action_type=ActionType.RESTART_SERVICE,
        replica_delta=0,
        shed_pct=0.0,
        estimated_load_shift_pct=0.2,
        pre_signed_rollback_token="rbk-cb-1",
    )

    # First dispatch succeeds on retry with identical nonce
    ok1, _msg1 = wh.dispatch("execute", intent, incident_id="inc-cb-1")
    assert ok1 is True
    assert len(calls) == 2
    assert calls[0]["nonce"] == calls[1]["nonce"]

    # Two hard 500 dispatches trip the circuit breaker OPEN
    ok2, _ = wh.dispatch("execute", intent, incident_id="inc-cb-2")
    ok3, _ = wh.dispatch("execute", intent, incident_id="inc-cb-3")
    assert ok2 is False and ok3 is False
    assert resilience.breaker_for("webhook:hooks.ops.example.com").state == "open"

    # Next call is immediately short-circuited without touching HTTP transport
    prev_attempts = attempt_num[0]
    ok4, msg4 = wh.dispatch("execute", intent, incident_id="inc-cb-4")
    assert ok4 is False
    assert "webhook_circuit_open" in msg4
    assert attempt_num[0] == prev_attempts

    # Expose & reset resilience via control plane routes
    monkeypatch.setenv("SENTINEL_ENV", "staging")
    monkeypatch.setenv("SENTINEL_SANDBOX_MODE", "memory")
    monkeypatch.setenv("SENTINEL_LEDGER_PATH", str(tmp_path / "res.db"))
    monkeypatch.setenv("SENTINEL_HMAC_SECRET", "staging-hmac-secret-32-bytes-min!!")
    monkeypatch.setenv("SENTINEL_CONTROL_PLANE_TOKEN", "staging-cp-token-16c")
    headers = {"X-Control-Plane-Token": "staging-cp-token-16c"}
    with TestClient(create_app()) as api_client:
        r_get = api_client.get("/api/v1/resilience/status", headers=headers)
        assert r_get.status_code == 200
        assert "circuit_breakers" in r_get.json() and "bulkheads" in r_get.json()
        r_rst = api_client.post("/api/v1/resilience/reset", headers=headers)
        assert r_rst.status_code == 200
        assert r_rst.json()["status"] == "resilience_reset_ok"


def test_bounded_chaos_gameday_abort_blast_radius_and_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # 1. Blast-radius tier classification
    green = calculate_blast_radius(traffic_share=0.05, duration_min=5.0)
    assert green["risk_tier"] == "GREEN" and green["recommendation"] == "PROCEED"

    red = calculate_blast_radius(
        traffic_share=1.0,
        duration_min=60.0,
        expected_impact_availability=0.80,
    )
    assert red["risk_tier"] == "RED" and red["recommendation"] == "ABORT"

    # 2. Control Plane Chaos GameDay API: RED rejected pre-flight; stop-condition aborts & restores
    monkeypatch.setenv("SENTINEL_ENV", "staging")
    monkeypatch.setenv("SENTINEL_SANDBOX_MODE", "memory")
    monkeypatch.setenv("SENTINEL_LEDGER_PATH", str(tmp_path / "chaos.db"))
    monkeypatch.setenv("SENTINEL_HMAC_SECRET", "staging-hmac-secret-32-bytes-min!!")
    monkeypatch.setenv("SENTINEL_CONTROL_PLANE_TOKEN", "staging-cp-token-16c")

    headers = {"X-Control-Plane-Token": "staging-cp-token-16c"}
    with TestClient(create_app()) as client:
        # RED blast radius aborted pre-flight
        r_red = client.post(
            "/api/v1/chaos/run",
            json={
                "target_service": "orders-service",
                "attack_type": "latency_spike",
                "traffic_share": 1.0,
                "duration_min": 60.0,
                "expected_impact_availability": 0.80,
                "auto_remediate": False,
            },
            headers=headers,
        )
        assert r_red.status_code == 200
        assert r_red.json()["status"] == "rejected_red_blast_radius"

        # Blackhole breaching abort criteria triggers automatic stop condition & baseline restore
        r_abort = client.post(
            "/api/v1/chaos/run",
            json={
                "target_service": "orders-service",
                "attack_type": "dependency_blackhole",
                "traffic_share": 0.4,
                "duration_min": 2.0,
                "auto_remediate": True,
                "abort_criteria": {"max_p99_latency_ms": 800.0, "max_error_rate": 0.10},
            },
            headers=headers,
        )
        assert r_abort.status_code == 200
        d_ab = r_abort.json()
        assert d_ab["aborted"] is True
        assert d_ab["status"] == "aborted_stop_condition"
        assert d_ab["baseline_restored"] is True
        assert "Chaos GameDay Report" in d_ab["postmortem_markdown"]

        # Verify steady-state baseline was actually restored on live telemetry
        snap_after = client.get("/api/v1/telemetry/snapshot", headers=headers).json()["snapshot"]
        orders_after = next(n for n in snap_after["nodes"] if n["service_id"] == "orders-service")
        assert orders_after["error_rate"] < 0.05

        # Healed controlled resource exhaustion GameDay completes & writes PoEM ledger events
        r_ok = client.post(
            "/api/v1/chaos/run",
            json={
                "target_service": "orders-service",
                "attack_type": "resource_exhaustion",
                "traffic_share": 0.05,
                "duration_min": 5.0,
                "auto_remediate": True,
                "abort_criteria": {"max_p99_latency_ms": 1000.0, "max_error_rate": 0.25},
            },
            headers=headers,
        )
        assert r_ok.status_code == 200
        assert r_ok.json()["status"] in ("healed_verified", "confirmed_resilient")
        assert r_ok.json()["baseline_restored"] is True

        exps = client.get("/api/v1/chaos/experiments", headers=headers).json()
        assert len(exps) >= 3

        ledger = client.get("/api/v1/ledger", headers=headers).json()
        assert any(e["event_type"] == "chaos_experiment_completed" for e in ledger)

    # 3. Prod guard rejects chaos without explicit SENTINEL_ALLOW_PROD_CHAOS=true
    monkeypatch.setenv("SENTINEL_ENV", "prod")
    rc_prod = cli_main(["gameday", "--target", "orders-service", "--json"])
    assert rc_prod == 1
    assert json.loads(capsys.readouterr().out)["status"] == "blocked_prod_safety"

    # Non-prod CLI gameday succeeds cleanly
    monkeypatch.setenv("SENTINEL_ENV", "staging")
    rc_stg = cli_main(["gameday", "--target", "orders-service", "--attack", "latency_spike", "--json"])
    assert rc_stg == 0
    assert json.loads(capsys.readouterr().out)["status"] in ("aborted_stop_condition", "confirmed_resilient")
