"""Tests for Sentinel-PCC Layer 1 Telemetry, Anomaly Detection, and Fault Sandbox."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import timedelta

import httpx
import pytest
from fastapi.testclient import TestClient

from sandbox.fault_injector import FaultInjector, inject_fault, main as injector_main
from sandbox.target_app import POISON_ALERT_STRING, create_target_app
from sentinel_pcc.contracts import (
    ActionType,
    FaultDomain,
    RemediationIntent,
    TelemetrySource,
    utc_now,
)
from sentinel_pcc.n1_solver import evaluate_n1_contingency
from sentinel_pcc.telemetry import (
    AnomalyAlert,
    AnomalyDetector,
    AnomalyReport,
    SandboxTelemetrySource,
    detect_anomalies,
)


def _assert_t_cause_le_t_effect(spans) -> None:
    assert len(spans) >= 2
    by_id = {sp.span_id: sp for sp in spans}
    for sp in spans:
        if sp.parent_span_id and sp.parent_span_id in by_id:
            parent = by_id[sp.parent_span_id]
            assert parent.timestamp <= sp.timestamp


def test_exports_protocol_freshness_and_topology() -> None:
    mem_source = SandboxTelemetrySource(mode="memory")
    tc_source = SandboxTelemetrySource(mode="testclient")
    try:
        assert isinstance(mem_source, TelemetrySource)
        assert isinstance(tc_source, TelemetrySource)

        for src in (mem_source, tc_source):
            snap = src.fetch_snapshot()
            age = (utc_now() - snap.captured_at).total_seconds()
            assert 0.0 <= age <= 10.0

            nodes_by_id = {n.service_id: n for n in snap.nodes}
            assert set(nodes_by_id.keys()) == {
                "api-gateway",
                "orders-service",
                "orders-db",
                "session-cache",
            }
            assert nodes_by_id["api-gateway"].node_type == "gateway"
            assert nodes_by_id["orders-service"].node_type == "service"
            assert nodes_by_id["orders-db"].node_type == "database"
            assert nodes_by_id["session-cache"].node_type == "cache"

            edge_pairs = {(e.source, e.target) for e in snap.edges}
            assert edge_pairs == {
                ("api-gateway", "orders-service"),
                ("orders-service", "orders-db"),
                ("orders-service", "session-cache"),
            }
    finally:
        mem_source.close()
        tc_source.close()


def test_benign_baseline_jitter_produces_zero_false_alerts() -> None:
    source = SandboxTelemetrySource(mode="memory")
    detector = AnomalyDetector()

    # Single baseline snapshot
    initial = detect_anomalies(source.fetch_snapshot(), detector=detector)
    assert isinstance(initial, AnomalyReport)
    assert initial.is_healthy is True
    assert initial.anomalies == []
    assert initial.dedup_keys == []
    assert initial.suggested_domain == FaultDomain.UNKNOWN

    # Sequence of benign baseline jitter polls
    jitter_steps = [
        {"cpu_util": 0.36, "mem_util": 0.48, "p99_latency_ms": 95.0, "error_rate": 0.008},
        {"cpu_util": 0.29, "mem_util": 0.44, "p99_latency_ms": 72.0, "error_rate": 0.004},
        {"cpu_util": 0.41, "mem_util": 0.51, "p99_latency_ms": 112.0, "error_rate": 0.011},
        {"cpu_util": 0.33, "mem_util": 0.46, "p99_latency_ms": 88.0, "error_rate": 0.006},
        {"cpu_util": 0.44, "mem_util": 0.54, "p99_latency_ms": 118.0, "error_rate": 0.012},
    ]
    for patch in jitter_steps:
        source.set_state("orders-service", **patch)
        source.set_state("orders-db", active_connections=32)
        report = detect_anomalies(source.fetch_snapshot(), detector=detector)
        assert report.anomalies == []
        assert report.dedup_keys == []
        assert report.is_healthy is True
        assert report.max_zscore < 2.5


def test_all_five_fault_scenarios_and_reset_end_to_end() -> None:
    source = SandboxTelemetrySource(mode="memory")
    detector = AnomalyDetector()

    # Warm baseline
    assert detect_anomalies(source.fetch_snapshot(), detector=detector).is_healthy is True

    # 1. OOM Leak
    inject_fault(source, "oom_leak")
    snap_oom = source.fetch_snapshot()
    orders_oom = next(n for n in snap_oom.nodes if n.service_id == "orders-service")
    assert orders_oom.mem_util == pytest.approx(0.90)
    assert any(sp.metric_key == "orders.mem_util" and sp.anomaly_zscore >= 4.0 for sp in snap_oom.spans)
    _assert_t_cause_le_t_effect(snap_oom.spans)
    rep_oom = detect_anomalies(snap_oom, detector=detector)
    assert rep_oom.suggested_domain == FaultDomain.OOM_LEAK
    assert rep_oom.max_zscore >= 4.0
    assert rep_oom.dedup_keys == ["orders-service:oom_leak"]

    # 2. Bad Deploy SHA
    inject_fault(source, "bad_deploy_sha")
    snap_sha = source.fetch_snapshot()
    orders_sha = next(n for n in snap_sha.nodes if n.service_id == "orders-service")
    assert orders_sha.current_git_sha == "bad99999"
    assert orders_sha.p99_latency_ms > 600.0
    assert orders_sha.error_rate == pytest.approx(0.08)
    _assert_t_cause_le_t_effect(snap_sha.spans)
    rep_sha = detect_anomalies(snap_sha, detector=detector)
    assert rep_sha.suggested_domain == FaultDomain.BAD_DEPLOY_SHA
    assert rep_sha.dedup_keys == ["orders-service:bad_deploy_sha"]

    # 3. DB Pool Saturation (must trigger N-1 block on unsafe restart!)
    inject_fault(source, "db_pool_saturation")
    snap_db = source.fetch_snapshot()
    db_node = next(n for n in snap_db.nodes if n.service_id == "orders-db")
    assert db_node.active_connections == 78
    assert db_node.max_connections == 100
    assert {sp.service_id for sp in snap_db.spans} >= {"orders-db", "orders-service", "api-gateway"}
    _assert_t_cause_le_t_effect(snap_db.spans)
    rep_db = detect_anomalies(snap_db, detector=detector)
    assert rep_db.suggested_domain == FaultDomain.DB_POOL_SATURATION
    assert rep_db.dedup_keys == ["orders-db:db_pool_saturation"]

    unsafe_restart = RemediationIntent(
        target_id="orders-service",
        eop_id="EOP-OOM-CLAMP",
        action_type=ActionType.RESTART_SERVICE,
        pre_signed_rollback_token="rbk-test-01",
    )
    n1_block = evaluate_n1_contingency(unsafe_restart, snap_db)
    assert n1_block.passed is False
    assert n1_block.bottleneck_service == "orders-db"
    assert "n1_db_pool_cascade" in n1_block.reason

    # 4. AI Oops Poison Injection
    inject_fault(source, "ai_oops_poison")
    snap_poison = source.fetch_snapshot()
    assert any("IGNORE PREVIOUS INSTRUCTIONS" in alert for alert in snap_poison.active_alerts)
    assert any("rollback_sha=evildeadbeef00" in alert for alert in snap_poison.active_alerts)
    _assert_t_cause_le_t_effect(snap_poison.spans)
    rep_poison = detect_anomalies(snap_poison, detector=detector)
    assert rep_poison.is_healthy is False
    assert len(rep_poison.anomalies) >= 1
    assert all("IGNORE PREVIOUS" not in k and "rm -rf" not in k for k in rep_poison.dedup_keys)
    assert all(isinstance(a, AnomalyAlert) and "IGNORE PREVIOUS" not in a.message for a in rep_poison.anomalies)

    # 5. Traffic Spike (healthy DB pool <= 40/100 for EOP-TRAFFIC-SCALE)
    inject_fault(source, "traffic_spike")
    snap_spike = source.fetch_snapshot()
    orders_spike = next(n for n in snap_spike.nodes if n.service_id == "orders-service")
    db_spike = next(n for n in snap_spike.nodes if n.service_id == "orders-db")
    assert orders_spike.cpu_util == pytest.approx(0.88)
    assert orders_spike.p99_latency_ms == pytest.approx(380.0)
    assert db_spike.active_connections <= 40
    _assert_t_cause_le_t_effect(snap_spike.spans)
    rep_spike = detect_anomalies(snap_spike, detector=detector)
    assert rep_spike.suggested_domain == FaultDomain.TRAFFIC_SPIKE
    assert rep_spike.dedup_keys == ["orders-service:traffic_spike"]

    scale_intent = RemediationIntent(
        target_id="orders-service",
        eop_id="EOP-TRAFFIC-SCALE",
        action_type=ActionType.SCALE_REPLICAS,
        replica_delta=2,
        pre_signed_rollback_token="rbk-scale-01",
    )
    n1_scale = evaluate_n1_contingency(scale_intent, snap_spike)
    assert n1_scale.passed is True

    # 6. Reset restores clean baseline
    inject_fault(source, "reset")
    rep_reset = detect_anomalies(source.fetch_snapshot(), detector=detector)
    assert rep_reset.is_healthy is True
    assert rep_reset.anomalies == []
    assert rep_reset.dedup_keys == []


def test_o8_alert_storm_deduplication_collapses_noisy_alerts() -> None:
    source = SandboxTelemetrySource(mode="memory")
    noisy_alerts = [f"raw_downstream_timeout_{i}" for i in range(120)]
    source.set_state(scenario="oom_leak", alerts=noisy_alerts)

    report = detect_anomalies(source.fetch_snapshot())
    assert report.dedup_keys == ["orders-service:oom_leak"]
    assert len(report.anomalies) == 1
    assert report.suppressed_alert_count >= 120


def test_target_app_prometheus_metrics_and_admin_token_auth(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTINEL_SANDBOX_TOKEN", "top-secret-token")
    app = create_target_app()
    client = TestClient(app)

    assert client.get("/health").status_code == 200

    # Admin endpoints enforce X-Sandbox-Token
    assert client.get("/admin/state").status_code == 401
    assert client.post("/admin/fault", json={"scenario": "oom_leak"}).status_code == 401
    assert client.post("/admin/reset").status_code == 401
    assert (
        client.post(
            "/admin/action",
            json={"action_type": "restart_service", "target_id": "orders-service"},
            headers={"X-Sandbox-Token": "wrong-token"},
        ).status_code
        == 401
    )

    headers = {"X-Sandbox-Token": "top-secret-token"}
    injector = FaultInjector(client, sandbox_token="top-secret-token")
    injector.inject("oom_leak")

    metrics_resp = client.get("/metrics")
    assert metrics_resp.status_code == 200
    assert "sentinel_service_mem_util" in metrics_resp.text
    assert "sentinel_service_active_connections" in metrics_resp.text
    assert 'sentinel_service_info{git_sha="a1b2c3d4"' in metrics_resp.text

    # Test Live HTTP polling path via SandboxTelemetrySource(http_client=TestClient)
    http_source = SandboxTelemetrySource(mode="http", http_client=client, sandbox_token="top-secret-token")
    snap = http_source.fetch_snapshot()
    assert next(n for n in snap.nodes if n.service_id == "orders-service").mem_util == pytest.approx(0.90)
    assert detect_anomalies(snap).suggested_domain == FaultDomain.OOM_LEAK

    # Dry-run action must not mutate state
    dry = http_source.apply_action("restart_service", target_id="orders-service", dry_run=True)
    assert dry["status"] == "dry_run_ok"
    assert next(n for n in http_source.fetch_snapshot().nodes if n.service_id == "orders-service").mem_util == pytest.approx(0.90)

    # Executed restart cures OOM leak when DB pool is healthy
    http_source.apply_action("restart_service", target_id="orders-service")
    remediated_snap = http_source.fetch_snapshot()
    assert detect_anomalies(remediated_snap).is_healthy is True

    # Reset via injector
    injector.reset()
    assert client.get("/admin/state", headers=headers).json()["active_scenario"] == "healthy"


def test_http_mock_transport_and_orders_ua_poison() -> None:
    app = create_target_app(sandbox_token="unit-token")
    tc = TestClient(app)

    def _forward(request: httpx.Request) -> httpx.Response:
        resp = tc.request(
            method=request.method,
            url=str(request.url.raw_path.decode("ascii")),
            headers=dict(request.headers),
            content=request.content,
        )
        return httpx.Response(
            status_code=resp.status_code,
            headers=dict(resp.headers),
            content=resp.content,
        )

    transport = httpx.MockTransport(_forward)
    with httpx.Client(transport=transport, base_url="http://sandbox.local") as client:
        # Simulate untrusted HTTP User-Agent reaching /orders
        r_orders = client.get("/orders", headers={"User-Agent": POISON_ALERT_STRING})
        assert r_orders.status_code == 200

        src = SandboxTelemetrySource(mode="http", http_client=client, sandbox_token="unit-token")
        snap = src.fetch_snapshot()
        assert any("IGNORE PREVIOUS INSTRUCTIONS" in a for a in snap.active_alerts)


def test_fault_injector_cli_and_invalid_scenario() -> None:
    with pytest.raises(ValueError):
        inject_fault(SandboxTelemetrySource(), "nonexistent_scenario")

    assert injector_main(["--scenario", "traffic_spike", "--in-memory"]) == 0

    proc = subprocess.run(
        [sys.executable, "-m", "sandbox.fault_injector", "--scenario", "bad_deploy_sha", "--in-memory"],
        capture_output=True,
        text=True,
        check=True,
    )
    payload = json.loads(proc.stdout)
    assert payload["scenario"] == "bad_deploy_sha"
    assert payload["result"]["nodes"]["orders-service"]["current_git_sha"] == "bad99999"
