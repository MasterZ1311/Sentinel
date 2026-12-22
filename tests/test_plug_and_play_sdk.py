"""Tests for Sentinel-PCC plug-and-play YAML config, SDK facade, push ingest, webhook actuator, and CLI."""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from sentinel_pcc import (
    ActionType,
    CausalProofBundle,
    CausalSpan,
    FaultDomain,
    PushTelemetryAdapter,
    RemediationIntent,
    SentinelAirlock,
    SentinelConfig,
    ServiceEdge,
    ServiceNode,
    ServiceSpec,
    TelemetrySnapshot,
    VerdictStatus,
    WebhookActuatorClient,
    create_airlock,
)
from sentinel_pcc.cli import main as cli_main
from sentinel_pcc.contracts import utc_now
from sentinel_pcc.remediation.actuator import SandboxRecoveryActuator


def _custom_snapshot() -> TelemetrySnapshot:
    now = utc_now()
    return TelemetrySnapshot(
        snapshot_id="snap-plug-001",
        captured_at=now,
        nodes=[
            ServiceNode(
                service_id="checkout-api",
                node_type="service",
                replicas=3,
                healthy_replicas=3,
                cpu_util=0.91,
                mem_util=0.52,
                p99_latency_ms=420.0,
                error_rate=0.06,
                active_connections=40,
                max_connections=200,
                current_git_sha="a1b2c3d4",
            ),
            ServiceNode(
                service_id="checkout-db",
                node_type="database",
                replicas=1,
                healthy_replicas=1,
                cpu_util=0.35,
                mem_util=0.40,
                p99_latency_ms=25.0,
                error_rate=0.0,
                active_connections=20,
                max_connections=100,
                current_git_sha="pg16-stable",
            ),
        ],
        edges=[ServiceEdge(source="checkout-api", target="checkout-db")],
        spans=[
            CausalSpan(
                span_id="sp-chk-1",
                service_id="checkout-api",
                timestamp=now,
                metric_key="cpu_util",
                metric_value=0.91,
                anomaly_zscore=5.2,
            ),
            CausalSpan(
                span_id="sp-chk-2",
                parent_span_id="sp-chk-1",
                service_id="checkout-db",
                timestamp=now,
                metric_key="active_connections",
                metric_value=20.0,
                anomaly_zscore=0.5,
            ),
        ],
        active_alerts=["high_cpu:checkout-api"],
    )


def test_plug_and_play_sdk_push_ingest_and_decorators(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SENTINEL_ENV", "staging")
    monkeypatch.setenv("SENTINEL_CONTROL_PLANE_TOKEN", "plug-cp-token-16chars!")
    monkeypatch.setenv("SENTINEL_HMAC_SECRET", "plug-hmac-secret-32-bytes-minimum!")

    executed: list[str] = []
    dry_runs: list[str] = []

    airlock = create_airlock(
        services=[
            ServiceSpec(
                asset_id="checkout-api",
                asset_type="service",
                allowed_git_shas=["a1b2c3d4"],
                environment="staging",
            ),
            ServiceSpec(
                asset_id="checkout-db",
                asset_type="database",
                allowed_git_shas=["pg16-stable"],
                environment="staging",
            ),
        ],
        ledger_path=str(tmp_path / "plug.db"),
        telemetry_source=PushTelemetryAdapter(),
    )

    @airlock.on_dry_run("checkout-api")
    def dry_checkout(intent: RemediationIntent) -> tuple[bool, str]:
        dry_runs.append(intent.target_id)
        return (True, f"dry_ok:{intent.target_id}")

    @airlock.on_execute("checkout-api")
    def exec_checkout(intent: RemediationIntent) -> tuple[bool, str]:
        executed.append(f"{intent.action_type.value}:{intent.target_id}")
        return (True, f"executed:{intent.target_id}")

    snap = _custom_snapshot()
    bundle = CausalProofBundle(
        incident_id="inc-plug-1",
        fault_domain=FaultDomain.TRAFFIC_SPIKE,
        root_service_id="checkout-api",
        symptom_service_id="checkout-api",
        causal_path=["checkout-api"],
        cited_span_ids=["sp-chk-1"],
        cited_metric_keys=["cpu_util"],
        summary="CPU spike on checkout-api under high load.",
        intent=RemediationIntent(
            target_id="checkout-api",
            eop_id="EOP-TRAFFIC-SCALE",
            action_type=ActionType.SCALE_REPLICAS,
            target_git_sha="a1b2c3d4",
            replica_delta=1,
            pre_signed_rollback_token="rbk-plug-1",
        ),
    )

    verdict = airlock.guard(bundle, snap, idempotency_key="plug-key-1")
    assert verdict.status == VerdictStatus.APPROVED_AUTO

    # External push telemetry endpoint rejects unauthenticated requests and ingests authenticated snapshots
    app = airlock.app()
    with TestClient(app) as client:
        assert client.post("/api/v1/telemetry/ingest", json={"snapshot": snap.model_dump(mode="json")}).status_code == 401
        r = client.post(
            "/api/v1/telemetry/ingest",
            json={"snapshot": snap.model_dump(mode="json"), "auto_heal": False},
            headers={"X-Control-Plane-Token": "plug-cp-token-16chars!"},
        )
        assert r.status_code == 200
        assert r.json()["status"] == "ingested"
        assert r.json()["node_count"] == 2
        live_snap = client.get("/api/v1/telemetry/snapshot").json()["snapshot"]
        assert live_snap["snapshot_id"] == "snap-plug-001"

        # Custom actuator executes and records dry-run via decorated callbacks
        act = app.state.orchestrator.actuator
        ok_dry, msg_dry = act.dry_run(bundle.intent, incident_id="inc-plug-1")
        assert ok_dry is True
        assert "dry_ok:checkout-api" in msg_dry
        ok_exec, msg_exec = act.execute(bundle.intent, verdict=verdict, incident_id="inc-plug-1")
        assert ok_exec is True
        assert "checkout-api" in msg_exec
        assert dry_runs == ["checkout-api"]
        assert executed == ["scale_replicas:checkout-api"]


def test_webhook_actuator_client_hmac_signature_and_failure_handling() -> None:
    captured: list[tuple[str, bytes, dict[str, str]]] = []
    secret = "webhook-secret-32-bytes-minimum!"

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append((request.method, request.content, dict(request.headers)))
        if request.headers.get("x-sentinel-phase") == "rollback":
            return httpx.Response(500, json={"error": "runner_unavailable"})
        return httpx.Response(200, json={"status": "applied"})

    mock_http = httpx.Client(transport=httpx.MockTransport(handler))
    client = WebhookActuatorClient(
        "https://ops-runner.example.com/hook",
        hmac_secret=secret,
        http_client=mock_http,
    )
    act = SandboxRecoveryActuator(
        mode="webhook",
        hmac_secret=secret,
        action_callback=lambda intent: client.dispatch("execute", intent),
        dry_run_callback=lambda intent: client.dispatch("dry_run", intent),
        rollback_callback=lambda intent: client.dispatch("rollback", intent),
    )

    intent = RemediationIntent(
        target_id="orders-service",
        eop_id="EOP-TRAFFIC-SCALE",
        action_type=ActionType.SCALE_REPLICAS,
        replica_delta=1,
        pre_signed_rollback_token="rbk-wh-1",
    )

    ok_dry, msg_dry = act.dry_run(intent, incident_id="inc-wh-1")
    assert ok_dry is True
    assert "webhook_dry_run_ok" in msg_dry
    assert len(captured) == 1
    _, body, hdrs = captured[0]
    expected_sig = "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    assert hdrs["x-sentinel-signature"] == expected_sig
    assert json.loads(body.decode("utf-8"))["phase"] == "dry_run"

    ok_rb, msg_rb = act.rollback(intent, incident_id="inc-wh-1")
    assert ok_rb is False
    assert "webhook_status_500:rollback" in msg_rb


def test_sentinel_yaml_and_cli_init_check(tmp_path: Path) -> None:
    root_cfg = SentinelConfig.from_yaml(Path(__file__).resolve().parent.parent / "sentinel.example.yaml")
    assert root_cfg.telemetry.mode == "push"
    assert root_cfg.actuator.mode == "webhook"
    assert [s.asset_id for s in root_cfg.services] == ["checkout-api", "checkout-db"]

    out_yaml = tmp_path / "sentinel.yaml"
    assert cli_main(["init", "-o", str(out_yaml)]) == 0
    assert cli_main(["init", "-o", str(out_yaml)]) == 2  # refuses silent overwrite without --force
    assert cli_main(["check", "-c", str(out_yaml)]) == 0


def test_real_server_plug_and_play_without_mock_leakage(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When plugged into a non-sandbox server with real assets, zero fake inventory leaks and custom SHAs pass TVK."""
    monkeypatch.setenv("SENTINEL_ENV", "staging")
    monkeypatch.setenv("SENTINEL_LLM_PROVIDER", "rule_based")
    monkeypatch.setenv("SENTINEL_CONTROL_PLANE_TOKEN", "staging-server-token-32bytes!!")
    monkeypatch.setenv("SENTINEL_HMAC_SECRET", "staging-hmac-secret-32bytes!!")

    server_yaml = tmp_path / "sentinel.yaml"
    server_yaml.write_text(
        "\n".join(
            [
                'version: "1.0"',
                "environment: staging",
                f"ledger_path: {(tmp_path / 'server_ledger.db').as_posix()}",
                "eops_file: eops/starter_eops.yaml",
                "services:",
                "  - asset_id: prod-billing-api",
                "    asset_type: service",
                '    allowed_git_shas: ["rel-2026-12-01"]',
                "    environment: staging",
                "  - asset_id: prod-postgres-db",
                "    asset_type: database",
                '    allowed_git_shas: ["pg16-lts"]',
                "    environment: staging",
                "telemetry:",
                "  mode: push",
                "actuator:",
                "  mode: memory",
                "guardrails:",
                "  alpha: 0.75",
                "  ttl_seconds: 10.0",
                "  hold_window_sec: 1.0",
            ]
        ),
        encoding="utf-8",
    )

    airlock = SentinelAirlock.from_yaml(server_yaml, hmac_secret="staging-hmac-secret-32bytes!!")
    executed_targets: list[tuple[str, str | None]] = []

    @airlock.on_execute("prod-billing-api")
    def _exec_billing(intent: RemediationIntent) -> tuple[bool, str]:
        executed_targets.append((intent.target_id, intent.target_git_sha))
        return (True, f"remediated:{intent.target_id}:{intent.target_git_sha}")

    with TestClient(airlock.app()) as client:
        inv_items = client.get("/api/v1/inventory").json()
        asset_ids = {item["asset_id"] for item in inv_items}
        # Zero fake sandbox assets in real server inventory
        for fake_id in ("orders-service", "orders-db", "api-gateway", "session-cache"):
            assert fake_id not in asset_ids
        assert "prod-billing-api" in asset_ids
        assert "prod-postgres-db" in asset_ids

        # Clean empty initial telemetry state
        st0 = client.get("/api/v1/state").json()
        assert st0["snapshot"]["snapshot"]["nodes"] == []
        assert st0["incidents"] == []
        assert st0["ledger"] == []

        # Push anomalous live server metrics and auto-verify through TVK
        payload = {
            "services": [
                {
                    "service_id": "prod-billing-api",
                    "node_type": "service",
                    "replicas": 3,
                    "healthy_replicas": 3,
                    "cpu_util": 0.48,
                    "mem_util": 0.92,
                    "p99_latency_ms": 140.0,
                    "error_rate": 0.01,
                    "current_git_sha": "rel-2026-12-01",
                },
                {
                    "service_id": "prod-postgres-db",
                    "node_type": "database",
                    "replicas": 1,
                    "healthy_replicas": 1,
                    "cpu_util": 0.32,
                    "mem_util": 0.45,
                    "p99_latency_ms": 18.0,
                    "error_rate": 0.0,
                    "active_connections": 25,
                    "max_connections": 100,
                    "current_git_sha": "pg16-lts",
                },
            ],
            "edges": [{"source": "prod-billing-api", "target": "prod-postgres-db"}],
        }
        headers = {"X-Control-Plane-Token": "staging-server-token-32bytes!!"}
        ingest_resp = client.post(
            "/api/v1/telemetry/ingest/auto",
            json={"payload": payload, "source_format": "simple", "auto_heal": True, "fast_hold": True},
            headers=headers,
        )
        assert ingest_resp.status_code == 200
        body = ingest_resp.json()
        assert body["status"] == "ingested"
        inc = body["auto_heal_result"]["incident"]
        assert inc["bundle"]["intent"]["target_id"] == "prod-billing-api"
        assert inc["bundle"]["intent"]["target_git_sha"] == "rel-2026-12-01"
        assert inc["verdict"]["status"] == "approved_auto"
        assert executed_targets[0] == ("prod-billing-api", "rel-2026-12-01")
        assert inc["hold_verification"]["rollback_triggered"] is True
