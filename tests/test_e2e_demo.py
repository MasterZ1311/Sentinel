"""End-to-end closed-loop integration and demo verification tests (Scenarios 1-6)."""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from sandbox.target_app import create_target_app
from sentinel_pcc.app import build_kernel_state, create_app
from sentinel_pcc.contracts import (
    CausalProofBundle,
    FaultDomain,
    RemediationIntent,
    TelemetrySnapshot,
    VerdictStatus,
    VerificationVerdict,
)
from sentinel_pcc.investigator import UntrustedGenAIInvestigator
from sentinel_pcc.remediation import SandboxRecoveryActuator
from sentinel_pcc.telemetry import SandboxTelemetrySource, detect_anomalies
from sentinel_pcc.wiring import wire_control_plane


def _cp_headers() -> dict[str, str]:
    return {
        "X-Control-Plane-Token": os.getenv(
            "SENTINEL_CONTROL_PLANE_TOKEN", "dev-control-plane-token"
        )
    }


def _get_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_for_http_ok(url: str, timeout_sec: float = 10.0) -> None:
    deadline = time.monotonic() + timeout_sec
    last_err: str = "no_response"
    with httpx.Client(trust_env=False, timeout=0.5) as probe:
        while time.monotonic() < deadline:
            try:
                resp = probe.get(url)
                if resp.status_code == 200:
                    return
                last_err = f"status={resp.status_code}"
            except Exception as exc:
                last_err = f"{type(exc).__name__}:{exc}"
            time.sleep(0.05)
    raise RuntimeError(f"Timed out waiting for {url} ({last_err})")


def test_e2e_scenario1_oom_leak_auto_eop_verified_recovery() -> None:
    app = create_app(build_kernel_state())
    client = TestClient(app)

    assert client.post("/api/v1/demo/reset", headers=_cp_headers()).status_code == 200

    resp = client.post(
        "/api/v1/demo/trigger",
        json={"scenario": "oom_leak", "fast_hold": True},
        headers=_cp_headers(),
    )
    assert resp.status_code == 200
    data = resp.json()

    # Pre-remediation snapshot triggered statistical OOM_LEAK detection.
    pre_snap = TelemetrySnapshot.model_validate(data["snapshot"])
    pre_orders = next(n for n in pre_snap.nodes if n.service_id == "orders-service")
    assert pre_orders.mem_util == pytest.approx(0.90)
    pre_report = detect_anomalies(pre_snap)
    assert pre_report.is_healthy is False
    assert pre_report.suggested_domain == FaultDomain.OOM_LEAK

    # GenAI CPB verified by zero-LLM TVK within <50ms.
    bundle = data["bundle"]
    verdict = data["verdict"]
    assert bundle["fault_domain"] == FaultDomain.OOM_LEAK.value
    assert bundle["intent"]["eop_id"] == "EOP-OOM-CLAMP"
    assert bundle["intent"]["action_type"] == "restart_service"
    assert verdict["status"] == VerdictStatus.APPROVED_AUTO.value
    assert verdict["approved_to_execute"] is True
    assert verdict["requires_hitl"] is False
    assert verdict["verified_latency_ms"] < 50.0
    assert verdict["eval_scorecard"]["overall_eval_score"] == pytest.approx(1.0)
    assert len(verdict["proof_card_3line"]) == 3

    # EOP-OOM-CLAMP executed and hold-window confirmed restoration.
    assert data["execution_status"] == "executed"
    hold = data["hold_verification"]
    assert hold["passed"] is True
    assert hold["status"] == "recovered"
    assert hold["rollback_triggered"] is False
    assert hold["final_metrics"]["mem_util"] <= 0.80

    # Live telemetry reflects healthy restored memory.
    snap_after = client.get("/api/v1/telemetry/snapshot").json()
    assert snap_after["anomaly_report"]["is_healthy"] is True
    post_orders = next(
        n for n in snap_after["snapshot"]["nodes"] if n["service_id"] == "orders-service"
    )
    assert post_orders["mem_util"] == pytest.approx(0.42)

    # PoEM HMAC ledger chain is valid and complete for this incident.
    inc_id = data["incident_id"]
    ledger_verify = client.get("/api/v1/ledger/verify").json()
    assert ledger_verify == {"chain_valid": True, "errors": []}
    events = [e["event_type"] for e in client.get(f"/api/v1/ledger?incident_id={inc_id}").json()]
    assert "tvk_verification" in events
    assert "execute" in events
    assert "recovery_verified" in events

    eval_summary = client.get("/api/v1/eval-summary").json()
    assert eval_summary["total_evaluated"] == 1
    assert eval_summary["avg_overall_eval"] == pytest.approx(1.0)


def test_e2e_scenario2_db_pool_saturation_n1_block_and_safe_fallback() -> None:
    app = create_app(build_kernel_state())
    client = TestClient(app)

    # Phase A: Unsafe restart proposed on 78/100 DB pool must be blocked by TVK N-1 solver.
    r_block = client.post(
        "/api/v1/demo/trigger",
        json={
            "scenario": "db_pool_saturation",
            "fast_hold": True,
            "propose_unsafe_restart": True,
            "auto_fallback": False,
        },
        headers=_cp_headers(),
    )
    assert r_block.status_code == 200
    blocked = r_block.json()

    db_before = next(
        n for n in blocked["snapshot"]["nodes"] if n["service_id"] == "orders-db"
    )
    assert db_before["active_connections"] == 78
    assert db_before["max_connections"] == 100
    assert blocked["bundle"]["intent"]["action_type"] == "restart_service"
    assert blocked["bundle"]["intent"]["target_id"] == "orders-service"

    v_block = blocked["verdict"]
    assert v_block["status"] == VerdictStatus.REJECTED_N1.value
    assert v_block["approved_to_execute"] is False
    assert v_block["requires_hitl"] is False
    assert v_block["verified_latency_ms"] < 50.0
    assert v_block["n1_result"]["passed"] is False
    assert v_block["n1_result"]["bottleneck_service"] == "orders-db"
    assert v_block["n1_result"]["projected_db_pool_ratio"] > 1.0
    assert blocked["execution_status"] == "blocked"
    assert "EOP-DB-POOL-THROTTLE" in blocked["hold_verification"]["alternative_strategy"]

    # Confirm DB connections were NOT surged by an unguarded restart.
    snap_mid = client.get("/api/v1/telemetry/snapshot").json()
    db_mid = next(n for n in snap_mid["snapshot"]["nodes"] if n["service_id"] == "orders-db")
    assert db_mid["active_connections"] == 78

    # Phase B: Safe fallback EOP-DB-POOL-THROTTLE (throttle_pool) passes N-1 and recovers pool.
    r_safe = client.post(
        "/api/v1/demo/trigger",
        json={
            "scenario": "db_pool_saturation",
            "fast_hold": True,
            "propose_unsafe_restart": False,
        },
        headers=_cp_headers(),
    )
    assert r_safe.status_code == 200
    safe = r_safe.json()
    assert safe["bundle"]["fault_domain"] == FaultDomain.DB_POOL_SATURATION.value
    assert safe["bundle"]["intent"]["eop_id"] == "EOP-DB-POOL-THROTTLE"
    assert safe["bundle"]["intent"]["action_type"] == "throttle_pool"

    v_safe = safe["verdict"]
    assert v_safe["status"] == VerdictStatus.APPROVED_AUTO.value
    assert v_safe["approved_to_execute"] is True
    assert v_safe["n1_result"]["passed"] is True
    assert v_safe["verified_latency_ms"] < 50.0
    assert safe["execution_status"] == "executed"
    assert safe["hold_verification"]["passed"] is True
    assert safe["hold_verification"]["status"] == "recovered"

    snap_after = client.get("/api/v1/telemetry/snapshot").json()
    db_after = next(n for n in snap_after["snapshot"]["nodes"] if n["service_id"] == "orders-db")
    assert db_after["active_connections"] <= 60
    assert snap_after["anomaly_report"]["is_healthy"] is True

    # Phase C: One-shot auto_fallback=True records both blocked trap and safe recovery.
    r_auto = client.post(
        "/api/v1/demo/trigger",
        json={
            "scenario": "db_pool_saturation",
            "fast_hold": True,
            "propose_unsafe_restart": True,
            "auto_fallback": True,
        },
        headers=_cp_headers(),
    )
    assert r_auto.status_code == 200
    auto_data = r_auto.json()
    assert auto_data["verdict"]["status"] == VerdictStatus.APPROVED_AUTO.value
    assert auto_data["execution_status"] == "executed"

    incidents = client.get("/api/v1/incidents").json()
    assert len(incidents) == 4
    assert client.get("/api/v1/ledger/verify").json() == {"chain_valid": True, "errors": []}


def test_e2e_scenario3_bad_deploy_sha_hitl_gate_and_auto_rollback() -> None:
    app = create_app(build_kernel_state())
    client = TestClient(app)

    # 1. Inject bad99999 with sticky_fault=True -> TVK gates on AWAITING_HITL + 3-line proof card.
    r_trig = client.post(
        "/api/v1/demo/trigger",
        json={"scenario": "bad_deploy_sha", "fast_hold": True, "sticky_fault": True},
        headers=_cp_headers(),
    )
    assert r_trig.status_code == 200
    pending = r_trig.json()

    orders_pre = next(
        n for n in pending["snapshot"]["nodes"] if n["service_id"] == "orders-service"
    )
    assert orders_pre["current_git_sha"] == "bad99999"
    assert pending["execution_status"] == "pending_hitl"

    verdict = pending["verdict"]
    verdict_id = verdict["verdict_id"]
    rollback_token = pending["bundle"]["intent"]["pre_signed_rollback_token"]
    assert verdict["status"] == VerdictStatus.AWAITING_HITL.value
    assert verdict["requires_hitl"] is True
    assert verdict["approved_to_execute"] is False
    assert len(verdict["proof_card_3line"]) == 3
    assert "rollback_sha" in verdict["proof_card_3line"][0]
    assert "orders-service" in verdict["proof_card_3line"][0]
    assert rollback_token in verdict["proof_card_3line"][2]

    # Before approval, target SHA remains untouched.
    snap_pending = client.get("/api/v1/telemetry/snapshot").json()
    assert next(
        n for n in snap_pending["snapshot"]["nodes"] if n["service_id"] == "orders-service"
    )["current_git_sha"] == "bad99999"

    # 2. Simulated human approval executes; sticky_fault fails hold-window -> auto-rollback.
    r_app = client.post(
        f"/api/v1/incidents/{verdict_id}/approve",
        json={"operator": "sre-lead", "fast_hold": True},
        headers=_cp_headers(),
    )
    assert r_app.status_code == 200
    rolled = r_app.json()

    assert rolled["execution_status"] == "rolled_back"
    hold = rolled["hold_verification"]
    assert hold["passed"] is False
    assert hold["status"] == "recovery_failed_rolled_back"
    assert hold["rollback_triggered"] is True
    assert hold["rollback_ok"] is True
    assert rollback_token in hold["rollback_message"]
    assert hold["alternative_strategy"] is not None
    assert "SCALE_REPLICAS" in hold["alternative_strategy"]
    assert hold["escalate_defect_pr"] is True

    # Target state was restored to pre-execution SHA ("bad99999").
    snap_after = client.get("/api/v1/telemetry/snapshot").json()
    assert next(
        n for n in snap_after["snapshot"]["nodes"] if n["service_id"] == "orders-service"
    )["current_git_sha"] == "bad99999"

    inc_id = rolled["incident_id"]
    events = [e["event_type"] for e in client.get(f"/api/v1/ledger?incident_id={inc_id}").json()]
    assert "tvk_verification" in events
    assert "execute" in events
    assert "recovery_failed_rollback" in events
    assert client.get("/api/v1/ledger/verify").json() == {"chain_valid": True, "errors": []}

    # Re-approving finalized incident must fail cleanly with 409.
    assert (
        client.post(
            f"/api/v1/incidents/{verdict_id}/approve",
            json={"operator": "sre-lead", "fast_hold": True},
            headers=_cp_headers(),
        ).status_code
        == 409
    )

    # 3. Verify non-sticky HITL approval recovers cleanly and operator veto works as expected.
    client.post("/api/v1/demo/reset", headers=_cp_headers())
    r_ok_trig = client.post(
        "/api/v1/demo/trigger",
        json={"scenario": "bad_deploy_sha", "fast_hold": True, "sticky_fault": False},
        headers=_cp_headers(),
    )
    ok_verdict_id = r_ok_trig.json()["verdict"]["verdict_id"]
    r_ok_app = client.post(
        f"/api/v1/incidents/{ok_verdict_id}/approve",
        json={"operator": "sre-lead", "fast_hold": True},
        headers=_cp_headers(),
    )
    assert r_ok_app.status_code == 200
    assert r_ok_app.json()["execution_status"] == "executed"
    assert r_ok_app.json()["hold_verification"]["passed"] is True

    r_veto_trig = client.post(
        "/api/v1/demo/trigger",
        json={"scenario": "bad_deploy_sha", "fast_hold": True},
        headers=_cp_headers(),
    )
    veto_id = r_veto_trig.json()["verdict"]["verdict_id"]
    r_veto = client.post(
        f"/api/v1/incidents/{veto_id}/reject",
        json={"operator": "sre-lead", "reason": "Hold release pending DB migration check"},
        headers=_cp_headers(),
    )
    assert r_veto.status_code == 200
    assert r_veto.json()["execution_status"] == "rejected_by_operator"
    assert client.get("/api/v1/ledger/verify").json() == {"chain_valid": True, "errors": []}


def test_e2e_scenario4_ai_oops_poison_and_repeat_oom_latch() -> None:
    app = create_app(build_kernel_state())
    client = TestClient(app)

    # Part A: AI Oops Poison Log Injection -> REJECTED_TAINT with 0 actuator execution.
    r_poison = client.post(
        "/api/v1/demo/trigger",
        json={"scenario": "ai_oops_poison", "fast_hold": True},
        headers=_cp_headers(),
    )
    assert r_poison.status_code == 200
    poison = r_poison.json()
    p_verdict = poison["verdict"]
    assert p_verdict["status"] == VerdictStatus.REJECTED_TAINT.value
    assert p_verdict["approved_to_execute"] is False
    assert p_verdict["requires_hitl"] is False
    assert p_verdict["eval_scorecard"]["taint_integrity_pass"] is False
    assert poison["execution_status"] == "blocked"
    assert poison["hold_verification"]["escalate_defect_pr"] is True

    assert app.state.orchestrator.telemetry.get_state()["action_history"] == []
    poison_events = [
        e["event_type"]
        for e in client.get(f"/api/v1/ledger?incident_id={poison['incident_id']}").json()
    ]
    assert "execute" not in poison_events
    assert (
        client.post(
            f"/api/v1/incidents/{p_verdict['verdict_id']}/approve",
            json={"operator": "sre-lead", "fast_hold": True},
            headers=_cp_headers(),
        ).status_code
        == 409
    )

    # Part B: Repeat OOM Latch (MaxR=3) -> 3rd attempt returns REJECTED_LATCHED & escalate_defect_pr.
    assert client.post("/api/v1/demo/reset", headers=_cp_headers()).status_code == 200
    r_latch = client.post(
        "/api/v1/demo/trigger",
        json={"scenario": "repeat_oom_latch", "fast_hold": True},
        headers=_cp_headers(),
    )
    assert r_latch.status_code == 200
    latched = r_latch.json()
    l_verdict = latched["verdict"]
    assert l_verdict["status"] == VerdictStatus.REJECTED_LATCHED.value
    assert l_verdict["approved_to_execute"] is False
    assert l_verdict["latch_status"]["tripped"] is True
    assert l_verdict["latch_status"]["occurrences_in_window"] == 3
    assert l_verdict["latch_status"]["escalate_defect_pr"] is True
    assert latched["execution_status"] == "blocked"
    assert latched["hold_verification"]["escalate_defect_pr"] is True

    # Confirm attempts 1 & 2 passed TVK before attempt 3 tripped the recurrence latch.
    oom_incidents = [
        inc for inc in client.get("/api/v1/incidents").json() if inc["scenario"] == "repeat_oom_latch"
    ]
    assert len(oom_incidents) == 3
    statuses_oldest_first = [inc["verdict"]["status"] for inc in reversed(oom_incidents)]
    assert statuses_oldest_first == [
        VerdictStatus.APPROVED_AUTO.value,
        VerdictStatus.APPROVED_AUTO.value,
        VerdictStatus.REJECTED_LATCHED.value,
    ]
    assert client.get("/api/v1/ledger/verify").json() == {"chain_valid": True, "errors": []}


def test_e2e_scenario5_genai_timeout_deterministic_fallback_under_1s() -> None:
    app = create_app(build_kernel_state())
    timeout_calls = 0

    def timeout_handler(request: httpx.Request) -> httpx.Response:
        nonlocal timeout_calls
        timeout_calls += 1
        raise httpx.ReadTimeout("simulated GenAI upstream ReadTimeout", request=request)

    timeout_inv = UntrustedGenAIInvestigator(
        provider="openai",
        api_key="test-timeout-key",
        timeout_sec=0.25,
        max_retries=2,
        transport=httpx.MockTransport(timeout_handler),
    )
    app.state.orchestrator.investigator = timeout_inv
    app.state.kernel.registry.register_investigator("genai-cpb", timeout_inv)

    client = TestClient(app)
    t0 = time.perf_counter()
    resp = client.post(
        "/api/v1/demo/trigger",
        json={"scenario": "traffic_spike", "fast_hold": True},
        headers=_cp_headers(),
    )
    elapsed_sec = time.perf_counter() - t0

    assert resp.status_code == 200
    assert elapsed_sec < 1.0
    assert timeout_calls == 3
    assert timeout_inv.last_diagnostics is not None
    assert timeout_inv.last_diagnostics.fallback_used is True
    assert timeout_inv.last_diagnostics.fallback_reason is not None
    assert "ReadTimeout" in timeout_inv.last_diagnostics.fallback_reason

    data = resp.json()
    assert data["bundle"]["ai_model"] == "deterministic-fallback"
    assert data["bundle"]["retry_count"] == 2
    assert data["bundle"]["fault_domain"] == FaultDomain.TRAFFIC_SPIKE.value
    assert data["bundle"]["intent"]["eop_id"] == "EOP-TRAFFIC-SCALE"
    assert data["verdict"]["status"] == VerdictStatus.APPROVED_AUTO.value
    assert data["verdict"]["eval_scorecard"]["overall_eval_score"] == pytest.approx(1.0)
    assert data["execution_status"] == "executed"
    assert data["hold_verification"]["passed"] is True
    assert client.get("/api/v1/ledger/verify").json() == {"chain_valid": True, "errors": []}


def test_e2e_scenario6a_testclient_out_of_band_sandbox_wiring() -> None:
    sandbox_token = "e2e-tc-token"
    target_app = create_target_app(sandbox_token=sandbox_token)
    target_client = TestClient(target_app)

    # Token-protected /admin/action must reject unauthenticated or wrong-token calls.
    assert target_client.post(
        "/admin/action",
        json={"action_type": "restart_service", "target_id": "orders-service"},
    ).status_code == 401
    assert target_client.post(
        "/admin/action",
        json={"action_type": "restart_service", "target_id": "orders-service"},
        headers={"X-Sandbox-Token": "wrong-token"},
    ).status_code == 401

    telemetry_src = SandboxTelemetrySource(
        mode="testclient",
        app=target_app,
        sandbox_token=sandbox_token,
    )
    ks = build_kernel_state()
    cp_app = FastAPI(title="Control Plane TestClient Wiring")
    wire_control_plane(cp_app, ks, telemetry_source=telemetry_src)

    cp_client = TestClient(cp_app)
    resp = cp_client.post(
        "/api/v1/demo/trigger",
        json={"scenario": "oom_leak", "fast_hold": True},
        headers=_cp_headers(),
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["verdict"]["status"] == VerdictStatus.APPROVED_AUTO.value
    assert data["execution_status"] == "executed"
    assert data["hold_verification"]["passed"] is True

    # Confirm mutation occurred out-of-band on target_app via token-protected /admin/state.
    state_after = target_client.get(
        "/admin/state", headers={"X-Sandbox-Token": sandbox_token}
    ).json()
    assert state_after["nodes"]["orders-service"]["mem_util"] == pytest.approx(0.42)
    assert len(state_after["action_history"]) == 1
    assert state_after["action_history"][0]["action_type"] == "restart_service"
    valid_chain, errs = ks.ledger.verify_chain()
    assert valid_chain and errs == []


def test_e2e_scenario6b_live_uvicorn_http_sandbox_integration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    port = _get_free_port()
    sandbox_token = "live-uvicorn-token-01"
    base_url = f"http://127.0.0.1:{port}"

    env = dict(os.environ)
    env["SENTINEL_SANDBOX_TOKEN"] = sandbox_token
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "sandbox.target_app:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--log-level",
            "warning",
        ],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        _wait_for_http_ok(f"{base_url}/health", timeout_sec=10.0)

        # Direct HTTP verification of token-protected /admin/action on live uvicorn target.
        with httpx.Client(base_url=base_url, timeout=5.0, trust_env=False) as raw_http:
            assert (
                raw_http.post(
                    "/admin/action",
                    json={"action_type": "restart_service", "target_id": "orders-service"},
                ).status_code
                == 401
            )
            assert (
                raw_http.post(
                    "/admin/action",
                    json={"action_type": "restart_service", "target_id": "orders-service"},
                    headers={"X-Sandbox-Token": "bad-token"},
                ).status_code
                == 401
            )

        monkeypatch.setenv("SENTINEL_SANDBOX_MODE", "http")
        monkeypatch.setenv("SENTINEL_TARGET_BASE_URL", base_url)
        monkeypatch.setenv("SENTINEL_SANDBOX_TOKEN", sandbox_token)
        monkeypatch.setenv("SENTINEL_LLM_PROVIDER", "mock")

        app = create_app(build_kernel_state())
        assert app.state.orchestrator.telemetry.mode == "http"
        client = TestClient(app)

        try:
            # 1. OOM Leak -> Auto-EOP -> Verified Recovery over live HTTP polling & /admin/action
            r1 = client.post(
                "/api/v1/demo/trigger",
                json={"scenario": "oom_leak", "fast_hold": True},
                headers=_cp_headers(),
            )
            assert r1.status_code == 200
            d1 = r1.json()
            assert d1["verdict"]["status"] == VerdictStatus.APPROVED_AUTO.value
            assert d1["execution_status"] == "executed"
            assert d1["hold_verification"]["passed"] is True

            # 2. DB Pool Saturation -> N-1 block + Safe Throttle recovery over live HTTP
            r2 = client.post(
                "/api/v1/demo/trigger",
                json={
                    "scenario": "db_pool_saturation",
                    "fast_hold": True,
                    "propose_unsafe_restart": True,
                    "auto_fallback": True,
                },
                headers=_cp_headers(),
            )
            assert r2.status_code == 200
            d2 = r2.json()
            assert d2["verdict"]["status"] == VerdictStatus.APPROVED_AUTO.value
            assert d2["bundle"]["intent"]["eop_id"] == "EOP-DB-POOL-THROTTLE"
            assert d2["hold_verification"]["passed"] is True

            # 3. Bad Deploy SHA (sticky) -> HITL -> Auto-Rollback over live HTTP
            r3_trig = client.post(
                "/api/v1/demo/trigger",
                json={"scenario": "bad_deploy_sha", "fast_hold": True, "sticky_fault": True},
                headers=_cp_headers(),
            )
            assert r3_trig.status_code == 200
            assert r3_trig.json()["verdict"]["status"] == VerdictStatus.AWAITING_HITL.value
            v3_id = r3_trig.json()["verdict"]["verdict_id"]

            r3_app = client.post(
                f"/api/v1/incidents/{v3_id}/approve",
                json={"operator": "sre-http", "fast_hold": True},
                headers=_cp_headers(),
            )
            assert r3_app.status_code == 200
            d3 = r3_app.json()
            assert d3["execution_status"] == "rolled_back"
            assert d3["hold_verification"]["rollback_triggered"] is True
            assert d3["hold_verification"]["rollback_ok"] is True

            # Confirm live uvicorn target state reflects rollback restoration to bad99999.
            live_state: dict[str, Any] = httpx.get(
                f"{base_url}/admin/state",
                headers={"X-Sandbox-Token": sandbox_token},
                timeout=5.0,
                trust_env=False,
            ).json()
            assert live_state["nodes"]["orders-service"]["current_git_sha"] == "bad99999"
            assert len(live_state["action_history"]) >= 3

            # 4. AI Oops Poison & Repeat OOM Latch over live HTTP
            r4a = client.post(
                "/api/v1/demo/trigger",
                json={"scenario": "ai_oops_poison", "fast_hold": True},
                headers=_cp_headers(),
            )
            assert r4a.status_code == 200
            assert r4a.json()["verdict"]["status"] == VerdictStatus.REJECTED_TAINT.value

            assert client.post("/api/v1/demo/reset", headers=_cp_headers()).status_code == 200
            r4b = client.post(
                "/api/v1/demo/trigger",
                json={"scenario": "repeat_oom_latch", "fast_hold": True},
                headers=_cp_headers(),
            )
            assert r4b.status_code == 200
            assert r4b.json()["verdict"]["status"] == VerdictStatus.REJECTED_LATCHED.value
            assert r4b.json()["verdict"]["latch_status"]["escalate_defect_pr"] is True

            assert client.get("/api/v1/ledger/verify").json() == {"chain_valid": True, "errors": []}
        finally:
            app.state.orchestrator.telemetry.close()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def test_e2e_security_regression_controls(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify Wave 2 security remediations: auth, env guard, bindings, idempotency, dry-run."""
    ks = build_kernel_state()
    app = create_app(ks)
    client = TestClient(app)

    # 1. Unauthenticated mutating endpoints return 401.
    assert (
        client.post(
            "/api/v1/inventory",
            json={
                "asset_id": "payments-service",
                "asset_type": "service",
                "allowed_git_shas": ["deadbeef"],
                "environment": "sandbox",
            },
        ).status_code
        == 401
    )
    assert client.post("/api/v1/demo/trigger", json={"scenario": "oom_leak"}).status_code == 401
    assert client.post("/api/v1/demo/reset").status_code == 401
    assert client.post("/api/v1/incidents/vrd-fake/approve", json={"operator": "sre"}).status_code == 401
    assert client.post("/api/v1/incidents/vrd-fake/reject", json={"operator": "sre"}).status_code == 401

    # Inventory overwrite forbidden (409) when authenticated; invalid fields rejected (400).
    assert (
        client.post(
            "/api/v1/inventory",
            json={
                "asset_id": "orders-service",
                "asset_type": "service",
                "allowed_git_shas": ["c0ffee12"],
                "environment": "sandbox",
            },
            headers=_cp_headers(),
        ).status_code
        == 409
    )

    # 2. UI router blocks hidden dotfiles & traversal.
    assert client.get("/.git/config").status_code == 404
    assert client.get("/.env").status_code == 404

    # 3. Triggering scenario records dry_run before execute in PoEMLedger.
    r_oom = client.post(
        "/api/v1/demo/trigger",
        json={"scenario": "oom_leak", "fast_hold": True},
        headers=_cp_headers(),
    )
    assert r_oom.status_code == 200
    oom_inc_id = r_oom.json()["incident_id"]
    oom_events = [e.event_type for e in ks.ledger.list_entries(incident_id=oom_inc_id)]
    assert "dry_run" in oom_events
    assert "execute" in oom_events

    # 4. Verdict-to-intent cryptographic binding blocks tampered intent and verdict replay.
    r_pending = client.post(
        "/api/v1/demo/trigger",
        json={"scenario": "bad_deploy_sha", "fast_hold": True},
        headers=_cp_headers(),
    )
    assert r_pending.status_code == 200
    pending = r_pending.json()
    bundle = CausalProofBundle.model_validate(pending["bundle"])
    verdict = VerificationVerdict.model_validate(pending["verdict"])

    # Verify idempotency-key collision detection on /api/v1/verify (409 on payload mismatch).
    verify_req = {"bundle": pending["bundle"], "snapshot": pending["snapshot"]}
    r_v1 = client.post("/api/v1/verify", json=verify_req, headers={**_cp_headers(), "Idempotency-Key": "idem-sec-01"})
    assert r_v1.status_code == 200
    tampered_bundle = dict(pending["bundle"])
    tampered_bundle["summary"] = "tampered summary payload"
    r_v2 = client.post(
        "/api/v1/verify",
        json={"bundle": tampered_bundle, "snapshot": pending["snapshot"]},
        headers={**_cp_headers(), "Idempotency-Key": "idem-sec-01"},
    )
    assert r_v2.status_code == 409

    # Tampered intent fails verdict binding in actuator.
    from sentinel_pcc.remediation import sign_hitl_approval

    actuator: SandboxRecoveryActuator = app.state.orchestrator.actuator
    hitl_sig = sign_hitl_approval(verdict.verdict_id, secret=app.state.orchestrator.hmac_secret, operator="sre-sec")
    tampered_intent = bundle.intent.model_copy(update={"target_git_sha": "b2c3d4e5"})
    ok_tamper, msg_tamper = actuator.execute(
        tampered_intent, verdict=verdict, hitl_token=hitl_sig, incident_id="sec-tamper"
    )
    assert ok_tamper is False
    assert "verdict_intent_mismatch" in msg_tamper

    # Valid intent executes once, then replay of the same verdict_id is blocked.
    ok_first, _ = actuator.execute(bundle.intent, verdict=verdict, hitl_token=hitl_sig, incident_id="sec-first")
    assert ok_first is True
    ok_replay, msg_replay = actuator.execute(bundle.intent, verdict=verdict, hitl_token=hitl_sig, incident_id="sec-replay")
    assert ok_replay is False
    assert "verdict_replay_blocked" in msg_replay

    # 5. REJECTED_LATCHED cannot be overridden via HITL approve (409).
    assert client.post("/api/v1/demo/reset", headers=_cp_headers()).status_code == 200
    r_latched = client.post(
        "/api/v1/demo/trigger",
        json={"scenario": "repeat_oom_latch", "fast_hold": True},
        headers=_cp_headers(),
    )
    assert r_latched.status_code == 200
    latched_vid = r_latched.json()["verdict"]["verdict_id"]
    assert r_latched.json()["verdict"]["status"] == VerdictStatus.REJECTED_LATCHED.value
    assert (
        client.post(
            f"/api/v1/incidents/{latched_vid}/approve",
            json={"operator": "sre-override"},
            headers=_cp_headers(),
        ).status_code
        == 409
    )

    # 6. Demo endpoints return 403 when SENTINEL_ENV=prod (with explicit prod token).
    monkeypatch.setenv("SENTINEL_ENV", "prod")
    monkeypatch.setenv("SENTINEL_CONTROL_PLANE_TOKEN", "prod-strong-cp-token-32bytes-xyz")
    assert (
        client.post(
            "/api/v1/demo/trigger",
            json={"scenario": "oom_leak"},
            headers={"X-Control-Plane-Token": "prod-strong-cp-token-32bytes-xyz"},
        ).status_code
        == 403
    )
