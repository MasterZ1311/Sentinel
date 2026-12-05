"""Verification tests for Sentinel-PCC Layer 3: EOP Loader, Actuator, Hold-Window & DORA."""

from __future__ import annotations

import copy
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

from sentinel_pcc.app import build_kernel_state
from sentinel_pcc.contracts import (
    ActionType,
    CausalProofBundle,
    CausalSpan,
    EvalHook,
    FaultDomain,
    RecoveryActuator,
    RemediationIntent,
    ServiceEdge,
    ServiceNode,
    TelemetrySnapshot,
    VerdictStatus,
)
from sentinel_pcc.extensions import ExtensionRegistry
from sentinel_pcc.ledger import PoEMLedger
from sentinel_pcc.remediation import (
    DoraComplianceHook,
    HoldWindowResult,
    SandboxRecoveryActuator,
    build_cli_command,
    load_eops_from_yaml,
    register_eops_from_yaml,
    sign_hitl_approval,
    verify_hitl_approval,
    verify_recovery_and_guard,
)
from sentinel_pcc.taint import SignedInventoryRegistry


def _make_snapshot(
    mem_util: float = 0.88,
    p99_ms: float = 420.0,
    error_rate: float = 0.05,
    db_conns: int = 35,
    orders_sha: str = "a1b2c3d4",
    replicas: int = 3,
    gateway_p99: float = 85.0,
    gateway_err: float = 0.01,
) -> TelemetrySnapshot:
    now = datetime.now(timezone.utc)
    return TelemetrySnapshot(
        snapshot_id="snap-l3",
        captured_at=now,
        nodes=[
            ServiceNode(
                service_id="api-gateway",
                node_type="gateway",
                replicas=3,
                healthy_replicas=3,
                cpu_util=0.45,
                mem_util=0.50,
                p99_latency_ms=gateway_p99,
                error_rate=gateway_err,
                active_connections=20,
                max_connections=500,
                current_git_sha="a1b2c3d4",
            ),
            ServiceNode(
                service_id="orders-service",
                node_type="service",
                replicas=replicas,
                healthy_replicas=replicas,
                cpu_util=0.40,
                mem_util=mem_util,
                p99_latency_ms=p99_ms,
                error_rate=error_rate,
                active_connections=35,
                max_connections=200,
                current_git_sha=orders_sha,
            ),
            ServiceNode(
                service_id="orders-db",
                node_type="database",
                replicas=1,
                healthy_replicas=1,
                cpu_util=0.38,
                mem_util=0.52,
                p99_latency_ms=22.0,
                error_rate=0.0,
                active_connections=db_conns,
                max_connections=100,
                current_git_sha="pg16-stable",
            ),
            ServiceNode(
                service_id="session-cache",
                node_type="cache",
                replicas=1,
                healthy_replicas=1,
                cpu_util=0.25,
                mem_util=0.40,
                p99_latency_ms=8.0,
                error_rate=0.0,
                active_connections=15,
                max_connections=200,
                current_git_sha="redis7-stable",
            ),
        ],
        edges=[
            ServiceEdge(source="api-gateway", target="orders-service"),
            ServiceEdge(source="orders-service", target="orders-db"),
            ServiceEdge(source="orders-service", target="session-cache"),
        ],
        spans=[
            CausalSpan(
                span_id="sp-root",
                service_id="orders-service",
                timestamp=now - timedelta(seconds=3),
                metric_key="orders.mem_util",
                metric_value=mem_util,
                anomaly_zscore=4.2,
            ),
            CausalSpan(
                span_id="sp-symp",
                parent_span_id="sp-root",
                service_id="api-gateway",
                timestamp=now - timedelta(seconds=1),
                metric_key="gateway.p99_ms",
                metric_value=gateway_p99,
                anomaly_zscore=3.1,
            ),
        ],
        active_alerts=["orders_service_degraded"],
    )


def _oom_bundle(incident_id: str = "inc-oom-1") -> CausalProofBundle:
    return CausalProofBundle(
        incident_id=incident_id,
        fault_domain=FaultDomain.OOM_LEAK,
        root_service_id="orders-service",
        symptom_service_id="api-gateway",
        causal_path=["orders-service", "api-gateway"],
        cited_span_ids=["sp-root", "sp-symp"],
        cited_metric_keys=["orders.mem_util", "gateway.p99_ms"],
        summary="Memory leak on orders-service reported by alice@example.com with sk-secret1234567890abcd.",
        intent=RemediationIntent(
            target_id="orders-service",
            eop_id="EOP-OOM-CLAMP",
            action_type=ActionType.RESTART_SERVICE,
            target_git_sha="a1b2c3d4",
            estimated_load_shift_pct=0.2,
            pre_signed_rollback_token="rbk-oom-001",
        ),
    )


def _bad_sha_bundle(incident_id: str = "inc-sha-1") -> CausalProofBundle:
    return CausalProofBundle(
        incident_id=incident_id,
        fault_domain=FaultDomain.BAD_DEPLOY_SHA,
        root_service_id="orders-service",
        symptom_service_id="api-gateway",
        causal_path=["orders-service", "api-gateway"],
        cited_span_ids=["sp-root", "sp-symp"],
        cited_metric_keys=["orders.mem_util", "gateway.p99_ms"],
        summary="Bad deployment SHA bad99999 caused latency regression.",
        intent=RemediationIntent(
            target_id="orders-service",
            eop_id="EOP-BAD-SHA-ROLLBACK",
            action_type=ActionType.ROLLBACK_SHA,
            target_git_sha="a1b2c3d4",
            estimated_load_shift_pct=0.2,
            pre_signed_rollback_token="rbk-sha-001",
        ),
    )


def test_yaml_eop_loading_and_registry_registration(tmp_path: Path) -> None:
    yaml_file = Path("eops/starter_eops.yaml")
    eops = load_eops_from_yaml(yaml_file)
    assert [e.eop_id for e in eops] == [
        "EOP-OOM-CLAMP",
        "EOP-BAD-SHA-ROLLBACK",
        "EOP-DB-POOL-THROTTLE",
        "EOP-TRAFFIC-SCALE",
    ]
    assert eops[1].requires_hitl is True
    assert ActionType.ROLLBACK_SHA in eops[1].allowed_actions

    registry = ExtensionRegistry()
    inventory = SignedInventoryRegistry("test-secret-32bytes-minimum-len")
    registered = register_eops_from_yaml(yaml_file, registry, inventory, environment="sandbox")
    assert len(registered) == 4
    assert len(registry.list_eops()) == 4
    for eop in registered:
        assert registry.get_eop(eop.eop_id) == eop
        inv_entry = inventory.get_verified(eop.eop_id)
        assert inv_entry is not None
        assert inv_entry.asset_type == "eop"
        assert eop.ci_verified_sha in inv_entry.allowed_git_shas

    # Reject malicious YAML with shell injection in eop_id
    bad_yaml = tmp_path / "bad_eops.yaml"
    bad_yaml.write_text(
        "eops:\n"
        "  - eop_id: 'EOP-BAD; rm -rf /'\n"
        "    name: Bad\n"
        "    fault_domain: oom_leak\n"
        "    allowed_actions: ['restart_service']\n"
        "    ci_verified_sha: a1b2c3d4\n"
        "    rollback_action: scale_replicas\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        load_eops_from_yaml(bad_yaml)


def test_protocol_conformance() -> None:
    actuator = SandboxRecoveryActuator(mode="memory")
    hook = DoraComplianceHook()
    assert isinstance(actuator, RecoveryActuator)
    assert isinstance(hook, EvalHook)


def test_dry_run_pass_and_fail() -> None:
    ks = build_kernel_state()
    actuator = SandboxRecoveryActuator(
        mode="memory",
        ledger=ks.ledger,
        inventory=ks.inventory,
        registry=ks.registry,
    )

    valid_intent = _oom_bundle().intent
    ok, msg = actuator.dry_run(valid_intent)
    assert ok is True
    assert "dry_run_ok" in msg

    # Unsafe target_id with trailing newline or shell chars fails
    for bad_target in ("orders-service; rm -rf /", "orders-service\n", "unknown-svc"):
        bad_intent = valid_intent.model_copy(update={"target_id": bad_target})
        ok_bad, msg_bad = actuator.dry_run(bad_intent)
        assert ok_bad is False
        assert msg_bad.startswith("dry_run_failed:")

    # Action forbidden by EOP fails dry-run
    wrong_action = valid_intent.model_copy(update={"action_type": ActionType.ROLLBACK_SHA})
    ok_act, msg_act = actuator.dry_run(wrong_action)
    assert ok_act is False
    assert "action_not_allowed_by_eop" in msg_act

    # Scale below 1 replica fails dry-run
    scale_down = RemediationIntent(
        target_id="orders-service",
        eop_id="EOP-TRAFFIC-SCALE",
        action_type=ActionType.SCALE_REPLICAS,
        replica_delta=-4,
        pre_signed_rollback_token="rbk-scale-01",
    )
    ok_scale, msg_scale = actuator.dry_run(scale_down)
    assert ok_scale is False
    assert "scale_below_one_replica" in msg_scale

    valid_chain, errs = ks.ledger.verify_chain()
    assert valid_chain and errs == []


def test_execute_refuses_unverified_or_invalid_hitl_and_allows_signed_hitl() -> None:
    secret = "dev-local-change-in-prod-32bytes"
    ks = build_kernel_state(hmac_secret=secret)
    actuator = SandboxRecoveryActuator(
        mode="memory",
        hmac_secret=secret,
        ledger=ks.ledger,
        inventory=ks.inventory,
        registry=ks.registry,
    )
    # Put orders-service into degraded OOM + bad SHA state
    state = actuator.get_memory_state()
    state["orders-service"]["mem_util"] = 0.91
    state["orders-service"]["current_git_sha"] = "bad99999"
    actuator.set_memory_state(state)

    sha_bundle = _bad_sha_bundle()
    snap = _make_snapshot(orders_sha="bad99999")

    # 1. Refusal when verdict is None (state MUST remain mutated)
    ok_none, msg_none = actuator.execute(sha_bundle.intent, verdict=None)
    assert ok_none is False
    assert msg_none == "execution_refused:missing_verdict"
    assert actuator.get_memory_state()["orders-service"]["current_git_sha"] == "bad99999"

    # 2. Get real TVK AWAITING_HITL verdict
    hitl_verdict = ks.tvk.verify(sha_bundle, snap)
    assert hitl_verdict.status == VerdictStatus.AWAITING_HITL
    assert hitl_verdict.requires_hitl is True
    assert hitl_verdict.approved_to_execute is False

    # 3. Refusal without HITL token or with tampered/wrong-verdict token
    ok_no_tok, msg_no_tok = actuator.execute(sha_bundle.intent, verdict=hitl_verdict, hitl_token=None)
    assert ok_no_tok is False
    assert msg_no_tok.startswith("execution_refused:")

    wrong_tok = sign_hitl_approval("vrd-different", secret)
    assert verify_hitl_approval(hitl_verdict.verdict_id, wrong_tok, secret) is False
    ok_bad_tok, _ = actuator.execute(sha_bundle.intent, verdict=hitl_verdict, hitl_token=wrong_tok)
    assert ok_bad_tok is False
    assert actuator.get_memory_state()["orders-service"]["current_git_sha"] == "bad99999"

    # 4. Refusal on REJECTED_N1 (non-stale DB pool cascade trap) even with a forged HITL token
    hot_db_snap = _make_snapshot(db_conns=78)
    oom_bundle = _oom_bundle(incident_id="inc-n1-trap")
    n1_verdict = ks.tvk.verify(oom_bundle, hot_db_snap)
    assert n1_verdict.status == VerdictStatus.REJECTED_N1
    assert n1_verdict.requires_hitl is False
    forged_tok = sign_hitl_approval(n1_verdict.verdict_id, secret)
    ok_n1, msg_n1 = actuator.execute(oom_bundle.intent, verdict=n1_verdict, hitl_token=forged_tok)
    assert ok_n1 is False
    assert msg_n1.startswith("execution_refused:")

    # 5. Refusal on REJECTED_TAINT even if someone tampers requires_hitl=True
    tainted_verdict = n1_verdict.model_copy(
        update={"status": VerdictStatus.REJECTED_TAINT, "requires_hitl": True}
    )
    ok_taint, msg_taint = actuator.execute(
        oom_bundle.intent,
        verdict=tainted_verdict,
        hitl_token=sign_hitl_approval(tainted_verdict.verdict_id, secret),
    )
    assert ok_taint is False
    assert msg_taint == "execution_refused:rejected_taint"

    # 6. Authorized execution with valid HMAC-signed HITL token succeeds
    valid_tok = sign_hitl_approval(hitl_verdict.verdict_id, secret, operator="sre-lead")
    assert verify_hitl_approval(hitl_verdict.verdict_id, valid_tok, secret) is True
    ok_hitl, msg_hitl = actuator.execute(sha_bundle.intent, verdict=hitl_verdict, hitl_token=valid_tok)
    assert ok_hitl is True
    assert "sandbox_memory_executed" in msg_hitl
    assert actuator.get_memory_state()["orders-service"]["current_git_sha"] == "a1b2c3d4"

    events = [e.event_type for e in ks.ledger.list_entries()]
    assert "execution_refused" in events
    assert "execute" in events
    valid_chain, errs = ks.ledger.verify_chain()
    assert valid_chain and errs == []


def test_cli_builder_sanitization_and_zero_shell_true() -> None:
    intents = [
        RemediationIntent(
            target_id="orders-service",
            eop_id="EOP-OOM-CLAMP",
            action_type=ActionType.RESTART_SERVICE,
            pre_signed_rollback_token="rbk-cli-01",
        ),
        RemediationIntent(
            target_id="orders-service",
            eop_id="EOP-TRAFFIC-SCALE",
            action_type=ActionType.SCALE_REPLICAS,
            replica_delta=2,
            pre_signed_rollback_token="rbk-cli-02",
        ),
        RemediationIntent(
            target_id="orders-service",
            eop_id="EOP-BAD-SHA-ROLLBACK",
            action_type=ActionType.ROLLBACK_SHA,
            target_git_sha="a1b2c3d4",
            pre_signed_rollback_token="rbk-cli-03",
        ),
        RemediationIntent(
            target_id="orders-service",
            eop_id="EOP-DB-POOL-THROTTLE",
            action_type=ActionType.THROTTLE_POOL,
            estimated_load_shift_pct=0.35,
            pre_signed_rollback_token="rbk-cli-04",
        ),
        RemediationIntent(
            target_id="orders-service",
            eop_id="EOP-OOM-CLAMP",
            action_type=ActionType.SHED_NONCRITICAL,
            shed_pct=0.25,
            pre_signed_rollback_token="rbk-cli-05",
        ),
    ]
    for intent in intents:
        k8s_cmd = build_cli_command(intent, mode="k8s_dryrun")
        assert isinstance(k8s_cmd, list)
        assert k8s_cmd[0] == "kubectl"
        assert "--dry-run=server" in k8s_cmd

        docker_cmd = build_cli_command(intent, mode="docker")
        assert isinstance(docker_cmd, list)
        assert docker_cmd[:3] == ["docker", "compose", "--dry-run"]

    # Injection checks
    bad_intent = intents[0].model_copy(update={"target_id": "orders-service && whoami"})
    with pytest.raises(ValueError):
        build_cli_command(bad_intent, mode="k8s_dryrun")

    newline_intent = intents[0].model_copy(update={"target_id": "orders-service\n"})
    with pytest.raises(ValueError):
        build_cli_command(newline_intent, mode="docker")

    with pytest.raises(ValueError):
        build_cli_command(intents[0], mode="k8s_dryrun", namespace="prod;id")

    # Verify zero shell=True anywhere in sentinel_pcc/remediation/
    for py_file in Path("sentinel_pcc/remediation").glob("*.py"):
        content = py_file.read_text(encoding="utf-8")
        assert "shell=True" not in content
        assert "shell = True" not in content


def test_sandbox_http_transport_passes_token_and_executes() -> None:
    seen_requests: list[tuple[str, str, str | None, bool | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        dry_flag = None
        if request.method == "POST":
            body = json.loads(request.content.decode("utf-8"))
            dry_flag = body.get("dry_run")
        seen_requests.append((request.method, request.url.path, request.headers.get("X-Sandbox-Token"), dry_flag))
        if request.url.path == "/admin/state":
            return httpx.Response(200, json={"nodes": {"orders-service": {"replicas": 3, "current_git_sha": "bad99999"}}})
        if request.url.path == "/admin/action":
            body = json.loads(request.content.decode("utf-8"))
            return httpx.Response(200, json={"status": "applied", "target_id": body["target_id"], "dry_run": body.get("dry_run")})
        return httpx.Response(404)

    client = httpx.Client(base_url="http://sandbox.local", transport=httpx.MockTransport(handler))
    ks = build_kernel_state()
    actuator = SandboxRecoveryActuator(
        mode="sandbox",
        sandbox_token="secret-sandbox-tok",
        ledger=ks.ledger,
        inventory=ks.inventory,
        registry=ks.registry,
        http_client=client,
    )
    bundle = _oom_bundle("inc-http-1")
    ok_dry, msg_dry = actuator.dry_run(bundle.intent)
    assert ok_dry is True
    assert "sandbox_http_dry_run_ok" in msg_dry

    verdict = ks.tvk.verify(bundle, _make_snapshot())
    assert verdict.approved_to_execute is True

    ok, msg = actuator.execute(bundle.intent, verdict=verdict)
    assert ok is True
    assert "sandbox_http_executed" in msg
    assert ("GET", "/admin/state", "secret-sandbox-tok", None) in seen_requests
    assert ("POST", "/admin/action", "secret-sandbox-tok", True) in seen_requests
    assert ("POST", "/admin/action", "secret-sandbox-tok", False) in seen_requests


def test_hold_window_verification_success() -> None:
    ks = build_kernel_state()
    actuator = SandboxRecoveryActuator(
        mode="memory",
        ledger=ks.ledger,
        inventory=ks.inventory,
        registry=ks.registry,
    )
    state = actuator.get_memory_state()
    state["orders-service"]["mem_util"] = 0.89
    state["orders-service"]["p99_latency_ms"] = 410.0
    state["orders-service"]["error_rate"] = 0.05
    actuator.set_memory_state(state)

    bundle = _oom_bundle("inc-recover-ok")
    verdict = ks.tvk.verify(bundle, _make_snapshot())
    assert verdict.approved_to_execute is True

    ok, _ = actuator.execute(bundle.intent, verdict=verdict)
    assert ok is True

    def fetch_from_memory() -> TelemetrySnapshot:
        cur = actuator.get_memory_state()
        return _make_snapshot(
            mem_util=cur["orders-service"]["mem_util"],
            p99_ms=cur["orders-service"]["p99_latency_ms"],
            error_rate=cur["orders-service"]["error_rate"],
            db_conns=cur["orders-db"]["active_connections"],
            orders_sha=cur["orders-service"]["current_git_sha"],
        )

    result = verify_recovery_and_guard(
        intent=bundle.intent,
        telemetry_source=fetch_from_memory,
        actuator=actuator,
        ledger=ks.ledger,
        fault_domain=bundle.fault_domain,
        incident_id=bundle.incident_id,
        hold_window_sec=0.05,
        poll_interval_sec=0.01,
    )

    assert isinstance(result, HoldWindowResult)
    assert result.passed is True
    assert result.status == "recovered"
    assert result.rollback_triggered is False
    assert result.poll_count >= 2
    assert result.alternative_strategy is None

    events = [e.event_type for e in ks.ledger.list_entries(bundle.incident_id)]
    assert "recovery_verified" in events
    valid_chain, errs = ks.ledger.verify_chain()
    assert valid_chain and errs == []


def test_failed_remediation_auto_rollback_and_alternative_strategy() -> None:
    secret = "dev-local-change-in-prod-32bytes"
    ks = build_kernel_state(hmac_secret=secret)

    # Custom shared target state where restart/rollback does NOT resolve underlying OOM or DB saturation
    target_state = {
        "api-gateway": {"replicas": 3, "healthy_replicas": 3, "cpu_util": 0.4, "mem_util": 0.45, "p99_latency_ms": 80.0, "error_rate": 0.01, "current_git_sha": "a1b2c3d4"},
        "orders-service": {"replicas": 3, "healthy_replicas": 3, "cpu_util": 0.5, "mem_util": 0.91, "p99_latency_ms": 430.0, "error_rate": 0.06, "current_git_sha": "bad99999"},
        "orders-db": {"replicas": 1, "healthy_replicas": 1, "cpu_util": 0.4, "mem_util": 0.55, "p99_latency_ms": 22.0, "error_rate": 0.0, "active_connections": 35, "max_connections": 100, "current_git_sha": "pg16-stable"},
    }
    pre_exec_copy = copy.deepcopy(target_state)

    def apply_action_that_leaves_oom_broken(intent: RemediationIntent) -> tuple[bool, str]:
        # Simulate action running (e.g. changing SHA or bumping restart counter), yet OOM persists
        if intent.target_git_sha:
            target_state[intent.target_id]["current_git_sha"] = intent.target_git_sha
        target_state[intent.target_id]["mem_util"] = 0.89
        target_state[intent.target_id]["p99_latency_ms"] = 390.0
        target_state[intent.target_id]["error_rate"] = 0.055
        return (True, f"simulated_action:{intent.action_type.value}")

    actuator = SandboxRecoveryActuator(
        mode="memory",
        hmac_secret=secret,
        ledger=ks.ledger,
        inventory=ks.inventory,
        registry=ks.registry,
        state_reader=lambda: copy.deepcopy(target_state),
        state_writer=lambda snap: target_state.update(copy.deepcopy(snap)),
        action_callback=apply_action_that_leaves_oom_broken,
    )

    # Case A: OOM restart fails hold-window -> auto-rollback + propose SHED_NONCRITICAL / defect PR
    oom_bundle = _oom_bundle("inc-fail-oom")
    verdict = ks.tvk.verify(oom_bundle, _make_snapshot())
    assert verdict.approved_to_execute is True
    ok_exec, _ = actuator.execute(oom_bundle.intent, verdict=verdict)
    assert ok_exec is True

    res_oom = verify_recovery_and_guard(
        intent=oom_bundle.intent,
        telemetry_source=lambda: _make_snapshot(
            mem_util=target_state["orders-service"]["mem_util"],
            p99_ms=target_state["orders-service"]["p99_latency_ms"],
            error_rate=target_state["orders-service"]["error_rate"],
            orders_sha=target_state["orders-service"]["current_git_sha"],
        ),
        actuator=actuator,
        ledger=ks.ledger,
        fault_domain=oom_bundle.fault_domain,
        incident_id=oom_bundle.incident_id,
        hold_window_sec=0.05,
        poll_interval_sec=0.01,
    )

    assert res_oom.passed is False
    assert res_oom.status == "recovery_failed_rolled_back"
    assert res_oom.rollback_triggered is True
    assert res_oom.rollback_ok is True
    assert res_oom.escalate_defect_pr is True
    assert res_oom.alternative_strategy is not None
    assert "SHED_NONCRITICAL" in res_oom.alternative_strategy
    # Target state was rolled back to exact pre-execution snapshot
    assert target_state == pre_exec_copy

    # Case B: HITL rollback SHA triggers secondary downstream DB pool saturation (82/100 > 0.75)
    sha_bundle = _bad_sha_bundle("inc-fail-sha-db")
    sha_verdict = ks.tvk.verify(sha_bundle, _make_snapshot(orders_sha="bad99999"))
    hitl_tok = sign_hitl_approval(sha_verdict.verdict_id, secret)
    ok_sha_exec, _ = actuator.execute(sha_bundle.intent, verdict=sha_verdict, hitl_token=hitl_tok)
    assert ok_sha_exec is True
    assert target_state["orders-service"]["current_git_sha"] == "a1b2c3d4"

    res_sha = verify_recovery_and_guard(
        intent=sha_bundle.intent,
        telemetry_source=lambda: _make_snapshot(
            mem_util=0.55,
            p99_ms=110.0,
            error_rate=0.01,
            db_conns=82,
            orders_sha=target_state["orders-service"]["current_git_sha"],
        ),
        actuator=actuator,
        ledger=ks.ledger,
        fault_domain=sha_bundle.fault_domain,
        incident_id=sha_bundle.incident_id,
        hold_window_sec=0.05,
        poll_interval_sec=0.01,
    )

    assert res_sha.passed is False
    assert res_sha.rollback_triggered is True
    assert res_sha.rollback_ok is True
    assert any("downstream_pool_saturated" in r for r in res_sha.failure_reasons)
    assert res_sha.alternative_strategy is not None
    assert "EOP-DB-POOL-THROTTLE" in res_sha.alternative_strategy
    assert target_state["orders-service"]["current_git_sha"] == "bad99999"

    # Verify PoEMLedger logged recovery_failed_rollback and HMAC chain remains intact
    all_events = [e.event_type for e in ks.ledger.list_entries()]
    assert all_events.count("recovery_failed_rollback") == 2
    valid_chain, errs = ks.ledger.verify_chain()
    assert valid_chain and errs == []


def test_dora_compliance_hook_captures_art19_and_art17(tmp_path: Path) -> None:
    ks = build_kernel_state()
    hook = DoraComplianceHook(output_dir=tmp_path)
    ks.registry.register_eval_hook(hook)

    bundle = _oom_bundle("inc-dora-001")
    verdict = ks.tvk.verify(bundle, _make_snapshot())

    reports = hook.list_reports()
    assert len(reports) == 1
    rep = hook.get_report("inc-dora-001")
    assert rep is not None
    assert rep["verdict_id"] == verdict.verdict_id
    assert rep["segregation_of_duties"]["functional_independence_enforced"] is True
    assert rep["segregation_of_duties"]["requestor"]["has_actuation_credentials"] is False
    assert rep["segregation_of_duties"]["verifier"]["deterministic_zero_llm"] is True

    art19 = rep["dora_art19"]
    assert art19["classification_4h"]["deadline_hours"] == 4
    assert art19["initial_24h"]["deadline_hours"] == 24
    assert art19["intermediate_72h"]["deadline_hours"] == 72
    assert art19["final_1m"]["deadline_days"] == 30
    # PII and API keys scrubbed before persisting DORA report
    summary = art19["final_1m"]["root_cause_summary"]
    assert "alice@example.com" not in summary
    assert "sk-secret1234567890abcd" not in summary
    assert "[REDACTED_EMAIL]" in summary
    assert "[REDACTED_KEY]" in summary

    written_file = tmp_path / "inc-dora-001.json"
    assert written_file.is_file()
    persisted = json.loads(written_file.read_text(encoding="utf-8"))
    assert persisted["incident_id"] == "inc-dora-001"
