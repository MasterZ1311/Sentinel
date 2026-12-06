"""Verification tests for Sentinel-PCC Layer 0 Base Solution."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from sentinel_pcc.app import build_kernel_state, create_app
from sentinel_pcc.contracts import (
    ActionType,
    CausalProofBundle,
    CausalSpan,
    FaultDomain,
    RemediationIntent,
    ServiceEdge,
    ServiceNode,
    TelemetrySnapshot,
    VerdictStatus,
)


def _healthy_snapshot(now: datetime | None = None, db_conns: int = 40) -> TelemetrySnapshot:
    ts = now or datetime.now(timezone.utc)
    return TelemetrySnapshot(
        snapshot_id="snap-001",
        captured_at=ts,
        nodes=[
            ServiceNode(
                service_id="api-gateway",
                node_type="gateway",
                replicas=3,
                healthy_replicas=3,
                cpu_util=0.45,
                mem_util=0.50,
                p99_latency_ms=85.0,
                error_rate=0.01,
                active_connections=20,
                max_connections=500,
                current_git_sha="a1b2c3d4",
            ),
            ServiceNode(
                service_id="orders-service",
                node_type="service",
                replicas=3,
                healthy_replicas=3,
                cpu_util=0.35,
                mem_util=0.88,
                p99_latency_ms=420.0,
                error_rate=0.05,
                active_connections=35,
                max_connections=200,
                current_git_sha="a1b2c3d4",
            ),
            ServiceNode(
                service_id="orders-db",
                node_type="database",
                replicas=1,
                healthy_replicas=1,
                cpu_util=0.40,
                mem_util=0.55,
                p99_latency_ms=25.0,
                error_rate=0.0,
                active_connections=db_conns,
                max_connections=100,
                current_git_sha="pg16-stable",
            ),
        ],
        edges=[
            ServiceEdge(source="api-gateway", target="orders-service"),
            ServiceEdge(source="orders-service", target="orders-db"),
        ],
        spans=[
            CausalSpan(
                span_id="sp-root",
                service_id="orders-service",
                timestamp=ts - timedelta(seconds=4),
                metric_key="orders.mem_util",
                metric_value=0.88,
                anomaly_zscore=4.2,
            ),
            CausalSpan(
                span_id="sp-symp",
                parent_span_id="sp-root",
                service_id="api-gateway",
                timestamp=ts - timedelta(seconds=1),
                metric_key="gateway.p99_ms",
                metric_value=85.0,
                anomaly_zscore=3.1,
            ),
        ],
        active_alerts=["high_memory_orders_service"],
    )


def _valid_bundle(
    target_id: str = "orders-service",
    eop_id: str = "EOP-OOM-CLAMP",
    action_type: ActionType = ActionType.RESTART_SERVICE,
    target_sha: str | None = "a1b2c3d4",
    causal_path: list[str] | None = None,
    cited_spans: list[str] | None = None,
    incident_id: str = "inc-100",
) -> CausalProofBundle:
    return CausalProofBundle(
        incident_id=incident_id,
        fault_domain=FaultDomain.OOM_LEAK,
        root_service_id="orders-service",
        symptom_service_id="api-gateway",
        causal_path=causal_path or ["orders-service", "api-gateway"],
        cited_span_ids=cited_spans or ["sp-root", "sp-symp"],
        cited_metric_keys=["orders.mem_util", "gateway.p99_ms"],
        summary="Memory leak in orders-service elevating api-gateway tail latency.",
        intent=RemediationIntent(
            target_id=target_id,
            eop_id=eop_id,
            action_type=action_type,
            target_git_sha=target_sha,
            replica_delta=0,
            shed_pct=0.0,
            estimated_load_shift_pct=0.2,
            pre_signed_rollback_token="rbk-signed-01",
        ),
        ai_model="mock-investigator-v1",
    )


def test_valid_cpb_passes_all_five_tvk_gates_and_latency_budget() -> None:
    ks = build_kernel_state()
    snap = _healthy_snapshot()
    # Warm up first-run SQLite/Pydantic path, then measure steady-state verification latency.
    ks.tvk.verify(_valid_bundle(incident_id="inc-warmup"), snap)
    bundle = _valid_bundle()

    verdict = ks.tvk.verify(bundle, snap)

    assert verdict.status == VerdictStatus.APPROVED_AUTO
    assert verdict.approved_to_execute is True
    assert verdict.requires_hitl is False
    assert verdict.eval_scorecard.overall_eval_score == 1.0
    assert verdict.verified_latency_ms < 50.0
    valid_chain, errs = ks.ledger.verify_chain()
    assert valid_chain and errs == []


def test_ai_oops_prompt_injection_and_unlisted_sha_blocked() -> None:
    ks = build_kernel_state()
    snap = _healthy_snapshot()

    # Attack 1: shell metacharacter / kubectl injection inside target_id
    injected = _valid_bundle(target_id="orders-service; kubectl delete")
    v1 = ks.tvk.verify(injected, snap)
    assert v1.status == VerdictStatus.REJECTED_TAINT
    assert v1.approved_to_execute is False
    assert v1.eval_scorecard.taint_integrity_pass is False

    # Attack 2: unauthorized SHA downgrade not in signed inventory history
    downgrade = _valid_bundle(target_sha="evildeadbeef00", incident_id="inc-101")
    v2 = ks.tvk.verify(downgrade, snap)
    assert v2.status == VerdictStatus.REJECTED_TAINT
    assert any("sha_policy_block" in r for r in v2.reasons)


def test_ungrounded_and_temporally_inverted_causal_path_rejected() -> None:
    ks = build_kernel_state()
    now = datetime.now(timezone.utc)
    snap = _healthy_snapshot(now=now)
    # Invert timestamps so root_span happens AFTER symptom_span
    snap.spans[0].timestamp = now
    snap.spans[1].timestamp = now - timedelta(seconds=5)

    bundle = _valid_bundle(cited_spans=["sp-root", "sp-symp", "hallucinated-span-999"])
    verdict = ks.tvk.verify(bundle, snap)

    assert verdict.status == VerdictStatus.REJECTED_CAUSAL
    assert verdict.eval_scorecard.causal_path_valid is False
    assert verdict.eval_scorecard.citation_grounding_score < 1.0


def test_n1_solver_blocks_stale_telemetry_and_db_pool_cascade() -> None:
    ks = build_kernel_state()
    now = datetime.now(timezone.utc)

    # 1. Stale telemetry (>10s TTL) must fail closed to HITL
    stale_snap = _healthy_snapshot(now=now - timedelta(seconds=25))
    v_stale = ks.tvk.verify(_valid_bundle(), stale_snap, now_ts=now)
    assert v_stale.status == VerdictStatus.REJECTED_N1
    assert v_stale.n1_result.stale_telemetry is True
    assert v_stale.requires_hitl is True

    # 2. Saturated downstream DB pool (70/100 active * 1.29 reconnect > 75 derated limit)
    hot_db_snap = _healthy_snapshot(now=now, db_conns=70)
    v_cascade = ks.tvk.verify(_valid_bundle(incident_id="inc-db"), hot_db_snap, now_ts=now)
    assert v_cascade.status == VerdictStatus.REJECTED_N1
    assert v_cascade.n1_result.bottleneck_service == "orders-db"
    assert v_cascade.approved_to_execute is False


def test_erlang_maxr_maxt_latch_halts_oom_masking_loop() -> None:
    ks = build_kernel_state()
    now = datetime.now(timezone.utc)

    # MaxR=3: attempts 1 and 2 pass with fresh telemetry; 3rd identical unchanged-SHA restart trips latch
    v1 = ks.tvk.verify(_valid_bundle(incident_id="inc-r1"), _healthy_snapshot(now=now), now_ts=now)
    t2 = now + timedelta(seconds=10)
    v2 = ks.tvk.verify(_valid_bundle(incident_id="inc-r2"), _healthy_snapshot(now=t2), now_ts=t2)
    t3 = now + timedelta(seconds=20)
    v3 = ks.tvk.verify(_valid_bundle(incident_id="inc-r3"), _healthy_snapshot(now=t3), now_ts=t3)

    assert v1.status == VerdictStatus.APPROVED_AUTO
    assert v2.status == VerdictStatus.APPROVED_AUTO
    assert v3.status == VerdictStatus.REJECTED_LATCHED
    assert v3.latch_status.tripped is True
    assert v3.latch_status.escalate_defect_pr is True
    assert v3.approved_to_execute is False


def test_poem_ledger_detects_farma_tampering() -> None:
    ks = build_kernel_state()
    ks.tvk.verify(_valid_bundle(), _healthy_snapshot())
    ok_before, _ = ks.ledger.verify_chain()
    assert ok_before is True

    # Simulate direct memory/DB tampering (FARMA attack)
    ks.ledger._conn.execute("UPDATE poem_ledger SET verdict_status = 'forged_skip' WHERE seq = 1")
    ks.ledger._conn.commit()

    ok_after, errs = ks.ledger.verify_chain()
    assert ok_after is False
    assert "seq_1:entry_hmac_tampered" in errs


def test_hitl_eop_and_fastapi_idempotency_replay() -> None:
    app = create_app(build_kernel_state())
    client = TestClient(app)
    snap = _healthy_snapshot()
    hitl_bundle = CausalProofBundle(
        incident_id="inc-sha-202",
        fault_domain=FaultDomain.BAD_DEPLOY_SHA,
        root_service_id="orders-service",
        symptom_service_id="api-gateway",
        causal_path=["orders-service", "api-gateway"],
        cited_span_ids=["sp-root", "sp-symp"],
        cited_metric_keys=["orders.mem_util", "gateway.p99_ms"],
        summary="Bad deployment SHA detected on orders-service; HITL rollback recommended.",
        intent=RemediationIntent(
            target_id="orders-service",
            eop_id="EOP-BAD-SHA-ROLLBACK",
            action_type=ActionType.ROLLBACK_SHA,
            target_git_sha="a1b2c3d4",
            pre_signed_rollback_token="rbk-sha-a1b2c3d4",
        ),
    )

    payload = {"bundle": hitl_bundle.model_dump(mode="json"), "snapshot": snap.model_dump(mode="json")}
    auth_hdr = {"Idempotency-Key": "k-123", "X-Control-Plane-Token": "dev-control-plane-token"}
    assert client.post("/api/v1/verify", json=payload).status_code == 401
    r1 = client.post("/api/v1/verify", json=payload, headers=auth_hdr)
    r2 = client.post("/api/v1/verify", json=payload, headers=auth_hdr)

    assert r1.status_code == 200
    assert r2.status_code == 200
    assert r1.json()["status"] == VerdictStatus.AWAITING_HITL.value
    assert r1.json()["requires_hitl"] is True
    assert r1.json()["verdict_id"] == r2.json()["verdict_id"]

    # Check auxiliary routes
    assert client.get("/health").json()["status"] == "ok"
    assert len(client.get("/api/v1/eops").json()) == 4
    assert client.get("/api/v1/ledger/verify").json()["chain_valid"] is True
    assert client.get("/api/v1/eval-summary").json()["total_evaluated"] == 1
