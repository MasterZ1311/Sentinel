"""Targeted worst-case, edge-case, and performance/concurrency tests."""

from __future__ import annotations

import json
import math
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi import FastAPI, HTTPException
from pydantic import ValidationError

from sentinel_pcc.app import build_kernel_state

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
    utc_normalize,
)
from sentinel_pcc.investigator.agent import UntrustedGenAIInvestigator
from sentinel_pcc.investigator.slicer import slice_snapshot
from sentinel_pcc.latch import ErlangRecurrenceLatch
from sentinel_pcc.ledger import PoEMLedger
from sentinel_pcc.n1_solver import evaluate_n1_contingency
from sentinel_pcc.remediation.actuator import (
    DEFAULT_HMAC_SECRET,
    SandboxRecoveryActuator,
    sign_hitl_approval,
)
from sentinel_pcc.remediation.verifier import _evaluate_snapshot, verify_recovery_and_guard
from sentinel_pcc.taint import SignedInventoryRegistry, verify_causal_path
from sentinel_pcc.telemetry.anomaly import (
    AnomalyAlert,
    AnomalyDetector,
    _RollingMetricStats,
)
from sentinel_pcc.telemetry.collector import _parse_prometheus_metrics
from sentinel_pcc.tvk import TrustedVerificationKernel
from sentinel_pcc.wiring import DemoTriggerRequest, HitlApproveRequest, wire_control_plane


def _make_node(
    service_id: str,
    node_type: str = "service",
    *,
    replicas: int = 3,
    healthy_replicas: int = 3,
    cpu_util: float = 0.30,
    mem_util: float = 0.40,
    p99_latency_ms: float = 40.0,
    error_rate: float = 0.002,
    active_connections: int = 20,
    max_connections: int = 100,
    current_git_sha: str = "a1b2c3d4",
) -> ServiceNode:
    return ServiceNode(
        service_id=service_id,
        node_type=node_type,  # type: ignore[arg-type]
        replicas=replicas,
        healthy_replicas=healthy_replicas,
        cpu_util=cpu_util,
        mem_util=mem_util,
        p99_latency_ms=p99_latency_ms,
        error_rate=error_rate,
        active_connections=active_connections,
        max_connections=max_connections,
        current_git_sha=current_git_sha,
    )


def _make_intent(
    target_id: str = "orders-service",
    eop_id: str = "EOP-TRAFFIC-SCALE",
    action_type: ActionType = ActionType.SCALE_REPLICAS,
    **kwargs: object,
) -> RemediationIntent:
    defaults: dict[str, object] = {
        "target_id": target_id,
        "eop_id": eop_id,
        "action_type": action_type,
        "replica_delta": 1,
        "shed_pct": 0.0,
        "estimated_load_shift_pct": 0.1,
        "pre_signed_rollback_token": "rb-tok-001",
    }
    defaults.update(kwargs)
    return RemediationIntent(**defaults)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# 1. NaN / Inf rejection & Prometheus resilience
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad_val", [float("nan"), float("inf"), float("-inf")])
def test_contracts_and_anomaly_alert_reject_nan_inf(bad_val: float) -> None:
    with pytest.raises(ValidationError):
        ServiceNode(
            service_id="orders-service",
            replicas=2,
            healthy_replicas=2,
            cpu_util=bad_val,
            mem_util=0.4,
            p99_latency_ms=40.0,
            error_rate=0.001,
            current_git_sha="a1b2c3d4",
        )

    with pytest.raises(ValidationError):
        ServiceNode(
            service_id="orders-service",
            replicas=2,
            healthy_replicas=2,
            cpu_util=0.3,
            mem_util=0.4,
            p99_latency_ms=bad_val,
            error_rate=0.001,
            current_git_sha="a1b2c3d4",
        )

    with pytest.raises(ValidationError):
        CausalSpan(
            span_id="sp-1",
            service_id="orders-service",
            timestamp=datetime.now(timezone.utc),
            metric_key="cpu_util",
            metric_value=bad_val,
            anomaly_zscore=1.0,
        )

    with pytest.raises(ValidationError):
        CausalSpan(
            span_id="sp-2",
            service_id="orders-service",
            timestamp=datetime.now(timezone.utc),
            metric_key="cpu_util",
            metric_value=0.5,
            anomaly_zscore=bad_val,
        )

    with pytest.raises(ValidationError):
        AnomalyAlert(
            alert_key="orders-service:traffic_spike",
            service_id="orders-service",
            metric_key="cpu_util",
            metric_value=bad_val,
            zscore=3.0,
            message="bad metric",
        )

    with pytest.raises(ValidationError):
        AnomalyAlert(
            alert_key="orders-service:traffic_spike",
            service_id="orders-service",
            metric_key="cpu_util",
            metric_value=0.9,
            zscore=bad_val,
            message="bad zscore",
        )


def test_parse_prometheus_metrics_skips_nan_and_inf() -> None:
    metrics_text = """
# HELP sentinel_service_cpu_util CPU utilization
# TYPE sentinel_service_cpu_util gauge
sentinel_service_cpu_util{service="orders-service",node_type="service"} NaN
sentinel_service_mem_util{service="orders-service"} +Inf
sentinel_service_p99_latency_ms{service="orders-service"} -Inf
sentinel_service_error_rate{service="orders-service"} 0.015
sentinel_service_replicas{service="orders-service"} 3
sentinel_service_info{service="orders-service",node_type="service",git_sha="a1b2c3d4"} 1
"""
    parsed = _parse_prometheus_metrics(metrics_text)
    svc = parsed["orders-service"]
    assert "cpu_util" not in svc
    assert "mem_util" not in svc
    assert "p99_latency_ms" not in svc
    assert svc["error_rate"] == pytest.approx(0.015)
    assert svc["replicas"] == 3
    assert svc["current_git_sha"] == "a1b2c3d4"


# ---------------------------------------------------------------------------
# 2. n1_solver.evaluate_n1_contingency: alpha <= 0 / NaN & 200-node O(V+E) perf
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad_alpha", [0.0, -0.5, float("nan"), float("inf"), float("-inf")])
def test_n1_solver_invalid_alpha_fails_closed(bad_alpha: float) -> None:
    now = datetime.now(timezone.utc)
    snap = TelemetrySnapshot(
        snapshot_id="snap-alpha",
        captured_at=now,
        nodes=[_make_node("orders-service")],
        edges=[],
        spans=[],
    )
    res = evaluate_n1_contingency(_make_intent(), snap, now_ts=now, alpha=bad_alpha)
    assert res.passed is False
    assert res.reason == "invalid_alpha_derating"
    assert res.bottleneck_service == "orders-service"


def test_n1_solver_200_node_graph_performance_under_20ms() -> None:
    now = datetime.now(timezone.utc)
    nodes = [_make_node("svc-0", node_type="gateway")]
    edges: list[ServiceEdge] = []
    for i in range(1, 198):
        nodes.append(_make_node(f"svc-{i}", node_type="service", cpu_util=0.25))
        edges.append(ServiceEdge(source=f"svc-{i - 1}", target=f"svc-{i}"))
        if i >= 2:
            edges.append(ServiceEdge(source=f"svc-{i - 2}", target=f"svc-{i}"))
    nodes.append(
        _make_node(
            "db-198",
            node_type="database",
            active_connections=20,
            max_connections=200,
        )
    )
    nodes.append(
        _make_node(
            "cache-199",
            node_type="cache",
            active_connections=10,
            max_connections=200,
        )
    )
    edges.append(ServiceEdge(source="svc-197", target="db-198"))
    edges.append(ServiceEdge(source="svc-197", target="cache-199"))

    snap = TelemetrySnapshot(
        snapshot_id="snap-200",
        captured_at=now,
        nodes=nodes,
        edges=edges,
        spans=[],
    )
    intent = _make_intent(target_id="svc-0", action_type=ActionType.RESTART_SERVICE)

    # Warm-up call to avoid one-time import/JIT noise, then time 5 evaluations
    evaluate_n1_contingency(intent, snap, now_ts=now)
    t0 = time.perf_counter()
    res = evaluate_n1_contingency(intent, snap, now_ts=now)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    assert res.passed is True
    assert elapsed_ms < 20.0, f"200-node N-1 evaluation took {elapsed_ms:.2f}ms (>= 20ms)"


# ---------------------------------------------------------------------------
# 3. taint.verify_causal_path & SignedInventoryRegistry worst-case checks
# ---------------------------------------------------------------------------


def test_verify_causal_path_rejects_self_loop_and_future_span_and_normalizes_tz() -> None:
    now = datetime.now(timezone.utc)
    # Naive timestamp 2s ago (treated as UTC) vs aware timestamp 1s ago
    naive_root_ts = (now - timedelta(seconds=2)).replace(tzinfo=None)
    aware_symp_ts = now - timedelta(seconds=1)
    future_ts = now + timedelta(seconds=5)

    nodes = [_make_node("orders-service"), _make_node("orders-db", node_type="database")]
    edges = [ServiceEdge(source="orders-service", target="orders-db")]

    # Self-loop rejection
    self_loop_spans = [
        CausalSpan(
            span_id="sp-root",
            service_id="orders-service",
            timestamp=naive_root_ts,
            metric_key="cpu_util",
            metric_value=0.9,
            anomaly_zscore=3.5,
        ),
    ]
    snap_loop = TelemetrySnapshot(
        snapshot_id="snap-loop",
        captured_at=now,
        nodes=nodes,
        edges=edges,
        spans=self_loop_spans,
    )
    bundle_loop = CausalProofBundle(
        incident_id="inc-loop",
        fault_domain=FaultDomain.TRAFFIC_SPIKE,
        root_service_id="orders-service",
        symptom_service_id="orders-service",
        causal_path=["orders-service", "orders-service"],
        cited_span_ids=["sp-root"],
        cited_metric_keys=["cpu_util"],
        summary="self loop test",
        intent=_make_intent(target_id="orders-service"),
    )
    ok_loop, _, reasons_loop = verify_causal_path(bundle_loop, snap_loop)
    assert ok_loop is False
    assert any("causal_self_loop:orders-service" in r for r in reasons_loop)

    # Future span rejection (> now + 2s)
    future_spans = [
        CausalSpan(
            span_id="sp-root",
            service_id="orders-service",
            timestamp=naive_root_ts,
            metric_key="cpu_util",
            metric_value=0.9,
            anomaly_zscore=3.5,
        ),
        CausalSpan(
            span_id="sp-future",
            service_id="orders-db",
            timestamp=future_ts,
            metric_key="db_pool_ratio",
            metric_value=0.95,
            anomaly_zscore=4.0,
        ),
    ]
    snap_future = TelemetrySnapshot(
        snapshot_id="snap-future",
        captured_at=now,
        nodes=nodes,
        edges=edges,
        spans=future_spans,
    )
    bundle_future = CausalProofBundle(
        incident_id="inc-future",
        fault_domain=FaultDomain.DB_POOL_SATURATION,
        root_service_id="orders-service",
        symptom_service_id="orders-db",
        causal_path=["orders-service", "orders-db"],
        cited_span_ids=["sp-root", "sp-future"],
        cited_metric_keys=["cpu_util", "db_pool_ratio"],
        summary="future span test",
        intent=_make_intent(target_id="orders-db"),
    )
    ok_future, _, reasons_future = verify_causal_path(bundle_future, snap_future)
    assert ok_future is False
    assert "causal_future_span_timestamp" in reasons_future

    # Naive vs UTC-aware normalization succeeds when t_root <= t_symptom
    valid_spans = [
        CausalSpan(
            span_id="sp-root",
            service_id="orders-service",
            timestamp=naive_root_ts,
            metric_key="cpu_util",
            metric_value=0.9,
            anomaly_zscore=3.5,
        ),
        CausalSpan(
            span_id="sp-symp",
            service_id="orders-db",
            timestamp=aware_symp_ts,
            metric_key="db_pool_ratio",
            metric_value=0.95,
            anomaly_zscore=4.0,
        ),
    ]
    snap_valid = TelemetrySnapshot(
        snapshot_id="snap-valid",
        captured_at=now,
        nodes=nodes,
        edges=edges,
        spans=valid_spans,
    )
    bundle_valid = CausalProofBundle(
        incident_id="inc-valid",
        fault_domain=FaultDomain.DB_POOL_SATURATION,
        root_service_id="orders-service",
        symptom_service_id="orders-db",
        causal_path=["orders-service", "orders-db"],
        cited_span_ids=["sp-root", "sp-symp"],
        cited_metric_keys=["cpu_util", "db_pool_ratio"],
        summary="naive vs aware test",
        intent=_make_intent(target_id="orders-db"),
    )
    ok_valid, score_valid, reasons_valid = verify_causal_path(bundle_valid, snap_valid)
    assert ok_valid is True
    assert score_valid == 1.0
    assert reasons_valid == []


def test_duplicate_span_id_first_seen_alignment_with_slicer() -> None:
    now = datetime.now(timezone.utc)
    nodes = [_make_node("orders-service"), _make_node("orders-db", node_type="database")]
    edges = [ServiceEdge(source="orders-service", target="orders-db")]

    # First-seen sp-dup is earlier (root); second sp-dup is later (would invert if overwritten)
    first_ts = now - timedelta(seconds=4)
    second_ts = now - timedelta(seconds=1)
    symp_ts = now - timedelta(seconds=2)

    spans = [
        CausalSpan(
            span_id="sp-dup",
            service_id="orders-service",
            timestamp=first_ts,
            metric_key="cpu_util",
            metric_value=0.91,
            anomaly_zscore=4.2,
        ),
        CausalSpan(
            span_id="sp-dup",
            service_id="orders-service",
            timestamp=second_ts,
            metric_key="cpu_util",
            metric_value=0.10,
            anomaly_zscore=0.1,
        ),
        CausalSpan(
            span_id="sp-symp",
            service_id="orders-db",
            timestamp=symp_ts,
            metric_key="db_pool_ratio",
            metric_value=0.92,
            anomaly_zscore=3.8,
        ),
    ]
    snap = TelemetrySnapshot(
        snapshot_id="snap-dup",
        captured_at=now,
        nodes=nodes,
        edges=edges,
        spans=spans,
    )

    sliced = slice_snapshot(snap, max_spans=10)
    sliced_dup = [s for s in sliced.selected_spans if s.span_id == "sp-dup"]
    assert len(sliced_dup) == 1
    assert utc_normalize(sliced_dup[0].timestamp) == utc_normalize(first_ts)

    bundle = CausalProofBundle(
        incident_id="inc-dup",
        fault_domain=FaultDomain.DB_POOL_SATURATION,
        root_service_id="orders-service",
        symptom_service_id="orders-db",
        causal_path=["orders-service", "orders-db"],
        cited_span_ids=["sp-dup", "sp-symp"],
        cited_metric_keys=["cpu_util", "db_pool_ratio"],
        summary="duplicate span_id first-seen alignment",
        intent=_make_intent(target_id="orders-db"),
    )
    ok, score, reasons = verify_causal_path(bundle, snap)
    assert ok is True, f"Expected first-seen sp-dup to succeed, got {reasons}"
    assert score == 1.0


def test_signed_inventory_registry_survives_corrupted_sqlite_rows(tmp_path: Path) -> None:
    db_file = tmp_path / "inv.db"
    reg1 = SignedInventoryRegistry(signing_secret="secret-123", db_path=db_file)
    reg1.register("orders-service", "service", ["a1b2c3d4"], environment="sandbox")

    # Inject corrupted JSON and non-list JSON rows directly into SQLite
    conn = sqlite3.connect(str(db_file))
    conn.execute(
        "INSERT INTO signed_inventory (asset_id, asset_type, allowed_git_shas, environment, signature) "
        "VALUES (?, ?, ?, ?, ?)",
        ("corrupt-json", "service", "{not-valid-json", "sandbox", "deadbeefdeadbeef"),
    )
    conn.execute(
        "INSERT INTO signed_inventory (asset_id, asset_type, allowed_git_shas, environment, signature) "
        "VALUES (?, ?, ?, ?, ?)",
        ("non-list-json", "service", '{"a": 1}', "sandbox", "deadbeefdeadbeef"),
    )
    conn.commit()
    conn.close()

    # Reboot registry from same DB; must not crash and must retain valid entry
    reg2 = SignedInventoryRegistry(signing_secret="secret-123", db_path=db_file)
    entries = reg2.list_entries()
    assert len(entries) == 1
    assert entries[0].asset_id == "orders-service"


# ---------------------------------------------------------------------------
# 4. telemetry/anomaly.py: cycle A -> B -> A, ewma_alpha clamping, NaN resistance
# ---------------------------------------------------------------------------


def test_anomaly_detector_cycle_picks_highest_zscore_and_clamps_alpha_and_nan() -> None:
    det_low = AnomalyDetector(ewma_alpha=-5.0)
    assert det_low.ewma_alpha == pytest.approx(1e-6)
    det_high = AnomalyDetector(ewma_alpha=10.0)
    assert det_high.ewma_alpha == pytest.approx(1.0)
    det_nan = AnomalyDetector(ewma_alpha=float("nan"))
    assert det_nan.ewma_alpha == pytest.approx(0.25)

    # _RollingMetricStats NaN resistance
    stats = _RollingMetricStats(ewma=0.3, mean=0.3, m2=0.01, count=5, min_std=0.05)
    assert stats.zscore(float("nan")) == 0.0
    stats.update(float("nan"), alpha=0.25)
    assert math.isfinite(stats.ewma) and math.isfinite(stats.mean) and math.isfinite(stats.m2)
    assert stats.count == 5

    # Cycle A -> B -> A where both are TRAFFIC_SPIKE; highest z-score must win deterministically
    now = datetime.now(timezone.utc)
    node_a = _make_node("svc-a", cpu_util=0.86, p99_latency_ms=100.0)
    node_b = _make_node("svc-b", cpu_util=0.98, p99_latency_ms=100.0)
    snap = TelemetrySnapshot(
        snapshot_id="snap-cycle",
        captured_at=now,
        nodes=[node_a, node_b],
        edges=[
            ServiceEdge(source="svc-a", target="svc-b"),
            ServiceEdge(source="svc-b", target="svc-a"),
        ],
        spans=[],
    )
    report = det_nan.evaluate(snap)
    assert report.is_healthy is False
    assert len(report.anomalies) == 1
    assert report.anomalies[0].service_id == "svc-b"


# ---------------------------------------------------------------------------
# 5. investigator/agent.py: empty snapshot.nodes and empty snapshot.spans
# ---------------------------------------------------------------------------


def test_investigator_handles_empty_nodes_and_empty_spans() -> None:
    inv = UntrustedGenAIInvestigator(provider="mock")
    now = datetime.now(timezone.utc)

    snap_empty_both = TelemetrySnapshot(
        snapshot_id="snap-empty-both",
        captured_at=now,
        nodes=[],
        edges=[],
        spans=[],
        active_alerts=[],
    )
    bundle_both = inv.investigate(snap_empty_both, incident_id="inc-empty-both")
    assert bundle_both.incident_id == "inc-empty-both"
    assert len(bundle_both.causal_path) >= 1
    assert len(bundle_both.cited_span_ids) >= 1

    snap_empty_spans = TelemetrySnapshot(
        snapshot_id="snap-empty-spans",
        captured_at=now,
        nodes=[_make_node("orders-service", cpu_util=0.95)],
        edges=[],
        spans=[],
        active_alerts=["cpu spike"],
    )
    bundle_spans = inv.investigate(snap_empty_spans, incident_id="inc-empty-spans")
    assert bundle_spans.incident_id == "inc-empty-spans"
    assert bundle_spans.root_service_id == "orders-service"


# ---------------------------------------------------------------------------
# 6. remediation/verifier.py: ds.max_connections == 0 & negative SENTINEL_HOLD_WINDOW_SEC
# ---------------------------------------------------------------------------


def test_verifier_zero_max_connections_and_negative_hold_window(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    now = datetime.now(timezone.utc)
    target = _make_node("orders-service", cpu_util=0.25, mem_util=0.35, p99_latency_ms=30.0, error_rate=0.001)
    # Bypass ServiceNode ge=1 validation via model_construct to simulate malformed/zero max_connections
    zero_db = ServiceNode.model_construct(
        service_id="orders-db",
        node_type="database",
        replicas=1,
        healthy_replicas=1,
        cpu_util=0.2,
        mem_util=0.3,
        p99_latency_ms=10.0,
        error_rate=0.0,
        active_connections=5,
        max_connections=0,
        current_git_sha="pg16-stable",
    )
    snap = TelemetrySnapshot(
        snapshot_id="snap-zero-conn",
        captured_at=now,
        nodes=[target, zero_db],
        edges=[ServiceEdge(source="orders-service", target="orders-db")],
        spans=[],
    )
    intent = _make_intent(target_id="orders-service", action_type=ActionType.RESTART_SERVICE)

    ok, reasons, _, ds_checks = _evaluate_snapshot(intent, snap)
    assert ok is False
    assert ds_checks["orders-db.pool_ratio"] == 1.0
    assert any("downstream_pool_saturated:orders-db" in r for r in reasons)

    # Negative SENTINEL_HOLD_WINDOW_SEC clamped to 0.0
    monkeypatch.setenv("SENTINEL_HOLD_WINDOW_SEC", "-15.0")
    ledger = PoEMLedger(db_path=tmp_path / "hold.db", hmac_secret="hold-sec")
    actuator = SandboxRecoveryActuator(ledger=ledger)
    healthy_snap = TelemetrySnapshot(
        snapshot_id="snap-healthy-hold",
        captured_at=now,
        nodes=[target],
        edges=[],
        spans=[],
    )
    res = verify_recovery_and_guard(
        intent=intent,
        telemetry_source=lambda: healthy_snap,
        actuator=actuator,
        ledger=ledger,
        hold_window_sec=None,
    )
    assert res.passed is True
    assert res.hold_window_sec == 0.0
    assert res.poll_count == 1


# ---------------------------------------------------------------------------
# 7. ledger.py & tvk.py: verify_chain cache, out-of-band tamper, tvk_idempotency, limit cap
# ---------------------------------------------------------------------------


def test_ledger_verify_chain_cache_tamper_and_limit_cap(tmp_path: Path) -> None:
    db_file = tmp_path / "ledger.db"
    ledger = PoEMLedger(db_path=db_file, hmac_secret="ledger-sec")
    for i in range(5):
        ledger.append_step(
            incident_id=f"inc-{i}",
            event_type="verdict_emitted",
            cpb_payload=json.dumps({"idx": i}),
            verdict_status="approved_auto",
        )

    ok1, errs1 = ledger.verify_chain()
    assert ok1 is True and errs1 == []

    # Append 1 more entry; incremental verify_chain() should use cached anchor
    ledger.append_step(
        incident_id="inc-5",
        event_type="verdict_emitted",
        cpb_payload=json.dumps({"idx": 5}),
        verdict_status="approved_auto",
    )
    ok2, errs2 = ledger.verify_chain()
    assert ok2 is True and errs2 == []

    # Out-of-band SQLite tamper on seq=2 via separate connection
    oob_conn = sqlite3.connect(str(db_file))
    oob_conn.execute(
        "UPDATE poem_ledger SET verdict_status = 'tampered' WHERE seq = 2"
    )
    oob_conn.commit()
    oob_conn.close()

    ok3, errs3 = ledger.verify_chain()
    assert ok3 is False
    assert any("seq_2:entry_hmac_tampered" in e for e in errs3)

    # list_entries limit cap <= 1000
    bulk_ledger = PoEMLedger(db_path=":memory:", hmac_secret="ledger-sec")
    for i in range(1005):
        bulk_ledger.append_step(
            incident_id="inc-bulk",
            event_type="step",
            cpb_payload=str(i),
            verdict_status="ok",
        )
    capped = bulk_ledger.list_entries(limit=5000)
    assert len(capped) == 1000


def test_tvk_survives_corrupted_idempotency_row(tmp_path: Path) -> None:
    db_file = tmp_path / "tvk.db"
    ks = build_kernel_state(hmac_secret="tvk-sec", ledger_path=str(db_file))
    ledger = ks.ledger
    tvk = ks.tvk

    now = datetime.now(timezone.utc)
    snap = TelemetrySnapshot(
        snapshot_id="snap-idemp",
        captured_at=now,
        nodes=[_make_node("orders-service")],
        edges=[],
        spans=[
            CausalSpan(
                span_id="sp-1",
                service_id="orders-service",
                timestamp=now - timedelta(seconds=1),
                metric_key="cpu_util",
                metric_value=0.35,
                anomaly_zscore=3.0,
            )
        ],
    )
    bundle = CausalProofBundle(
        incident_id="inc-idemp",
        fault_domain=FaultDomain.TRAFFIC_SPIKE,
        root_service_id="orders-service",
        symptom_service_id="orders-service",
        causal_path=["orders-service"],
        cited_span_ids=["sp-1"],
        cited_metric_keys=["cpu_util"],
        summary="idempotency corruption resilience",
        intent=_make_intent(target_id="orders-service"),
    )
    req_hash = (
        __import__("hashlib")
        .sha256((bundle.model_dump_json() + "|" + snap.model_dump_json()).encode("utf-8"))
        .hexdigest()
    )
    ledger.put_idempotency("corrupt-key-1", req_hash, "{not-valid-verdict-json")

    verdict = tvk.verify(bundle, snap, idempotency_key="corrupt-key-1", now_ts=now)
    assert verdict.status == VerdictStatus.APPROVED_AUTO


# ---------------------------------------------------------------------------
# 8. wiring.py: concurrent reset_demo() vs approve_hitl() _reset_epoch guard
# ---------------------------------------------------------------------------


def test_wiring_concurrent_reset_demo_prevents_stale_hitl_resurrection(tmp_path: Path) -> None:
    ks = build_kernel_state(hmac_secret=DEFAULT_HMAC_SECRET, ledger_path=str(tmp_path / "cp.db"))
    cp = wire_control_plane(FastAPI(), ks, hmac_secret=DEFAULT_HMAC_SECRET)
    res = cp.trigger_scenario(DemoTriggerRequest(scenario="bad_deploy_sha", fast_hold=True))
    verdict_id = res["verdict"]["verdict_id"]
    assert res["verdict"]["status"] == "awaiting_hitl"

    entered_fetch = threading.Event()
    allow_fetch_return = threading.Event()
    orig_fetch = cp.telemetry.fetch_snapshot

    def slow_fetch() -> TelemetrySnapshot:
        entered_fetch.set()
        allow_fetch_return.wait(timeout=5.0)
        return orig_fetch()

    cp.telemetry.fetch_snapshot = slow_fetch  # type: ignore[method-assign]

    hitl_outcome: list[object] = []

    def run_hitl() -> None:
        try:
            hitl_outcome.append(
                cp.approve_hitl(
                    verdict_id,
                    HitlApproveRequest(
                        operator="alice",
                        hitl_token=sign_hitl_approval(verdict_id, cp.hmac_secret, "alice"),
                        fast_hold=True,
                    ),
                )
            )
        except Exception as exc:
            hitl_outcome.append(exc)

    t = threading.Thread(target=run_hitl)
    t.start()
    assert entered_fetch.wait(timeout=5.0)

    # Restore fetch_snapshot for reset_demo, then reset while HITL is mid-flight
    cp.telemetry.fetch_snapshot = orig_fetch  # type: ignore[method-assign]
    reset_res = cp.reset_demo()
    assert reset_res["status"] == "reset_ok"

    allow_fetch_return.set()
    t.join(timeout=5.0)

    assert len(hitl_outcome) == 1
    assert isinstance(hitl_outcome[0], HTTPException)
    assert hitl_outcome[0].status_code == 409
    assert cp.list_incidents() == []
