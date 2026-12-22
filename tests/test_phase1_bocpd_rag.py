"""Tests for Phase 1 detection & investigation modules: BOCPD, Hybrid RAG, Schema Guard."""

from __future__ import annotations

import json
import math
import random

import pytest

from sentinel_pcc.investigator.precedent_rag import (
    HybridPrecedentRetriever,
    IncidentPrecedent,
)
from sentinel_pcc.investigator.schema_guard import (
    build_bundle_json_schema,
    validate_constrained_bundle,
)
from sentinel_pcc.telemetry.bocpd import BOCPDDetector, ChangepointResult


# ---------------------------------------------------------------------------
# BOCPD tests
# ---------------------------------------------------------------------------


def test_bocpd_steady_state_no_false_alarm() -> None:
    rng = random.Random(42)
    detector = BOCPDDetector(hazard_rate=0.02, threshold=0.5, alpha0=1.0, beta0=1.0)
    results: list[ChangepointResult] = []
    for _ in range(40):
        obs = 10.0 + rng.gauss(0.0, 0.3)
        results.append(detector.update("orders-service.cpu", obs))

    # After burn-in, steady state should not trigger changepoints.
    post_burn_in = results[5:]
    assert all(not r.is_changepoint for r in post_burn_in)
    assert all(0.0 <= r.changepoint_prob <= 1.0 for r in results)
    assert results[-1].map_run_length > 10


def test_bocpd_step_change_spike_detected_within_two_ticks() -> None:
    rng = random.Random(7)
    detector = BOCPDDetector(hazard_rate=0.05, threshold=0.5, kappa0=0.05, alpha0=1.0, beta0=1.0)
    for _ in range(25):
        detector.update("latency", 20.0 + rng.gauss(0.0, 0.4))

    r1 = detector.update("latency", 45.0)
    r2 = detector.update("latency", 46.0)
    assert r1.is_changepoint or r2.is_changepoint
    peak = r1 if r1.changepoint_prob >= r2.changepoint_prob else r2
    assert peak.changepoint_prob >= 0.5
    assert peak.z_shift > 5.0
    assert peak.map_run_length <= 2


def test_bocpd_traffic_cliff_detected_and_reset() -> None:
    detector = BOCPDDetector(hazard_rate=0.05, threshold=0.5)
    for i in range(20):
        detector.update("rps", 100.0 + (0.2 if i % 2 == 0 else -0.2))

    cliff = detector.update("rps", 20.0)
    assert cliff.is_changepoint
    assert cliff.z_shift < -5.0

    # Reset clears state so subsequent observation starts a fresh run with no shift.
    detector.reset("rps")
    fresh = detector.update("rps", 20.0)
    assert fresh.map_run_length == 1
    assert fresh.changepoint_prob == pytest.approx(0.05)
    assert not fresh.is_changepoint
    assert fresh.z_shift == 0.0


def test_bocpd_non_finite_and_invalid_params() -> None:
    detector = BOCPDDetector()
    res = detector.update("m", float("nan"))
    assert not res.is_changepoint
    assert res.changepoint_prob == 0.0

    with pytest.raises(ValueError):
        BOCPDDetector(hazard_rate=1.0)
    with pytest.raises(ValueError):
        BOCPDDetector(kappa0=0.0)


# ---------------------------------------------------------------------------
# Hybrid Precedent RAG tests
# ---------------------------------------------------------------------------


def _sample_precedents() -> list[IncidentPrecedent]:
    return [
        IncidentPrecedent(
            incident_id="inc-db-ok",
            fault_domain="db_pool_saturation",
            target_id="orders-db",
            eop_id="EOP-DB-01",
            action_type="throttle_pool",
            summary="Connection pool exhausted on orders-db causing checkout timeouts and p99 spike.",
            execution_status="completed",
            recovered_ok=True,
        ),
        IncidentPrecedent(
            incident_id="inc-db-failed",
            fault_domain="db_pool_saturation",
            target_id="orders-db",
            eop_id="EOP-DB-02",
            action_type="restart_service",
            summary="Connection pool exhausted on orders-db causing checkout timeouts and p99 spike.",
            execution_status="rolled_back",
            recovered_ok=False,
        ),
        IncidentPrecedent(
            incident_id="inc-oom",
            fault_domain="oom_leak",
            target_id="api-gateway",
            eop_id="EOP-OOM-01",
            action_type="restart_service",
            summary="Gradual memory leak triggered OOMKill restarts on api-gateway pods.",
            execution_status="completed",
            recovered_ok=True,
        ),
    ]


def test_hybrid_rag_ranks_matching_domain_terms_and_recovered_first() -> None:
    retriever = HybridPrecedentRetriever(_sample_precedents())
    hits = retriever.retrieve(
        "orders-db connection pool saturation checkout timeout",
        fault_domain="db_pool_saturation",
        target_id="orders-db",
        top_k=3,
    )
    assert len(hits) == 3
    assert hits[0].precedent.incident_id == "inc-db-ok"
    assert hits[1].precedent.incident_id == "inc-db-failed"
    assert hits[0].score > hits[1].score > hits[2].score
    assert "connection" in hits[0].matched_terms
    assert "pool" in hits[0].matched_terms
    assert hits[0].metadata_boost > hits[2].metadata_boost


def test_hybrid_rag_char_ngrams_handle_minor_typos() -> None:
    retriever = HybridPrecedentRetriever(_sample_precedents())
    hits = retriever.retrieve("conection poool exhasted on ordrs-db", top_k=2)
    assert hits[0].precedent.fault_domain == "db_pool_saturation"
    assert hits[0].ngram_cosine > 0.0


def test_hybrid_rag_empty_and_zero_topk() -> None:
    retriever = HybridPrecedentRetriever()
    assert retriever.retrieve("anything") == []
    retriever.add(_sample_precedents()[0])
    assert retriever.retrieve("pool", top_k=0) == []


# ---------------------------------------------------------------------------
# Constrained Decoding Schema Guard tests
# ---------------------------------------------------------------------------


def _valid_bundle() -> dict:
    return {
        "incident_id": "inc-101",
        "fault_domain": "db_pool_saturation",
        "root_service_id": "orders-db",
        "symptom_service_id": "api-gateway",
        "causal_path": ["orders-db", "orders-service", "api-gateway"],
        "cited_span_ids": ["span-1", "span-2"],
        "cited_metric_keys": ["db_pool_ratio", "p99_latency_ms"],
        "summary": "orders-db pool saturated driving upstream timeouts.",
        "intent": {
            "target_id": "orders-db",
            "eop_id": "EOP-DB-01",
            "action_type": "throttle_pool",
            "target_git_sha": None,
            "replica_delta": 0,
            "shed_pct": 0.1,
            "estimated_load_shift_pct": 0.2,
            "pre_signed_rollback_token": "tok-rollback-123",
        },
    }


def test_schema_builder_emits_strict_enum_locked_schema() -> None:
    schema = build_bundle_json_schema(
        allowed_eops=["EOP-DB-01", "EOP-OOM-01"],
        allowed_services=["api-gateway", "orders-service", "orders-db"],
        allowed_span_ids=["span-1", "span-2"],
    )
    assert schema["type"] == "object"
    assert schema["additionalProperties"] is False
    assert schema["properties"]["root_service_id"]["enum"] == [
        "api-gateway",
        "orders-db",
        "orders-service",
    ]
    assert schema["properties"]["cited_span_ids"]["items"]["enum"] == ["span-1", "span-2"]
    assert schema["properties"]["intent"]["additionalProperties"] is False
    assert schema["properties"]["intent"]["properties"]["eop_id"]["enum"] == [
        "EOP-DB-01",
        "EOP-OOM-01",
    ]
    assert set(schema["required"]) == set(schema["properties"].keys())
    assert set(schema["properties"]["intent"]["required"]) == set(
        schema["properties"]["intent"]["properties"].keys()
    )


def test_schema_validator_accepts_valid_and_rejects_malformed() -> None:
    eops = ["EOP-DB-01"]
    services = ["api-gateway", "orders-service", "orders-db"]
    spans = ["span-1", "span-2"]

    ok = validate_constrained_bundle(_valid_bundle(), eops, services, spans)
    assert ok.valid
    assert ok.violations == []

    # Valid JSON string also accepted.
    ok_str = validate_constrained_bundle(json.dumps(_valid_bundle()), eops, services, spans)
    assert ok_str.valid

    # Invalid JSON string rejected deterministically.
    bad_json = validate_constrained_bundle("{not-json", eops, services, spans)
    assert not bad_json.valid
    assert any(v.startswith("invalid_json:") for v in bad_json.violations)

    # Multiple violations reported deterministically and sorted.
    bad = _valid_bundle()
    bad["extra_field"] = "nope"
    bad["root_service_id"] = "evil-service"
    bad["cited_span_ids"] = ["hallucinated-span"]
    bad["intent"]["eop_id"] = "EOP-FAKE"
    bad["intent"]["replica_delta"] = 99
    bad["intent"]["shed_pct"] = 0.9
    bad["intent"]["pre_signed_rollback_token"] = "short"

    res = validate_constrained_bundle(bad, eops, services, spans)
    assert not res.valid
    assert res.violations == sorted(res.violations)
    assert any("unexpected_property: extra_field" in v for v in res.violations)
    assert any("root_service_id" in v for v in res.violations)
    assert any("cited_span_ids[0]" in v for v in res.violations)
    assert any("intent.eop_id" in v for v in res.violations)
    assert any("intent.replica_delta" in v for v in res.violations)
    assert any("intent.shed_pct" in v for v in res.violations)
    assert any("intent.pre_signed_rollback_token" in v for v in res.violations)


def test_schema_builder_rejects_empty_allowlist() -> None:
    with pytest.raises(ValueError):
        build_bundle_json_schema([], ["svc"], ["span-1"])
    with pytest.raises(ValueError):
        build_bundle_json_schema(["eop"], [], ["span-1"])
    with pytest.raises(ValueError):
        build_bundle_json_schema(["eop"], ["svc"], [])
