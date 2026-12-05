"""EXP-02: Outage-Storm COGS Monte Carlo, Erlang Latch Precision & EU DORA Art. 17/19 Audit."""

from __future__ import annotations

import json
import random
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from sentinel_pcc.app import build_kernel_state
from sentinel_pcc.contracts import (
    ActionType,
    CausalSpan,
    FaultDomain,
    ServiceEdge,
    ServiceNode,
    TelemetrySnapshot,
    VerdictStatus,
)
from sentinel_pcc.investigator import (
    UntrustedGenAIInvestigator,
    generate_postmortem,
    render_postmortem_markdown,
)
from sentinel_pcc.latch import ErlangRecurrenceLatch
from sentinel_pcc.remediation import (
    DoraComplianceHook,
    SandboxRecoveryActuator,
    sign_hitl_approval,
    verify_recovery_and_guard,
)
from sentinel_pcc.telemetry import AnomalyDetector, SandboxTelemetrySource, detect_anomalies

# Rate cards in USD per 1M tokens: (cached_input_per_1m, uncached_input_per_1m, output_per_1m)
RATE_CARDS: dict[str, tuple[float, float, float]] = {
    "dossier_blended": (0.20, 2.00, 10.00),
    "gpt_4o_mini": (0.075, 0.15, 0.60),
    "gemini_2_5_flash": (0.075, 0.30, 2.50),
    "claude_3_5_sonnet": (0.30, 3.00, 15.00),
}

# Deterministic token budget per run (INNOVATION_DOSSIER.md §12)
PASS1_CACHED_TOKENS = 6_000
PASS1_UNCACHED_TOKENS = 12_000
PASS1_OUTPUT_TOKENS = 1_500

RETRY_CACHED_TOKENS = 6_000
RETRY_UNCACHED_TOKENS = 8_200
RETRY_OUTPUT_TOKENS = 500
TVK_COMPUTE_COST_USD = 0.0050


@dataclass(frozen=True)
class SimulatedEvent:
    """One chronological raw telemetry/alert event in the 10,000-event stream."""

    event_id: int
    timestamp: datetime
    is_storm: bool
    kind: str  # healthy | single_fault | transient_burst | oom_loop
    burst_id: str | None
    snapshot: TelemetrySnapshot


def _token_cost_usd(
    cached_tokens: int,
    uncached_tokens: int,
    output_tokens: int,
    rate_card: tuple[float, float, float],
) -> float:
    r_cached, r_uncached, r_out = rate_card
    return (
        (cached_tokens / 1_000_000.0) * r_cached
        + (uncached_tokens / 1_000_000.0) * r_uncached
        + (output_tokens / 1_000_000.0) * r_out
    )


def _run_cost_usd(retries: int, rate_card: tuple[float, float, float]) -> float:
    bounded_retries = max(0, min(2, retries))
    llm_cost = _token_cost_usd(
        PASS1_CACHED_TOKENS + bounded_retries * RETRY_CACHED_TOKENS,
        PASS1_UNCACHED_TOKENS + bounded_retries * RETRY_UNCACHED_TOKENS,
        PASS1_OUTPUT_TOKENS + bounded_retries * RETRY_OUTPUT_TOKENS,
        rate_card,
    )
    return llm_cost + TVK_COMPUTE_COST_USD


def _make_event_snapshot(
    *,
    event_id: int,
    ts: datetime,
    kind: str,
    domain: FaultDomain | None,
    orders_sha: str,
    rng: random.Random,
    is_storm: bool,
) -> TelemetrySnapshot:
    edges = [
        ServiceEdge(source="api-gateway", target="orders-service"),
        ServiceEdge(source="orders-service", target="orders-db"),
        ServiceEdge(source="orders-service", target="session-cache"),
    ]

    if kind == "healthy":
        # Benign baseline jitter well within healthy bounds.
        nodes = [
            ServiceNode(
                service_id="api-gateway",
                node_type="gateway",
                replicas=3,
                healthy_replicas=3,
                cpu_util=round(0.28 + rng.uniform(-0.04, 0.04), 3),
                mem_util=round(0.35 + rng.uniform(-0.04, 0.04), 3),
                p99_latency_ms=round(45.0 + rng.uniform(-10.0, 15.0), 1),
                error_rate=round(max(0.0, 0.002 + rng.uniform(-0.001, 0.003)), 4),
                active_connections=25,
                max_connections=500,
                current_git_sha="a1b2c3d4",
            ),
            ServiceNode(
                service_id="orders-service",
                node_type="service",
                replicas=3,
                healthy_replicas=3,
                cpu_util=round(0.32 + rng.uniform(-0.04, 0.04), 3),
                mem_util=round(0.45 + rng.uniform(-0.04, 0.04), 3),
                p99_latency_ms=round(80.0 + rng.uniform(-12.0, 18.0), 1),
                error_rate=round(max(0.0, 0.005 + rng.uniform(-0.002, 0.003)), 4),
                active_connections=35,
                max_connections=200,
                current_git_sha=orders_sha,
            ),
            ServiceNode(
                service_id="orders-db",
                node_type="database",
                replicas=1,
                healthy_replicas=1,
                cpu_util=round(0.30 + rng.uniform(-0.03, 0.04), 3),
                mem_util=0.45,
                p99_latency_ms=18.0,
                error_rate=0.0,
                active_connections=28,
                max_connections=100,
                current_git_sha="pg16-stable",
            ),
            ServiceNode(
                service_id="session-cache",
                node_type="cache",
                replicas=1,
                healthy_replicas=1,
                cpu_util=0.20,
                mem_util=0.30,
                p99_latency_ms=4.0,
                error_rate=0.0,
                active_connections=18,
                max_connections=200,
                current_git_sha="redis7-stable",
            ),
        ]
        spans = [
            CausalSpan(
                span_id=f"sp-h-{event_id}",
                service_id="orders-service",
                timestamp=ts - timedelta(seconds=2),
                metric_key="orders.p99_ms",
                metric_value=82.0,
                anomaly_zscore=0.3,
            )
        ]
        return TelemetrySnapshot(
            snapshot_id=f"snap-{event_id}",
            captured_at=ts,
            nodes=nodes,
            edges=edges,
            spans=spans,
            active_alerts=[],
        )

    # Fault snapshot (OOM loop, transient burst, or single/storm incident).
    gw_p99 = 320.0
    gw_err = 0.045
    ord_cpu, ord_mem, ord_p99, ord_err = 0.45, 0.55, 290.0, 0.04
    db_conns, db_p99, db_err = 34, 22.0, 0.0
    root_svc = "orders-service"
    root_metric = "orders.mem_util"
    root_val = 0.90
    alerts = [f"raw_alert_primary:{event_id}"]

    if domain == FaultDomain.OOM_LEAK:
        ord_mem = 0.90
        ord_p99 = 340.0
        ord_err = 0.05
        root_metric = "orders.mem_util"
        root_val = ord_mem
        alerts = [
            f"oom_orders_service:mem={ord_mem}",
            "api_gateway_5xx_symptom",
            "orders_pod_rss_high",
        ]
    elif domain == FaultDomain.DB_POOL_SATURATION:
        db_conns = 80
        db_p99 = 410.0
        db_err = 0.04
        ord_p99 = 490.0
        ord_err = 0.06
        gw_p99 = 520.0
        root_svc = "orders-db"
        root_metric = "db.active_connections"
        root_val = float(db_conns)
        alerts = [
            f"db_pool_saturation:{db_conns}/100",
            "orders_db_wait_queue",
            "api_gateway_timeout",
        ]
    elif domain == FaultDomain.BAD_DEPLOY_SHA:
        ord_p99 = 640.0
        ord_err = 0.08
        gw_p99 = 680.0
        root_metric = "orders.p99_ms"
        root_val = ord_p99
        alerts = [
            f"bad_deploy_sha:{orders_sha}",
            "orders_n_plus_1_regression",
            "api_gateway_error_spike",
        ]
    else:  # TRAFFIC_SPIKE
        ord_cpu = 0.88
        ord_p99 = 380.0
        ord_err = 0.04
        gw_p99 = 340.0
        root_metric = "orders.cpu_util"
        root_val = ord_cpu
        alerts = [
            "traffic_spike_orders_cpu_high",
            "api_gateway_latency_surge",
        ]

    if is_storm:
        # 10x correlated storms include flooded raw downstream/duplicate alerts.
        alerts.extend([f"storm_flood_alert_{i}" for i in range(8)])

    nodes = [
        ServiceNode(
            service_id="api-gateway",
            node_type="gateway",
            replicas=3,
            healthy_replicas=3,
            cpu_util=0.74 if domain == FaultDomain.TRAFFIC_SPIKE else 0.48,
            mem_util=0.45,
            p99_latency_ms=gw_p99,
            error_rate=gw_err,
            active_connections=40,
            max_connections=500,
            current_git_sha="a1b2c3d4",
        ),
        ServiceNode(
            service_id="orders-service",
            node_type="service",
            replicas=3,
            healthy_replicas=3,
            cpu_util=ord_cpu,
            mem_util=ord_mem,
            p99_latency_ms=ord_p99,
            error_rate=ord_err,
            active_connections=45,
            max_connections=200,
            current_git_sha=orders_sha,
        ),
        ServiceNode(
            service_id="orders-db",
            node_type="database",
            replicas=1,
            healthy_replicas=1,
            cpu_util=0.78 if domain == FaultDomain.DB_POOL_SATURATION else 0.35,
            mem_util=0.50,
            p99_latency_ms=db_p99,
            error_rate=db_err,
            active_connections=db_conns,
            max_connections=100,
            current_git_sha="pg16-stable",
        ),
        ServiceNode(
            service_id="session-cache",
            node_type="cache",
            replicas=1,
            healthy_replicas=1,
            cpu_util=0.22,
            mem_util=0.35,
            p99_latency_ms=5.0,
            error_rate=0.0,
            active_connections=20,
            max_connections=200,
            current_git_sha="redis7-stable",
        ),
    ]
    spans = [
        CausalSpan(
            span_id=f"sp-root-{event_id}",
            service_id=root_svc,
            timestamp=ts - timedelta(seconds=4),
            metric_key=root_metric,
            metric_value=root_val,
            anomaly_zscore=4.8,
        ),
        CausalSpan(
            span_id=f"sp-symp-{event_id}",
            parent_span_id=f"sp-root-{event_id}",
            service_id="api-gateway",
            timestamp=ts - timedelta(seconds=1),
            metric_key="gateway.p99_ms",
            metric_value=gw_p99,
            anomaly_zscore=3.5,
        ),
    ]
    return TelemetrySnapshot(
        snapshot_id=f"snap-{event_id}",
        captured_at=ts,
        nodes=nodes,
        edges=edges,
        spans=spans,
        active_alerts=alerts,
    )


def _generate_10k_event_stream(seed: int = 202604) -> list[SimulatedEvent]:
    """Generate exactly 10,000 raw alert/telemetry events across 100 normal days + 5 10x storms."""
    rng = random.Random(seed)
    base_ts = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    events: list[SimulatedEvent] = []
    ev_id = 0

    # Storm days placed across the 100-day horizon.
    storm_days = {12, 28, 51, 74, 91}

    # Build 6,500 normal-day events (65 events/day * 100 days).
    for day in range(100):
        day_start = base_ts + timedelta(days=day)
        # 52 healthy baseline checks/day
        for i in range(52):
            ev_id += 1
            ts = day_start + timedelta(minutes=i * 25, seconds=rng.randint(0, 30))
            snap = _make_event_snapshot(
                event_id=ev_id,
                ts=ts,
                kind="healthy",
                domain=None,
                orders_sha="a1b2c3d4",
                rng=rng,
                is_storm=False,
            )
            events.append(SimulatedEvent(ev_id, ts, False, "healthy", None, snap))

        # On every 15th day (6 episodes, days 10,25,40,55,70,85 -> 6*13=78 + remainder):
        # inject OOM repeat loops on unchanged git SHA to exercise Erlang MaxR/MaxT latch.
        if day in (10, 25, 40, 55, 70, 85):
            loop_sha = f"a1b2c{day:02d}"
            for rep in range(13):
                ev_id += 1
                ts = day_start + timedelta(hours=14, seconds=rep * 20)
                snap = _make_event_snapshot(
                    event_id=ev_id,
                    ts=ts,
                    kind="oom_loop",
                    domain=FaultDomain.OOM_LEAK,
                    orders_sha=loop_sha,
                    rng=rng,
                    is_storm=False,
                )
                events.append(SimulatedEvent(ev_id, ts, False, "oom_loop", f"oom-day-{day}", snap))
            continue

        # On 40 normal days, schedule legitimate non-looping transient bursts (1-2 hits in MaxT,
        # or 3 hits spaced >300s apart, or distinct deploy SHAs).
        if day < 40:
            burst_id = f"burst-legit-{day:02d}"
            burst_sha = f"rel{day:05d}"
            # 2 rapid hits inside 300s (never reaches MaxR=3) + 1 hit 350s later (window pruned)
            # plus 2 isolated fault episodes + 4 healthy polls (13 events total).
            offsets = [0, 90, 460]
            for off in offsets:
                ev_id += 1
                ts = day_start + timedelta(hours=9, seconds=off)
                snap = _make_event_snapshot(
                    event_id=ev_id,
                    ts=ts,
                    kind="transient_burst",
                    domain=FaultDomain.TRAFFIC_SPIKE if day % 2 == 0 else FaultDomain.OOM_LEAK,
                    orders_sha=burst_sha,
                    rng=rng,
                    is_storm=False,
                )
                events.append(SimulatedEvent(ev_id, ts, False, "transient_burst", burst_id, snap))
            # 2 additional distinct single-incident fault episodes spaced 3h apart
            for sub in range(2):
                ev_id += 1
                ts = day_start + timedelta(hours=12 + sub * 3)
                dom = (FaultDomain.TRAFFIC_SPIKE, FaultDomain.DB_POOL_SATURATION)[sub % 2]
                snap = _make_event_snapshot(
                    event_id=ev_id,
                    ts=ts,
                    kind="single_fault",
                    domain=dom,
                    orders_sha="a1b2c3d4",
                    rng=rng,
                    is_storm=False,
                )
                events.append(SimulatedEvent(ev_id, ts, False, "single_fault", f"d-{day}-s-{sub}", snap))
            for k in range(8):
                ev_id += 1
                ts = day_start + timedelta(hours=18, minutes=k * 10)
                snap = _make_event_snapshot(
                    event_id=ev_id,
                    ts=ts,
                    kind="healthy",
                    domain=None,
                    orders_sha="a1b2c3d4",
                    rng=rng,
                    is_storm=False,
                )
                events.append(SimulatedEvent(ev_id, ts, False, "healthy", None, snap))
            continue

        # Remaining 54 normal days: 3 isolated incident episodes/day (spaced 2h apart) + healthy filler.
        domains = (
            FaultDomain.OOM_LEAK,
            FaultDomain.BAD_DEPLOY_SHA,
            FaultDomain.DB_POOL_SATURATION,
            FaultDomain.TRAFFIC_SPIKE,
        )
        for sub in range(3):
            dom = domains[(day + sub) % len(domains)]
            sha = "bad99999" if dom == FaultDomain.BAD_DEPLOY_SHA else "a1b2c3d4"
            for k in range(2):
                ev_id += 1
                ts = day_start + timedelta(hours=10 + sub * 3, seconds=k * 15)
                snap = _make_event_snapshot(
                    event_id=ev_id,
                    ts=ts,
                    kind="single_fault",
                    domain=dom,
                    orders_sha=sha,
                    rng=rng,
                    is_storm=False,
                )
                events.append(SimulatedEvent(ev_id, ts, False, "single_fault", f"single-{day}-{sub}", snap))
        for k in range(7):
            ev_id += 1
            ts = day_start + timedelta(hours=20, minutes=k * 8)
            snap = _make_event_snapshot(
                event_id=ev_id,
                ts=ts,
                kind="healthy",
                domain=None,
                orders_sha="a1b2c3d4",
                rng=rng,
                is_storm=False,
            )
            events.append(SimulatedEvent(ev_id, ts, False, "healthy", None, snap))

    # Build 5 10x correlated storms (700 events/storm * 5 = 3,500 events). Total = 10,000 events!
    for s_idx, storm_day in enumerate(sorted(storm_days), 1):
        storm_start = base_ts + timedelta(days=storm_day, hours=20)
        # Per storm: 100 repeat OOM loop triggers on unchanged SHA + 600 correlated multi-domain storm alerts
        storm_oom_sha = f"stormoom{s_idx}"
        for k in range(100):
            ev_id += 1
            ts = storm_start + timedelta(seconds=k * 2)
            snap = _make_event_snapshot(
                event_id=ev_id,
                ts=ts,
                kind="oom_loop",
                domain=FaultDomain.OOM_LEAK,
                orders_sha=storm_oom_sha,
                rng=rng,
                is_storm=True,
            )
            events.append(SimulatedEvent(ev_id, ts, True, "oom_loop", f"storm-oom-{s_idx}", snap))

        storm_domains = (
            FaultDomain.DB_POOL_SATURATION,
            FaultDomain.TRAFFIC_SPIKE,
            FaultDomain.BAD_DEPLOY_SHA,
        )
        for k in range(600):
            ev_id += 1
            wave = k // 60  # 10 waves of 60 correlated alerts spaced 180s apart
            dom = storm_domains[wave % len(storm_domains)]
            sha = f"badstorm{s_idx}" if dom == FaultDomain.BAD_DEPLOY_SHA else f"relstorm{s_idx}"
            ts = storm_start + timedelta(minutes=10, seconds=wave * 180 + (k % 60))
            snap = _make_event_snapshot(
                event_id=ev_id,
                ts=ts,
                kind="single_fault",
                domain=dom,
                orders_sha=sha,
                rng=rng,
                is_storm=True,
            )
            events.append(
                SimulatedEvent(
                    ev_id,
                    ts,
                    True,
                    "single_fault",
                    f"storm-{s_idx}-wave-{wave}-{dom.value}",
                    snap,
                )
            )

    events.sort(key=lambda e: (e.timestamp, e.event_id))
    assert len(events) == 10_000, f"Expected 10,000 raw events, got {len(events)}"
    return events


def _audit_dora_completeness() -> dict[str, Any]:
    """Audit real DoraComplianceHook & generate_postmortem for 100% EU DORA Art. 17 & Art. 19 coverage."""
    ks = build_kernel_state()
    dora_hook = DoraComplianceHook()
    ks.registry.register_eval_hook(dora_hook)
    src = SandboxTelemetrySource(mode="memory")
    act = SandboxRecoveryActuator(
        mode="memory",
        ledger=ks.ledger,
        inventory=ks.inventory,
        registry=ks.registry,
    )
    inv = UntrustedGenAIInvestigator(provider="mock")

    required_dora_report_checks = [
        ("framework", lambda r: "2022/2554" in r.get("framework", "") and "2024/1774" in r.get("framework", "")),
        ("ledger_entry_hmac", lambda r: bool(r.get("ledger_entry_hmac"))),
        ("sod.functional_independence_enforced", lambda r: r["segregation_of_duties"]["functional_independence_enforced"] is True),
        ("sod.requestor.has_actuation_credentials", lambda r: r["segregation_of_duties"]["requestor"]["has_actuation_credentials"] is False),
        ("sod.verifier.deterministic_zero_llm", lambda r: r["segregation_of_duties"]["verifier"]["deterministic_zero_llm"] is True),
        ("sod.actuator.pre_certified_eop_id", lambda r: bool(r["segregation_of_duties"]["actuator"]["pre_certified_eop_id"])),
        ("sod.actuator.pre_signed_rollback_token", lambda r: bool(r["segregation_of_duties"]["actuator"]["pre_signed_rollback_token"])),
        ("art19.classification_4h.deadline_hours", lambda r: r["dora_art19"]["classification_4h"]["deadline_hours"] == 4),
        ("art19.classification_4h.due_at", lambda r: bool(r["dora_art19"]["classification_4h"]["due_at"])),
        ("art19.classification_4h.severity", lambda r: bool(r["dora_art19"]["classification_4h"]["severity"])),
        ("art19.classification_4h.major_incident_criteria_evaluated", lambda r: r["dora_art19"]["classification_4h"]["major_incident_criteria_evaluated"] is True),
        ("art19.initial_24h.deadline_hours", lambda r: r["dora_art19"]["initial_24h"]["deadline_hours"] == 24),
        ("art19.initial_24h.proof_card_3line", lambda r: len(r["dora_art19"]["initial_24h"]["proof_card_3line"]) == 3),
        ("art19.intermediate_72h.deadline_hours", lambda r: r["dora_art19"]["intermediate_72h"]["deadline_hours"] == 72),
        ("art19.intermediate_72h.n1_capacity_result", lambda r: isinstance(r["dora_art19"]["intermediate_72h"]["n1_capacity_result"], dict)),
        ("art19.intermediate_72h.latch_status", lambda r: isinstance(r["dora_art19"]["intermediate_72h"]["latch_status"], dict)),
        ("art19.final_1m.deadline_days", lambda r: r["dora_art19"]["final_1m"]["deadline_days"] == 30),
        ("art19.final_1m.cited_span_ids", lambda r: len(r["dora_art19"]["final_1m"]["cited_span_ids"]) >= 1),
    ]
    required_postmortem_checks = [
        ("pm.dora_art19.classification_4h", lambda p: p["dora_art19"]["classification_4h"]["window"] == "4h"),
        ("pm.dora_art19.initial_notification_24h", lambda p: p["dora_art19"]["initial_notification_24h"]["window"] == "24h"),
        ("pm.dora_art19.intermediate_report_72h", lambda p: p["dora_art19"]["intermediate_report_72h"]["window"] == "72h"),
        ("pm.dora_art19.final_rca_1m", lambda p: p["dora_art19"]["final_rca_1m"]["window"] == "1m"),
        ("pm.segregation_of_duties.art_17", lambda p: p["segregation_of_duties"]["rts_2024_1774_art_17_compliant"] is True),
        ("pm.poem_timeline", lambda p: len(p["poem_timeline"]) >= 1),
    ]

    scenarios = ["oom_leak", "bad_deploy_sha", "db_pool_saturation", "traffic_spike"]
    total_checks = 0
    passed_checks = 0
    missing_fields: list[str] = []
    recovery_verified_count = 0

    for sc in scenarios:
        src.reset()
        src.set_state(scenario=sc)
        snap = src.fetch_snapshot()
        inc_id = f"dora-audit-{sc}"
        bundle, verdict = inv.investigate_with_tvk_feedback(snap, inc_id, ks.tvk)

        if verdict.status == VerdictStatus.AWAITING_HITL:
            tok = sign_hitl_approval(verdict.verdict_id, operator="dora-auditor")
            ok_exec, _ = act.execute(bundle.intent, verdict=verdict, hitl_token=tok, incident_id=inc_id)
        else:
            ok_exec, _ = act.execute(bundle.intent, verdict=verdict, incident_id=inc_id)

        if ok_exec:
            # Reflect successful execution in telemetry source for hold-window check.
            src.apply_action(bundle.intent)
            hold_res = verify_recovery_and_guard(
                intent=bundle.intent,
                telemetry_source=src,
                actuator=act,
                ledger=ks.ledger,
                eop=ks.registry.get_eop(bundle.intent.eop_id),
                fault_domain=bundle.fault_domain,
                incident_id=inc_id,
                hold_window_sec=0.02,
                poll_interval_sec=0.005,
                baseline_snapshot=snap,
            )
            dora_hook.record_recovery_outcome(inc_id, hold_res)

        report = dora_hook.get_report(inc_id)
        assert report is not None, f"DoraComplianceHook missing report for {inc_id}"

        for field_name, pred in required_dora_report_checks:
            total_checks += 1
            if pred(report):
                passed_checks += 1
            else:
                missing_fields.append(f"{inc_id}:{field_name}")

        total_checks += 1
        if report["dora_art19"]["final_1m"]["recovery_verification"] is not None:
            passed_checks += 1
            recovery_verified_count += 1
        else:
            missing_fields.append(f"{inc_id}:art19.final_1m.recovery_verification")

        ledger_entries = ks.ledger.list_entries(incident_id=inc_id)
        pm = generate_postmortem(bundle, verdict, ledger_entries)
        md = render_postmortem_markdown(pm)
        for field_name, pred in required_postmortem_checks:
            total_checks += 1
            if pred(pm):
                passed_checks += 1
            else:
                missing_fields.append(f"{inc_id}:{field_name}")

        total_checks += 1
        if "4h" in md and "24h" in md and "72h" in md and "1m" in md and "Art. 17" in md:
            passed_checks += 1
        else:
            missing_fields.append(f"{inc_id}:markdown_sections")

    chain_ok, chain_errs = ks.ledger.verify_chain()
    completeness_pct = round((passed_checks / total_checks) * 100.0, 2) if total_checks else 0.0

    return {
        "incidents_audited": len(scenarios),
        "recovery_verified_incidents": recovery_verified_count,
        "total_field_checks": total_checks,
        "passed_field_checks": passed_checks,
        "completeness_pct": completeness_pct,
        "missing_fields": missing_fields,
        "poem_chain_valid": chain_ok and not chain_errs,
    }


def run_exp02(seed: int = 202604) -> dict[str, Any]:
    """Execute EXP-02 simulation across 10,000 raw alerts + DORA Art. 17/19 audit."""
    events = _generate_10k_event_stream(seed=seed)
    detector = AnomalyDetector()
    latch = ErlangRecurrenceLatch(max_r=3, window_sec=300)
    rng = random.Random(seed + 1)

    total_events = len(events)
    healthy_events = 0
    healthy_false_positives = 0

    raw_fault_events = 0
    raw_suppressed_by_anomaly_gate = 0

    # Incident cooldown dedup window (120s per dedup_key) simulating active-incident suppression.
    last_dispatched_at: dict[str, datetime] = {}

    normal_run_costs: dict[str, list[float]] = {k: [] for k in RATE_CARDS}
    storm_run_costs: dict[str, list[float]] = {k: [] for k in RATE_CARDS}
    all_run_costs: dict[str, list[float]] = {k: [] for k in RATE_CARDS}

    oom_loop_events = 0
    oom_loop_llm_calls = 0
    oom_loop_blocked_by_latch = 0

    burst_ids_seen: set[str] = set()
    burst_misfired_ids: set[str] = set()
    storm_runs = 0
    normal_runs = 0

    for ev in events:
        report = detect_anomalies(ev.snapshot, detector=detector)
        if ev.kind == "healthy":
            healthy_events += 1
            if not report.is_healthy:
                healthy_false_positives += 1
            continue

        raw_fault_events += 1
        raw_suppressed_by_anomaly_gate += report.suppressed_alert_count
        if report.is_healthy or not report.anomalies:
            continue

        primary = report.anomalies[0]
        target_node = next(
            (n for n in ev.snapshot.nodes if n.service_id == primary.service_id),
            ev.snapshot.nodes[0],
        )

        if ev.kind == "transient_burst" and ev.burst_id:
            burst_ids_seen.add(ev.burst_id)

        if ev.kind == "oom_loop":
            oom_loop_events += 1
            st = latch.check_status(
                target_node.service_id,
                target_node.current_git_sha,
                FaultDomain.OOM_LEAK.value,
                now_ts=ev.timestamp,
            )
            if st.tripped:
                oom_loop_blocked_by_latch += 1
                continue
            # Dispatch LLM + record mutating attempt in Erlang latch.
            oom_loop_llm_calls += 1
            latch.record_mutating_attempt(
                target_node.service_id,
                target_node.current_git_sha,
                FaultDomain.OOM_LEAK.value,
                now_ts=ev.timestamp,
            )
        else:
            # Non-loop fault: check latch for OOM bursts, else apply active-incident cooldown dedup.
            if primary.fault_domain == FaultDomain.OOM_LEAK:
                st = latch.check_status(
                    target_node.service_id,
                    target_node.current_git_sha,
                    FaultDomain.OOM_LEAK.value,
                    now_ts=ev.timestamp,
                )
                if st.tripped:
                    if ev.kind == "transient_burst" and ev.burst_id:
                        burst_misfired_ids.add(ev.burst_id)
                    continue
                post = latch.record_mutating_attempt(
                    target_node.service_id,
                    target_node.current_git_sha,
                    FaultDomain.OOM_LEAK.value,
                    now_ts=ev.timestamp,
                )
                if post.tripped and ev.kind == "transient_burst" and ev.burst_id:
                    burst_misfired_ids.add(ev.burst_id)

            dedup_key = f"{primary.alert_key}:{target_node.current_git_sha}"
            prev_ts = last_dispatched_at.get(dedup_key)
            if prev_ts is not None and (ev.timestamp - prev_ts) < timedelta(seconds=120):
                continue
            last_dispatched_at[dedup_key] = ev.timestamp

        # Bounded retry simulation matching §12 (normal: 25% >=1 retry, 10% 2 retries;
        # storm: 70% >=1 retry, 35% 2 retries; always capped at <= 2).
        u = rng.random()
        if ev.is_storm:
            retries = 2 if u < 0.35 else (1 if u < 0.70 else 0)
            storm_runs += 1
        else:
            retries = 2 if u < 0.10 else (1 if u < 0.25 else 0)
            normal_runs += 1

        for card_name, card_rates in RATE_CARDS.items():
            cost = _run_cost_usd(retries, card_rates)
            all_run_costs[card_name].append(cost)
            if ev.is_storm:
                storm_run_costs[card_name].append(cost)
            else:
                normal_run_costs[card_name].append(cost)

    expected_cogs_per_run = sum(all_run_costs["dossier_blended"]) / len(all_run_costs["dossier_blended"])
    storm_avg_cogs_per_run = sum(storm_run_costs["dossier_blended"]) / len(storm_run_costs["dossier_blended"])
    worst_case_2retry_ceiling = _run_cost_usd(2, RATE_CARDS["dossier_blended"])
    oom_llm_reduction_pct = (
        (oom_loop_blocked_by_latch / oom_loop_events) * 100.0 if oom_loop_events else 0.0
    )
    burst_misfire_rate_pct = (
        (len(burst_misfired_ids) / len(burst_ids_seen)) * 100.0 if burst_ids_seen else 0.0
    )

    rate_card_comparison: dict[str, dict[str, float]] = {}
    for card_name in RATE_CARDS:
        rate_card_comparison[card_name] = {
            "expected_cogs_usd": round(sum(all_run_costs[card_name]) / len(all_run_costs[card_name]), 5),
            "storm_avg_cogs_usd": round(sum(storm_run_costs[card_name]) / len(storm_run_costs[card_name]), 5),
            "worst_case_2retry_usd": round(_run_cost_usd(2, RATE_CARDS[card_name]), 5),
        }

    dora_audit = _audit_dora_completeness()

    gates = {
        "expected_cogs_le_0_06": expected_cogs_per_run <= 0.06,
        "storm_ceiling_le_0_10": storm_avg_cogs_per_run <= 0.10 and worst_case_2retry_ceiling <= 0.10,
        "oom_llm_reduction_ge_80pct": oom_llm_reduction_pct >= 80.0,
        "burst_misfire_lt_5pct": burst_misfire_rate_pct < 5.0,
        "dora_field_completeness_100pct": dora_audit["completeness_pct"] == 100.0 and dora_audit["poem_chain_valid"],
    }
    kill_triggered = (
        storm_avg_cogs_per_run > 0.25
        or worst_case_2retry_ceiling > 0.25
        or burst_misfire_rate_pct > 10.0
        or dora_audit["completeness_pct"] < 100.0
    )
    passed = all(gates.values()) and not kill_triggered

    return {
        "experiment": "EXP-02",
        "name": "Outage-Storm COGS, Erlang MaxR/MaxT Latch & EU DORA Art. 17/19 Audit",
        "total_raw_events": total_events,
        "healthy_events": healthy_events,
        "healthy_false_positives": healthy_false_positives,
        "raw_fault_events": raw_fault_events,
        "suppressed_downstream_and_raw_alerts": raw_suppressed_by_anomaly_gate,
        "dispatched_llm_runs": normal_runs + storm_runs,
        "normal_llm_runs": normal_runs,
        "storm_llm_runs": storm_runs,
        "expected_cogs_per_run_usd": round(expected_cogs_per_run, 5),
        "storm_avg_cogs_per_run_usd": round(storm_avg_cogs_per_run, 5),
        "storm_worst_case_2retry_ceiling_usd": round(worst_case_2retry_ceiling, 5),
        "rate_card_comparison": rate_card_comparison,
        "oom_loop_raw_events": oom_loop_events,
        "oom_loop_llm_calls": oom_loop_llm_calls,
        "oom_loop_blocked_by_latch": oom_loop_blocked_by_latch,
        "oom_llm_call_reduction_pct": round(oom_llm_reduction_pct, 2),
        "legitimate_bursts_tested": len(burst_ids_seen),
        "burst_misfires": len(burst_misfired_ids),
        "burst_misfire_rate_pct": round(burst_misfire_rate_pct, 2),
        "dora_audit": dora_audit,
        "gates": gates,
        "kill_triggered": kill_triggered,
        "passed": passed,
    }


def main() -> int:
    result = run_exp02()
    print(json.dumps(result, indent=2))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
