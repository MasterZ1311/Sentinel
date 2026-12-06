"""Bounded Chaos Engineering, Blast-Radius Calculator & GameDay Experiment Runner."""

from __future__ import annotations

import os
import uuid
from datetime import timedelta
from typing import Any, Literal

from pydantic import BaseModel, Field

from sentinel_pcc.contracts import FiniteFloat, utc_now
from sentinel_pcc.ledger import PoEMLedger
from sentinel_pcc.slo import SLOPolicyEngine, compute_allowed_budget_minutes

ChaosAttackType = Literal[
    "latency_spike",
    "error_surge",
    "resource_exhaustion",
    "dependency_blackhole",
    "packet_loss",
    "clock_skew",
]


class ChaosAbortCriteria(BaseModel):
    """Concrete stop-condition bounds evaluated during chaos injection."""

    max_p99_latency_ms: FiniteFloat = Field(default=800.0, gt=10.0)
    max_error_rate: float = Field(default=0.15, ge=0.0, le=1.0)
    min_healthy_replica_ratio: float = Field(default=0.50, ge=0.0, le=1.0)
    max_db_pool_ratio: float = Field(default=0.90, gt=0.0, le=2.0)
    max_slo_burn_rate: float = Field(default=14.4, gt=1.0)


class ChaosExperimentSpec(BaseModel):
    """Structured chaos experiment hypothesis, blast radius & stop conditions."""

    experiment_id: str | None = Field(default=None, max_length=64)
    target_service: str = Field(..., min_length=1, max_length=64)
    attack_type: ChaosAttackType = "latency_spike"
    hypothesis: str = Field(
        default="Steady-state service availability recovers or aborts cleanly within blast budget.",
        max_length=400,
    )
    traffic_share: float = Field(default=0.05, gt=0.0, le=1.0)
    duration_min: float = Field(default=5.0, gt=0.0, le=120.0)
    baseline_availability: float = Field(default=0.999, gt=0.9, lt=1.0)
    expected_impact_availability: float = Field(default=0.95, gt=0.5, le=1.0)
    magnitude: float = Field(default=320.0, ge=0.0)
    auto_remediate: bool = True
    allow_red_blast_radius: bool = False
    abort_criteria: ChaosAbortCriteria = Field(default_factory=ChaosAbortCriteria)


def calculate_blast_radius(
    *,
    traffic_share: float,
    duration_min: float,
    baseline_availability: float = 0.999,
    expected_impact_availability: float = 0.95,
    window_days: int = 30,
) -> dict[str, Any]:
    """Size blast radius and error budget burn tier (GREEN <1%, YELLOW 1-10%, RED >10%)."""
    budget_minutes = compute_allowed_budget_minutes(baseline_availability, window_days)
    bad_fraction = max(0.0, 1.0 - float(expected_impact_availability))
    burned_minutes = round(float(traffic_share) * float(duration_min) * bad_fraction, 4)
    burn_pct = round(min(100.0, (burned_minutes / max(1e-6, budget_minutes)) * 100.0), 3)
    if burn_pct < 1.0:
        tier = "GREEN"
        recommendation = "PROCEED"
    elif burn_pct <= 10.0:
        tier = "YELLOW"
        recommendation = "REDUCE"
    else:
        tier = "RED"
        recommendation = "ABORT"
    return {
        "traffic_share": traffic_share,
        "duration_min": duration_min,
        "monthly_budget_minutes": budget_minutes,
        "estimated_burned_minutes": burned_minutes,
        "error_budget_consumed_pct": burn_pct,
        "risk_tier": tier,
        "recommendation": recommendation,
    }


def render_chaos_postmortem_markdown(result: dict[str, Any]) -> str:
    """Render structured GameDay experiment postmortem Markdown."""
    br = result["blast_radius"]
    lines = [
        f"# Chaos GameDay Report ({result['experiment_id']})",
        f"- Target: `{result['target_service']}` | Attack: `{result['attack_type']}` | Outcome: **{result['status'].upper()}**",
        f"- Blast Radius Tier: **{br['risk_tier']}** ({br['error_budget_consumed_pct']}% 30d budget burn)",
        "## Hypothesis",
        f"- {result['hypothesis']}",
        "## Stop Conditions & Safety Verification",
        f"- Abort Triggered: `{result['aborted']}` | Reasons: {', '.join(result['abort_reasons']) if result['abort_reasons'] else 'none'}",
        f"- Rollback Restored Baseline: `{result['baseline_restored']}`",
        "## Outcome Summary",
        f"- {result['summary']}",
    ]
    return "\n".join(lines)


class ChaosGameDayRunner:
    """Safely executes bounded chaos experiments with automatic abort & PoEM audit logging."""

    def __init__(
        self,
        telemetry: Any,
        ledger: PoEMLedger,
        slo_engine: SLOPolicyEngine | None = None,
    ) -> None:
        self.telemetry = telemetry
        self.ledger = ledger
        self.slo_engine = slo_engine or SLOPolicyEngine()

    def _build_fault_update(
        self,
        target_node: dict[str, Any],
        spec: ChaosExperimentSpec,
    ) -> tuple[dict[str, Any], list[str], dict[str, Any]]:
        svc = spec.target_service
        node_patch = dict(target_node)
        now = utc_now()
        mag = spec.magnitude
        if spec.attack_type == "latency_spike":
            node_patch["p99_latency_ms"] = float(target_node.get("p99_latency_ms", 65.0)) + max(250.0, mag)
            node_patch["error_rate"] = max(float(target_node.get("error_rate", 0.005)), 0.04)
            metric_key, metric_val, z = f"{svc}.p99_ms", node_patch["p99_latency_ms"], 4.4
        elif spec.attack_type == "error_surge":
            node_patch["error_rate"] = min(1.0, max(0.12, mag if mag <= 1.0 else 0.18))
            node_patch["p99_latency_ms"] = max(float(target_node.get("p99_latency_ms", 90.0)), 320.0)
            metric_key, metric_val, z = f"{svc}.error_rate", node_patch["error_rate"], 4.7
        elif spec.attack_type == "resource_exhaustion":
            node_patch["mem_util"] = 0.92
            node_patch["cpu_util"] = min(0.95, max(0.85, float(target_node.get("cpu_util", 0.45)) + 0.4))
            metric_key, metric_val, z = f"{svc}.mem_util", 0.92, 4.5
        elif spec.attack_type == "dependency_blackhole":
            replicas = max(1, int(target_node.get("replicas", 3)))
            node_patch["healthy_replicas"] = max(0, replicas - max(1, int(round(replicas * spec.traffic_share))))
            node_patch["error_rate"] = max(float(target_node.get("error_rate", 0.01)), 0.22)
            node_patch["p99_latency_ms"] = 1200.0
            metric_key, metric_val, z = f"{svc}.healthy_replicas", float(node_patch["healthy_replicas"]), 5.0
        elif spec.attack_type == "packet_loss":
            node_patch["p99_latency_ms"] = float(target_node.get("p99_latency_ms", 80.0)) + 450.0
            node_patch["error_rate"] = max(float(target_node.get("error_rate", 0.005)), 0.09)
            metric_key, metric_val, z = f"{svc}.error_rate", node_patch["error_rate"], 4.1
        else:  # clock_skew
            node_patch["p99_latency_ms"] = max(float(target_node.get("p99_latency_ms", 70.0)), 260.0)
            metric_key, metric_val, z = f"{svc}.clock_skew_s", 15.0, 3.8

        span_ts = (now - timedelta(seconds=20)) if spec.attack_type == "clock_skew" else (now - timedelta(seconds=2))
        span = {
            "span_id": f"sp-chaos-{uuid.uuid4().hex[:6]}",
            "parent_span_id": None,
            "service_id": svc,
            "timestamp": span_ts.isoformat(),
            "metric_key": metric_key,
            "metric_value": metric_val,
            "anomaly_zscore": z,
        }
        alerts = [f"CHAOS[{spec.attack_type}] injected on {svc}: {metric_key}={metric_val}"]
        return ({svc: node_patch}, alerts, span)

    def _check_abort_criteria(
        self,
        snap: Any,
        spec: ChaosExperimentSpec,
    ) -> list[str]:
        reasons: list[str] = []
        criteria = spec.abort_criteria
        node = next((n for n in snap.nodes if n.service_id == spec.target_service), None)
        if node is None:
            return [f"missing_target_service:{spec.target_service}"]
        if node.p99_latency_ms > criteria.max_p99_latency_ms:
            reasons.append(f"p99_latency_breach:{node.p99_latency_ms:.1f}ms>{criteria.max_p99_latency_ms:.1f}ms")
        if node.error_rate > criteria.max_error_rate:
            reasons.append(f"error_rate_breach:{node.error_rate:.3f}>{criteria.max_error_rate:.3f}")
        ratio = node.healthy_replicas / max(1, node.replicas)
        if ratio < criteria.min_healthy_replica_ratio:
            reasons.append(f"healthy_replica_breach:{ratio:.2f}<{criteria.min_healthy_replica_ratio:.2f}")
        for dn in snap.nodes:
            if dn.node_type in ("database", "cache"):
                pool = dn.active_connections / max(1, dn.max_connections)
                if pool > criteria.max_db_pool_ratio:
                    reasons.append(f"db_pool_breach:{dn.service_id}_{pool:.2f}>{criteria.max_db_pool_ratio:.2f}")
        slo_spec = self.slo_engine.get_slo(spec.target_service)
        instant_burn = node.error_rate / max(1e-7, 1.0 - slo_spec.target_availability)
        if instant_burn > criteria.max_slo_burn_rate:
            reasons.append(f"slo_burn_breach:{instant_burn:.1f}x>{criteria.max_slo_burn_rate:.1f}x")
        return reasons

    def run(
        self,
        spec: ChaosExperimentSpec,
        *,
        heal_callback: Any = None,
    ) -> dict[str, Any]:
        """Execute a bounded GameDay chaos experiment with steady-state verification & rollback."""
        exp_id = spec.experiment_id or f"chaos-{uuid.uuid4().hex[:8]}"
        if os.getenv("SENTINEL_ENV", "sandbox").lower() == "prod" and os.getenv(
            "SENTINEL_ALLOW_PROD_CHAOS", ""
        ).strip().lower() not in ("1", "true", "yes"):
            return {
                "experiment_id": exp_id,
                "status": "blocked_prod_safety",
                "target_service": spec.target_service,
                "attack_type": spec.attack_type,
                "hypothesis": spec.hypothesis,
                "blast_radius": calculate_blast_radius(
                    traffic_share=spec.traffic_share,
                    duration_min=spec.duration_min,
                    baseline_availability=spec.baseline_availability,
                    expected_impact_availability=spec.expected_impact_availability,
                ),
                "aborted": True,
                "abort_reasons": ["prod_chaos_disabled:set_SENTINEL_ALLOW_PROD_CHAOS=true"],
                "baseline_restored": True,
                "heal_result": None,
                "summary": "Chaos injection refused in production without explicit SENTINEL_ALLOW_PROD_CHAOS opt-in.",
            }

        blast_radius = calculate_blast_radius(
            traffic_share=spec.traffic_share,
            duration_min=spec.duration_min,
            baseline_availability=spec.baseline_availability,
            expected_impact_availability=spec.expected_impact_availability,
        )
        if blast_radius["risk_tier"] == "RED" and not spec.allow_red_blast_radius:
            res = {
                "experiment_id": exp_id,
                "status": "rejected_red_blast_radius",
                "target_service": spec.target_service,
                "attack_type": spec.attack_type,
                "hypothesis": spec.hypothesis,
                "blast_radius": blast_radius,
                "aborted": True,
                "abort_reasons": [
                    f"red_blast_radius:{blast_radius['error_budget_consumed_pct']}%_exceeds_10%"
                ],
                "baseline_restored": True,
                "heal_result": None,
                "summary": "Blast-radius calculator rated experiment RED (>10% monthly SLO budget); experiment aborted pre-flight.",
            }
            res["postmortem_markdown"] = render_chaos_postmortem_markdown(res)
            return res

        if not hasattr(self.telemetry, "set_state") or not hasattr(self.telemetry, "get_state"):
            return {
                "experiment_id": exp_id,
                "status": "unsupported_telemetry_adapter",
                "target_service": spec.target_service,
                "attack_type": spec.attack_type,
                "hypothesis": spec.hypothesis,
                "blast_radius": blast_radius,
                "aborted": True,
                "abort_reasons": ["telemetry_adapter_lacks_fault_injection"],
                "baseline_restored": True,
                "heal_result": None,
                "summary": "Configured telemetry source does not support sandbox state fault injection.",
            }

        baseline_state = self.telemetry.get_state()
        baseline_snap = self.telemetry.fetch_snapshot()
        baseline_aborts = self._check_abort_criteria(baseline_snap, spec)
        if baseline_aborts:
            res = {
                "experiment_id": exp_id,
                "status": "aborted_unhealthy_baseline",
                "target_service": spec.target_service,
                "attack_type": spec.attack_type,
                "hypothesis": spec.hypothesis,
                "blast_radius": blast_radius,
                "aborted": True,
                "abort_reasons": baseline_aborts,
                "baseline_restored": True,
                "heal_result": None,
                "summary": "Pre-experiment steady-state check failed; refusing chaos injection onto degraded service.",
            }
            res["postmortem_markdown"] = render_chaos_postmortem_markdown(res)
            return res

        nodes_dict = baseline_state.get("nodes") if isinstance(baseline_state.get("nodes"), dict) else {}
        target_dict = dict(nodes_dict.get(spec.target_service) or {"service_id": spec.target_service})

        self.ledger.append_step(
            incident_id=exp_id,
            event_type="chaos_experiment_started",
            cpb_payload=f"{spec.attack_type}:{spec.target_service}:tier={blast_radius['risk_tier']}",
            verdict_status="chaos_running",
        )

        aborted = False
        abort_reasons: list[str] = []
        heal_res: Any = None
        baseline_restored = False
        try:
            node_updates, alerts, span = self._build_fault_update(target_dict, spec)
            self.telemetry.set_state(
                node_updates=node_updates,
                alerts=alerts,
                spans=[span],
                sticky_fault=False,
            )
            injected_snap = self.telemetry.fetch_snapshot()
            abort_reasons = self._check_abort_criteria(injected_snap, spec)
            if abort_reasons:
                aborted = True
            elif spec.auto_remediate and heal_callback is not None:
                heal_res = heal_callback()
                post_snap = self.telemetry.fetch_snapshot()
                abort_reasons = self._check_abort_criteria(post_snap, spec)
                if abort_reasons:
                    aborted = True
        finally:
            self.telemetry.set_state(
                node_updates=baseline_state.get("nodes"),
                alerts=baseline_state.get("active_alerts"),
                spans=baseline_state.get("spans"),
                sticky_fault=False,
            )
            baseline_restored = True

        final_status = (
            "aborted_stop_condition"
            if aborted
            else ("healed_verified" if heal_res is not None else "confirmed_resilient")
        )
        self.ledger.append_step(
            incident_id=exp_id,
            event_type="chaos_experiment_completed",
            cpb_payload=f"{final_status}:aborts={','.join(abort_reasons) or 'none'}",
            verdict_status=final_status,
        )
        summary = (
            f"Stop condition aborted chaos and restored baseline: {', '.join(abort_reasons)}"
            if aborted
            else (
                "Injected fault triggered bounded detection/verification and restored steady-state cleanly."
                if heal_res is not None
                else "Steady state remained within abort bounds throughout chaos injection."
            )
        )
        out = {
            "experiment_id": exp_id,
            "status": final_status,
            "target_service": spec.target_service,
            "attack_type": spec.attack_type,
            "hypothesis": spec.hypothesis,
            "blast_radius": blast_radius,
            "aborted": aborted,
            "abort_reasons": abort_reasons,
            "baseline_restored": baseline_restored,
            "heal_result": heal_res,
            "summary": summary,
        }
        out["postmortem_markdown"] = render_chaos_postmortem_markdown(out)
        return out
