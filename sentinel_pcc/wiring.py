"""Integration wiring for Sentinel-PCC Control Plane.

Registers Layer 1 (Telemetry & Fault Sandbox), Layer 2 (Untrusted GenAI CPB
Investigator), Layer 3 (Symptom EOP YAML catalog, Recovery Actuator, EU DORA
EvalHook & Hold-Window Guard), and Layer 4 (Dashboard UI & SSE routes) onto
Layer 0's KernelState and ExtensionRegistry.
"""

from __future__ import annotations

import hashlib
import hmac
import os
from pathlib import Path
from typing import TYPE_CHECKING, Any

import httpx
from fastapi import FastAPI

from sentinel_pcc.api_routes import register_control_plane_routes
from sentinel_pcc.api_schemas import (
    DemoTriggerRequest,
    HitlApproveRequest,
    HitlRejectRequest,
    MonitorScanRequest,
    SimulateRequest,
    TelemetryIngestRequest,
)
from sentinel_pcc.contracts import RemediationIntent
from sentinel_pcc.investigator import UntrustedGenAIInvestigator
from sentinel_pcc.orchestrator import ControlPlaneOrchestrator
from sentinel_pcc.plugin import PushTelemetryAdapter, SentinelConfig, WebhookActuatorClient
from sentinel_pcc.remediation import (
    DoraComplianceHook,
    SandboxRecoveryActuator,
    register_eops_from_yaml,
)
from sentinel_pcc.remediation.actuator import validate_secret
from sentinel_pcc.resilience import ResilienceCoordinator
from sentinel_pcc.runtime_caps import env_flag as _env_flag
from sentinel_pcc.slo import SLOPolicyEngine
from sentinel_pcc.telemetry import LiveHostTelemetrySource, SandboxTelemetrySource
from sentinel_pcc.telemetry.anomaly import AnomalyDetector

if TYPE_CHECKING:
    from sentinel_pcc.app import KernelState

__all__ = [
    "ControlPlaneOrchestrator",
    "DemoTriggerRequest",
    "HitlApproveRequest",
    "HitlRejectRequest",
    "MonitorScanRequest",
    "SimulateRequest",
    "TelemetryIngestRequest",
    "wire_control_plane",
]

_DEFAULT_EOPS_PATH = Path(__file__).resolve().parent.parent / "eops" / "starter_eops.yaml"


def wire_control_plane(
    app: FastAPI,
    ks: KernelState,
    *,
    telemetry_source: SandboxTelemetrySource | Any | None = None,
    investigator: UntrustedGenAIInvestigator | None = None,
    actuator: SandboxRecoveryActuator | None = None,
    dora_hook: DoraComplianceHook | None = None,
    eops_yaml_path: str | Path | None = _DEFAULT_EOPS_PATH,
    dashboard_dist_dir: str | Path | None = None,
    hmac_secret: str | None = None,
    config: SentinelConfig | None = None,
) -> ControlPlaneOrchestrator:
    """Register Wave 1-4 extensions into ExtensionRegistry and mount orchestrator/UI routes."""
    resolved_config = config
    if resolved_config is None:
        env_cfg_path = os.getenv("SENTINEL_CONFIG_PATH", "").strip()
        if env_cfg_path:
            resolved_config = SentinelConfig.from_yaml(env_cfg_path)

    if resolved_config is not None:
        resolved_config.apply_to_registry(ks.registry, ks.inventory)
        ks.tvk.alpha = float(resolved_config.guardrails.alpha)
        ks.tvk.ttl_seconds = float(resolved_config.guardrails.ttl_seconds)

    if eops_yaml_path is not None and Path(eops_yaml_path).is_file():
        register_eops_from_yaml(eops_yaml_path, ks.registry, ks.inventory)

    default_sb_mode = resolved_config.telemetry.mode if resolved_config is not None else "memory"
    sandbox_mode = os.getenv("SENTINEL_SANDBOX_MODE", default_sb_mode).strip() or default_sb_mode
    inventory_shas: dict[str, set[str]] = {}
    baseline_shas: dict[str, str] = {}
    for entry in ks.inventory.list_entries():
        if entry.asset_type != "eop" and entry.allowed_git_shas:
            inventory_shas[entry.asset_id] = set(entry.allowed_git_shas)
            baseline_shas[entry.asset_id] = entry.allowed_git_shas[0]

    if telemetry_source is not None:
        resolved_telemetry = telemetry_source
    elif sandbox_mode == "push":
        resolved_telemetry = PushTelemetryAdapter()
    elif sandbox_mode == "live":
        resolved_telemetry = LiveHostTelemetrySource(
            ledger=ks.ledger,
            request_tracker=getattr(app.state, "request_tracker", None),
        )
        for asset_id, asset_type, shas in resolved_telemetry.inventory_specs:
            if ks.inventory.get_verified(asset_id) is None:
                ks.inventory.register(asset_id, asset_type, shas, os.getenv("SENTINEL_ENV", "sandbox"))
    else:
        target_base_url = resolved_config.telemetry.base_url if resolved_config is not None else None
        resolved_telemetry = SandboxTelemetrySource(
            mode="http" if sandbox_mode == "http" else "memory",
            base_url=target_base_url,
        )
    if investigator is not None:
        resolved_investigator = investigator
    else:
        inv_shas: dict[str, set[str]] = {}
        for entry in ks.inventory.list_entries():
            if entry.asset_type != "eop":
                inv_shas[entry.asset_id] = set(entry.allowed_git_shas)
        eop_specs = [
            {
                "eop_id": e.eop_id,
                "fault_domain": e.fault_domain.value,
                "allowed_actions": [a.value for a in e.allowed_actions],
            }
            for e in ks.registry.list_eops()
        ]
        resolved_investigator = UntrustedGenAIInvestigator(
            known_good_shas=inv_shas if (inv_shas or resolved_config is not None) else None,
            allowed_eops=eop_specs or None,
        )
    dev_secret = "dev-local-change-in-prod-32bytes"
    raw_secret = hmac_secret if hmac_secret is not None else os.getenv("SENTINEL_HMAC_SECRET", dev_secret)
    root_secret = validate_secret("SENTINEL_HMAC_SECRET", raw_secret, default_value=dev_secret)
    derived_hmac_secret = hmac.new(
        root_secret.encode("utf-8"), b"sentinel-hitl-v1", hashlib.sha256
    ).hexdigest()

    def _apply_via_telemetry(intent: RemediationIntent) -> tuple[bool, str]:
        try:
            res = resolved_telemetry.apply_action(intent)
        except httpx.HTTPError as exc:
            return (False, f"telemetry_http_error:{type(exc).__name__}:{exc}")
        return (True, f"sandbox_executed:{intent.action_type.value}:{res.get('status', 'ok')}")

    def _dry_run_via_telemetry(intent: RemediationIntent) -> tuple[bool, str]:
        res = resolved_telemetry.apply_action(intent, dry_run=True)
        return (True, f"sandbox_dry_run_ok:{res.get('status', 'ok')}")

    def _restore_via_telemetry(snapshot_state: dict[str, Any]) -> None:
        resolved_telemetry.set_state(
            node_updates=snapshot_state.get("nodes"),
            alerts=snapshot_state.get("active_alerts"),
            spans=snapshot_state.get("spans"),
            sticky_fault=snapshot_state.get("sticky_fault"),
        )

    default_act_mode = resolved_config.actuator.mode if resolved_config is not None else "sandbox"
    actuator_mode = os.getenv("SENTINEL_ACTUATOR_MODE", default_act_mode).strip() or default_act_mode
    shared_resilience = ResilienceCoordinator()
    shared_slo_engine = SLOPolicyEngine(specs=list(resolved_config.slos) if resolved_config is not None else None)
    webhook_client: WebhookActuatorClient | None = None
    action_cb: Any = _apply_via_telemetry
    dry_run_cb: Any = _dry_run_via_telemetry
    rollback_cb: Any = None
    if actuator is None and actuator_mode == "webhook":
        wh_url = (
            os.getenv("SENTINEL_ACTUATOR_WEBHOOK_URL")
            or (resolved_config.actuator.webhook_url if resolved_config is not None else None)
            or ""
        )
        wh_timeout = (
            resolved_config.actuator.webhook_timeout_sec
            if resolved_config is not None
            else float(os.getenv("SENTINEL_ACTUATOR_WEBHOOK_TIMEOUT_SEC", "15.0"))
        )
        webhook_client = WebhookActuatorClient(
            wh_url,
            hmac_secret=derived_hmac_secret,
            timeout_sec=wh_timeout,
            resilience=shared_resilience,
        )
        action_cb = lambda intent: webhook_client.dispatch("execute", intent)  # noqa: E731
        dry_run_cb = lambda intent: webhook_client.dispatch("dry_run", intent)  # noqa: E731
        rollback_cb = lambda intent: webhook_client.dispatch("rollback", intent)  # noqa: E731

    resolved_actuator = actuator or SandboxRecoveryActuator(
        mode=actuator_mode,
        hmac_secret=derived_hmac_secret,
        ledger=ks.ledger,
        inventory=ks.inventory,
        registry=ks.registry,
        state_reader=resolved_telemetry.get_state,
        state_writer=_restore_via_telemetry,
        action_callback=action_cb,
        dry_run_callback=dry_run_cb,
        rollback_callback=rollback_cb,
    )
    ledger_db_path = getattr(ks.ledger, "db_path", ":memory:")
    default_dora_dir = (
        Path(ledger_db_path).parent / "dora_reports"
        if ledger_db_path and ledger_db_path != ":memory:"
        else None
    )
    resolved_dora = dora_hook or DoraComplianceHook(output_dir=default_dora_dir)

    ks.registry.register_telemetry("live_host" if sandbox_mode == "live" else "sandbox", resolved_telemetry)
    ks.registry.register_investigator("genai-cpb", resolved_investigator)
    ks.registry.register_actuator(resolved_actuator.mode, resolved_actuator)
    ks.registry.register_eval_hook(resolved_dora)

    resolved_shadow = _env_flag(
        "SENTINEL_SHADOW_MODE",
        bool(resolved_config.guardrails.shadow_mode) if resolved_config is not None else False,
    )
    detector_shas = (
        baseline_shas
        if (baseline_shas or resolved_config is not None)
        else None
    )
    orchestrator = ControlPlaneOrchestrator(
        kernel=ks,
        telemetry=resolved_telemetry,
        detector=AnomalyDetector(baseline_shas=detector_shas),
        investigator=resolved_investigator,
        actuator=resolved_actuator,
        dora_hook=resolved_dora,
        hmac_secret=derived_hmac_secret,
        db_path=ledger_db_path,
        shadow_mode=resolved_shadow,
        slo_engine=shared_slo_engine,
        resilience=shared_resilience,
    )
    app.state.orchestrator = orchestrator
    if webhook_client is not None:
        orchestrator._close_hooks = [webhook_client.close]  # type: ignore[attr-defined]

    register_control_plane_routes(
        app,
        ks,
        orchestrator,
        resolved_telemetry,
        resolved_dora,
        dashboard_dist_dir=dashboard_dist_dir,
    )
    return orchestrator
