"""Stack-on extension registry and default sandbox starter seeders."""

from __future__ import annotations

import os

from sentinel_pcc.contracts import (
    AIInvestigator,
    ActionType,
    EvalHook,
    FaultDomain,
    RecoveryActuator,
    SymptomEOP,
    TelemetrySource,
)
from sentinel_pcc.taint import SignedInventoryRegistry


class ExtensionRegistry:
    """Declarative registry allowing Wave 1-4 modules to stack cleanly onto Layer 0."""

    def __init__(self) -> None:
        self._eops: dict[str, SymptomEOP] = {}
        self._telemetry: dict[str, TelemetrySource] = {}
        self._investigators: dict[str, AIInvestigator] = {}
        self._actuators: dict[str, RecoveryActuator] = {}
        self._eval_hooks: list[EvalHook] = []

    def register_eop(self, eop: SymptomEOP) -> None:
        """Register a pre-certified Symptom EOP procedure."""
        self._eops[eop.eop_id] = eop

    def get_eop(self, eop_id: str) -> SymptomEOP | None:
        """Fetch registered Symptom EOP by ID."""
        return self._eops.get(eop_id)

    def list_eops(self) -> list[SymptomEOP]:
        """List all registered Symptom EOPs."""
        return list(self._eops.values())

    def register_telemetry(self, name: str, source: TelemetrySource) -> None:
        """Register a Wave 1 OTel/Prometheus telemetry source."""
        self._telemetry[name] = source

    def register_investigator(self, name: str, investigator: AIInvestigator) -> None:
        """Register a Wave 1 untrusted GenAI investigator."""
        self._investigators[name] = investigator

    def register_actuator(self, name: str, actuator: RecoveryActuator) -> None:
        """Register a Wave 1 Docker/K8s recovery actuator."""
        self._actuators[name] = actuator

    def get_actuator(self, name: str) -> RecoveryActuator | None:
        """Retrieve registered actuator by name."""
        return self._actuators.get(name)

    def register_eval_hook(self, hook: EvalHook) -> None:
        """Register a post-verdict evaluation/export hook (e.g., DORA Art. 19)."""
        self._eval_hooks.append(hook)

    def eval_hooks(self) -> list[EvalHook]:
        """Return registered post-verdict hooks."""
        return list(self._eval_hooks)

    def summary(self) -> dict[str, list[str]]:
        """Summarize stacked plugins for /api/v1/extensions."""
        return {
            "eops": sorted(self._eops.keys()),
            "telemetry_sources": sorted(self._telemetry.keys()),
            "investigators": sorted(self._investigators.keys()),
            "actuators": sorted(self._actuators.keys()),
            "eval_hook_count": [str(len(self._eval_hooks))],
        }


def build_default_registry(
    inventory: SignedInventoryRegistry,
    *,
    seed_demo_inventory: bool | None = None,
) -> ExtensionRegistry:
    """Seed starter Symptom EOPs, and sandbox demo inventory only in explicit sandbox mode."""
    reg = ExtensionRegistry()

    should_seed_demo = (
        seed_demo_inventory
        if seed_demo_inventory is not None
        else (not os.getenv("SENTINEL_CONFIG_PATH", "").strip())
    )

    starter_eops = [
        SymptomEOP(
            eop_id="EOP-OOM-CLAMP",
            name="Graceful Rolling Restart & Memory Clamp",
            fault_domain=FaultDomain.OOM_LEAK,
            allowed_actions=[ActionType.RESTART_SERVICE, ActionType.SHED_NONCRITICAL],
            max_blast_radius_pct=0.25,
            requires_hitl=False,
            ci_verified_sha="a1b2c3d4",
            rollback_action=ActionType.SCALE_REPLICAS,
        ),
        SymptomEOP(
            eop_id="EOP-BAD-SHA-ROLLBACK",
            name="Signed N-1 Deployment Rollback",
            fault_domain=FaultDomain.BAD_DEPLOY_SHA,
            allowed_actions=[ActionType.ROLLBACK_SHA],
            max_blast_radius_pct=0.50,
            requires_hitl=True,
            ci_verified_sha="a1b2c3d4",
            rollback_action=ActionType.ROLLBACK_SHA,
        ),
        SymptomEOP(
            eop_id="EOP-DB-POOL-THROTTLE",
            name="Downstream Connection Pool Shedding & Throttle",
            fault_domain=FaultDomain.DB_POOL_SATURATION,
            allowed_actions=[ActionType.THROTTLE_POOL, ActionType.SHED_NONCRITICAL],
            max_blast_radius_pct=0.30,
            requires_hitl=False,
            ci_verified_sha="a1b2c3d4",
            rollback_action=ActionType.SCALE_REPLICAS,
        ),
        SymptomEOP(
            eop_id="EOP-TRAFFIC-SCALE",
            name="Bounded Horizontal Replica Scale-Out",
            fault_domain=FaultDomain.TRAFFIC_SPIKE,
            allowed_actions=[ActionType.SCALE_REPLICAS, ActionType.SHED_NONCRITICAL],
            max_blast_radius_pct=0.25,
            requires_hitl=False,
            ci_verified_sha="a1b2c3d4",
            rollback_action=ActionType.SCALE_REPLICAS,
        ),
    ]
    eop_env = "sandbox" if should_seed_demo else os.getenv("SENTINEL_ENV", "staging").lower()
    for eop in starter_eops:
        reg.register_eop(eop)
        if inventory.get_verified(eop.eop_id) is None:
            inventory.register(eop.eop_id, "eop", [eop.ci_verified_sha], eop_env)

    # Seed default 3-tier demo service inventory only when running in unconfigured sandbox mode.
    if should_seed_demo:
        default_assets = [
            ("api-gateway", "service", ["a1b2c3d4", "b2c3d4e5"]),
            ("orders-service", "service", ["a1b2c3d4", "b2c3d4e5"]),
            ("orders-db", "database", ["pg16-stable"]),
            ("session-cache", "cache", ["redis7-stable"]),
        ]
        for asset_id, asset_type, shas in default_assets:
            if inventory.get_verified(asset_id) is None:
                inventory.register(asset_id, asset_type, shas, "sandbox")

    return reg
