"""Sentinel-PCC Layer 0 Base Solution & Plug-and-Play Operations Airlock."""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from sentinel_pcc.chaos import (
        ChaosAbortCriteria,
        ChaosExperimentSpec,
        ChaosGameDayRunner,
        calculate_blast_radius,
    )
    from sentinel_pcc.contracts import (
        ActionTier,
        ActionType,
        CausalProofBundle,
        CausalSpan,
        EvalScorecard,
        FaultDomain,
        LatchStatus,
        N1CapacityResult,
        PoEMLedgerEntry,
        RemediationIntent,
        ServiceEdge,
        ServiceNode,
        SignedInventoryEntry,
        SymptomEOP,
        TelemetrySnapshot,
        VerdictStatus,
        VerificationRequest,
        VerificationVerdict,
    )
    from sentinel_pcc.extensions import ExtensionRegistry, build_default_registry
    from sentinel_pcc.latch import ErlangRecurrenceLatch
    from sentinel_pcc.ledger import PoEMLedger
    from sentinel_pcc.plugin import (
        GuardrailConfig,
        PushTelemetryAdapter,
        SentinelAirlock,
        SentinelConfig,
        ServiceSpec,
        WebhookActuatorClient,
        create_airlock,
        verify_webhook_signature,
    )
    from sentinel_pcc.resilience import (
        BulkheadPool,
        ResilienceCoordinator,
        TargetCircuitBreaker,
    )
    from sentinel_pcc.slo import (
        SLOBudgetStatus,
        SLOPolicyEngine,
        SLOSpec,
        generate_promql_rules,
    )
    from sentinel_pcc.taint import SignedInventoryRegistry
    from sentinel_pcc.telemetry.adapters import (
        normalize_alertmanager_payload,
        normalize_otlp_payload,
        normalize_simple_metrics_payload,
        normalize_telemetry_payload,
    )
    from sentinel_pcc.tvk import TrustedVerificationKernel

_EXPORT_MAP: dict[str, str] = {
    "ChaosAbortCriteria": "sentinel_pcc.chaos",
    "ChaosExperimentSpec": "sentinel_pcc.chaos",
    "ChaosGameDayRunner": "sentinel_pcc.chaos",
    "calculate_blast_radius": "sentinel_pcc.chaos",
    "ActionTier": "sentinel_pcc.contracts",
    "ActionType": "sentinel_pcc.contracts",
    "CausalProofBundle": "sentinel_pcc.contracts",
    "CausalSpan": "sentinel_pcc.contracts",
    "EvalScorecard": "sentinel_pcc.contracts",
    "FaultDomain": "sentinel_pcc.contracts",
    "LatchStatus": "sentinel_pcc.contracts",
    "N1CapacityResult": "sentinel_pcc.contracts",
    "PoEMLedgerEntry": "sentinel_pcc.contracts",
    "RemediationIntent": "sentinel_pcc.contracts",
    "ServiceEdge": "sentinel_pcc.contracts",
    "ServiceNode": "sentinel_pcc.contracts",
    "SignedInventoryEntry": "sentinel_pcc.contracts",
    "SymptomEOP": "sentinel_pcc.contracts",
    "TelemetrySnapshot": "sentinel_pcc.contracts",
    "VerdictStatus": "sentinel_pcc.contracts",
    "VerificationRequest": "sentinel_pcc.contracts",
    "VerificationVerdict": "sentinel_pcc.contracts",
    "ExtensionRegistry": "sentinel_pcc.extensions",
    "build_default_registry": "sentinel_pcc.extensions",
    "ErlangRecurrenceLatch": "sentinel_pcc.latch",
    "PoEMLedger": "sentinel_pcc.ledger",
    "GuardrailConfig": "sentinel_pcc.plugin",
    "PushTelemetryAdapter": "sentinel_pcc.plugin",
    "SentinelAirlock": "sentinel_pcc.plugin",
    "SentinelConfig": "sentinel_pcc.plugin",
    "ServiceSpec": "sentinel_pcc.plugin",
    "WebhookActuatorClient": "sentinel_pcc.plugin",
    "create_airlock": "sentinel_pcc.plugin",
    "verify_webhook_signature": "sentinel_pcc.plugin",
    "BulkheadPool": "sentinel_pcc.resilience",
    "ResilienceCoordinator": "sentinel_pcc.resilience",
    "TargetCircuitBreaker": "sentinel_pcc.resilience",
    "SLOBudgetStatus": "sentinel_pcc.slo",
    "SLOPolicyEngine": "sentinel_pcc.slo",
    "SLOSpec": "sentinel_pcc.slo",
    "generate_promql_rules": "sentinel_pcc.slo",
    "SignedInventoryRegistry": "sentinel_pcc.taint",
    "normalize_alertmanager_payload": "sentinel_pcc.telemetry.adapters",
    "normalize_otlp_payload": "sentinel_pcc.telemetry.adapters",
    "normalize_simple_metrics_payload": "sentinel_pcc.telemetry.adapters",
    "normalize_telemetry_payload": "sentinel_pcc.telemetry.adapters",
    "TrustedVerificationKernel": "sentinel_pcc.tvk",
}

__all__ = [
    "ActionTier",
    "ActionType",
    "BulkheadPool",
    "CausalProofBundle",
    "CausalSpan",
    "ChaosAbortCriteria",
    "ChaosExperimentSpec",
    "ChaosGameDayRunner",
    "ErlangRecurrenceLatch",
    "EvalScorecard",
    "ExtensionRegistry",
    "FaultDomain",
    "GuardrailConfig",
    "LatchStatus",
    "N1CapacityResult",
    "PoEMLedger",
    "PoEMLedgerEntry",
    "PushTelemetryAdapter",
    "RemediationIntent",
    "ResilienceCoordinator",
    "SLOBudgetStatus",
    "SLOPolicyEngine",
    "SLOSpec",
    "SentinelAirlock",
    "SentinelConfig",
    "ServiceEdge",
    "ServiceNode",
    "ServiceSpec",
    "SignedInventoryEntry",
    "SignedInventoryRegistry",
    "SymptomEOP",
    "TargetCircuitBreaker",
    "TelemetrySnapshot",
    "TrustedVerificationKernel",
    "VerdictStatus",
    "VerificationRequest",
    "VerificationVerdict",
    "WebhookActuatorClient",
    "build_default_registry",
    "calculate_blast_radius",
    "create_airlock",
    "generate_promql_rules",
    "normalize_alertmanager_payload",
    "normalize_otlp_payload",
    "normalize_simple_metrics_payload",
    "normalize_telemetry_payload",
    "verify_webhook_signature",
]


def __getattr__(name: str) -> Any:
    mod_path = _EXPORT_MAP.get(name)
    if mod_path is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod = importlib.import_module(mod_path)
    value = getattr(mod, name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
