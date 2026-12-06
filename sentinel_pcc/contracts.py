"""Frozen Layer 0 contracts and stack-on extension protocols for Sentinel-PCC."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Annotated, Literal, Protocol, runtime_checkable

from pydantic import BaseModel, Field

FiniteFloat = Annotated[float, Field(allow_inf_nan=False)]


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


def utc_normalize(dt: datetime) -> datetime:
    """Normalize a datetime to timezone-aware UTC."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class ActionTier(str, Enum):
    """DORA-aligned execution governance tier."""

    SHADOW = "shadow"
    HITL_REQUIRED = "hitl_required"
    PRE_CERTIFIED_EOP = "pre_certified_eop"


class ActionType(str, Enum):
    """Allowlisted deterministic remediation primitives (no raw shell)."""

    RESTART_SERVICE = "restart_service"
    SCALE_REPLICAS = "scale_replicas"
    ROLLBACK_SHA = "rollback_sha"
    THROTTLE_POOL = "throttle_pool"
    SHED_NONCRITICAL = "shed_noncritical"


class FaultDomain(str, Enum):
    """Symptom-indexed failure domains matching Nuclear EOP triggers."""

    OOM_LEAK = "oom_leak"
    BAD_DEPLOY_SHA = "bad_deploy_sha"
    DB_POOL_SATURATION = "db_pool_saturation"
    TRAFFIC_SPIKE = "traffic_spike"
    UNKNOWN = "unknown"


class VerdictStatus(str, Enum):
    """Deterministic outcome emitted by the Trusted Verification Kernel."""

    APPROVED_AUTO = "approved_auto"
    AWAITING_HITL = "awaiting_hitl"
    REJECTED_TAINT = "rejected_taint"
    REJECTED_CAUSAL = "rejected_causal"
    REJECTED_N1 = "rejected_n1"
    REJECTED_LATCHED = "rejected_latched"
    REJECTED_DRY_RUN = "rejected_dry_run"


class ServiceNode(BaseModel):
    """Runtime health and capacity snapshot for one service or datastore."""

    service_id: str = Field(..., min_length=1, max_length=64)
    node_type: Literal["service", "database", "cache", "gateway"] = "service"
    replicas: int = Field(..., ge=1)
    healthy_replicas: int = Field(..., ge=0)
    cpu_util: float = Field(..., ge=0.0, le=1.0, allow_inf_nan=False)
    mem_util: float = Field(..., ge=0.0, le=1.0, allow_inf_nan=False)
    p99_latency_ms: float = Field(..., ge=0.0, allow_inf_nan=False)
    error_rate: float = Field(..., ge=0.0, le=1.0, allow_inf_nan=False)
    active_connections: int = Field(0, ge=0)
    max_connections: int = Field(100, ge=1)
    current_git_sha: str = Field(..., min_length=4, max_length=64)


class ServiceEdge(BaseModel):
    """Directed runtime dependency edge (source calls target)."""

    source: str
    target: str


class CausalSpan(BaseModel):
    """Immutable OpenTelemetry/metric observation span."""

    span_id: str
    parent_span_id: str | None = None
    service_id: str
    timestamp: datetime
    metric_key: str
    metric_value: FiniteFloat
    anomaly_zscore: FiniteFloat = 0.0


class TelemetrySnapshot(BaseModel):
    """Point-in-time topology, metrics, and causal span bundle."""

    snapshot_id: str
    captured_at: datetime = Field(default_factory=utc_now)
    nodes: list[ServiceNode] = Field(..., max_length=512)
    edges: list[ServiceEdge] = Field(..., max_length=4096)
    spans: list[CausalSpan] = Field(..., max_length=4096)
    active_alerts: list[str] = Field(default_factory=list, max_length=1024)


class SignedInventoryEntry(BaseModel):
    """Signed CI/CD asset whitelist entry blocking raw-log injection."""

    asset_id: str = Field(..., pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$")
    asset_type: Literal["service", "deployment", "database", "cache", "eop"]
    allowed_git_shas: list[str] = Field(default_factory=list)
    environment: Literal["sandbox", "staging", "prod"] = "sandbox"
    signature: str = Field(..., min_length=8)


class RemediationIntent(BaseModel):
    """Typed, shell-free action proposal bound strictly to inventory IDs."""

    target_id: str = Field(..., min_length=2, max_length=64)
    eop_id: str = Field(..., min_length=2, max_length=64)
    action_type: ActionType
    target_git_sha: str | None = None
    replica_delta: int = Field(0, ge=-4, le=10)
    shed_pct: float = Field(0.0, ge=0.0, le=0.5, allow_inf_nan=False)
    estimated_load_shift_pct: float = Field(0.0, ge=0.0, le=1.0, allow_inf_nan=False)
    pre_signed_rollback_token: str = Field(..., min_length=6)


class CausalProofBundle(BaseModel):
    """Structured proof certificate emitted by the untrusted GenAI plane."""

    incident_id: str
    fault_domain: FaultDomain
    root_service_id: str
    symptom_service_id: str
    causal_path: list[str] = Field(..., min_length=1, max_length=64)
    cited_span_ids: list[str] = Field(..., min_length=1, max_length=128)
    cited_metric_keys: list[str] = Field(..., min_length=1, max_length=128)
    summary: str = Field(..., max_length=1000)
    intent: RemediationIntent
    ai_model: str = "deterministic-fallback"
    retry_count: int = Field(0, ge=0, le=2)


class SymptomEOP(BaseModel):
    """Pre-certified symptom-based Emergency Operating Procedure (DORA Art. 17)."""

    eop_id: str
    name: str
    fault_domain: FaultDomain
    allowed_actions: list[ActionType]
    max_blast_radius_pct: float = Field(0.25, gt=0.0, le=1.0)
    requires_hitl: bool = False
    ci_verified_sha: str
    rollback_action: ActionType


class N1CapacityResult(BaseModel):
    """Outcome of the Power-Grid N-1 capacity & connection-pool solver."""

    passed: bool
    stale_telemetry: bool = False
    telemetry_age_sec: FiniteFloat
    alpha_derating: FiniteFloat
    min_post_action_headroom: FiniteFloat
    projected_db_pool_ratio: FiniteFloat
    bottleneck_service: str | None = None
    reason: str


class EvalScorecard(BaseModel):
    """Deterministic TRIVORA Sec 5.1 evaluation of AI-emitted proof bundles."""

    causal_path_valid: bool
    citation_grounding_score: float = Field(..., ge=0.0, le=1.0, allow_inf_nan=False)
    taint_integrity_pass: bool
    n1_safety_pass: bool
    overall_eval_score: float = Field(..., ge=0.0, le=1.0, allow_inf_nan=False)


class LatchStatus(BaseModel):
    """Erlang MaxR/MaxT anti-masking recurrence latch state."""

    tripped: bool
    key: str
    occurrences_in_window: int
    max_r: int
    window_sec: int
    escalate_defect_pr: bool = False


class VerificationVerdict(BaseModel):
    """Final audited decision emitted by TrustedVerificationKernel."""

    verdict_id: str
    incident_id: str
    status: VerdictStatus
    approved_to_execute: bool
    requires_hitl: bool
    eval_scorecard: EvalScorecard
    n1_result: N1CapacityResult
    latch_status: LatchStatus
    reasons: list[str]
    proof_card_3line: list[str] = Field(..., min_length=3, max_length=3)
    ledger_entry_hmac: str
    verified_latency_ms: FiniteFloat


class PoEMLedgerEntry(BaseModel):
    """Tamper-evident Proof-of-Execution Memory ledger row."""

    seq: int
    timestamp: datetime
    incident_id: str
    event_type: str
    cpb_hash: str
    verdict_status: str
    prev_hmac: str
    entry_hmac: str


class VerificationRequest(BaseModel):
    """API payload for POST /api/v1/verify."""

    bundle: CausalProofBundle
    snapshot: TelemetrySnapshot


@runtime_checkable
class TelemetrySource(Protocol):
    """Stack-on protocol for Wave 1 OTel/Prometheus telemetry collectors."""

    def fetch_snapshot(self) -> TelemetrySnapshot: ...


@runtime_checkable
class AIInvestigator(Protocol):
    """Stack-on protocol for Wave 1 untrusted GenAI CPB investigators."""

    def investigate(self, snapshot: TelemetrySnapshot, incident_id: str) -> CausalProofBundle: ...


@runtime_checkable
class RecoveryActuator(Protocol):
    """Stack-on protocol for Wave 1 Docker/K8s dry-run & execution adapters."""

    def dry_run(self, intent: RemediationIntent) -> tuple[bool, str]: ...
    def execute(self, intent: RemediationIntent) -> tuple[bool, str]: ...


@runtime_checkable
class EvalHook(Protocol):
    """Stack-on protocol for post-verdict exporters (DORA Art. 19, Slack HITL)."""

    def on_verdict(self, verdict: VerificationVerdict, bundle: CausalProofBundle) -> None: ...
