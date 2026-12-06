"""Pydantic request schemas and shared helpers for Sentinel-PCC orchestrator APIs."""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, Field

from sentinel_pcc.contracts import ActionType, FaultDomain, TelemetrySnapshot
from sentinel_pcc.runtime_caps import env_flag as _env_flag


class DemoTriggerRequest(BaseModel):
    """Payload for POST /api/v1/demo/trigger."""

    scenario: Literal[
        "oom_leak",
        "bad_deploy_sha",
        "db_pool_saturation",
        "ai_oops_poison",
        "traffic_spike",
        "repeat_oom_latch",
    ]
    fast_hold: bool = True
    propose_unsafe_restart: bool | None = None
    auto_fallback: bool = False
    sticky_fault: bool = False


class HitlApproveRequest(BaseModel):
    """Payload for POST /api/v1/incidents/{verdict_id}/approve."""

    operator: str = Field(
        default="sre-oncall",
        min_length=1,
        max_length=64,
        pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._@-]{0,63}$",
    )
    fast_hold: bool = True
    async_hold: bool | None = None
    hitl_token: str | None = Field(default=None, min_length=16, max_length=256)
    mfa_code: str | None = Field(default=None, max_length=16)


class HitlRejectRequest(BaseModel):
    """Payload for POST /api/v1/incidents/{verdict_id}/reject."""

    operator: str = Field(
        default="sre-oncall",
        min_length=1,
        max_length=64,
        pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._@-]{0,63}$",
    )
    reason: str = Field(default="Operator vetoed via 3-Line HITL Proof Card", max_length=300)


class MonitorScanRequest(BaseModel):
    """Payload for POST /api/v1/monitor/scan."""

    fast_hold: bool = True
    async_hold: bool | None = None


class TelemetryIngestRequest(BaseModel):
    """Payload for POST /api/v1/telemetry/ingest."""

    snapshot: TelemetrySnapshot
    auto_heal: bool = False
    fast_hold: bool = False


class SimulateRequest(BaseModel):
    """Payload for non-mutating POST /api/v1/simulate What-If gate verification."""

    target_id: str = Field(..., min_length=1, max_length=64)
    action_type: ActionType = ActionType.RESTART_SERVICE
    fault_domain: FaultDomain = FaultDomain.OOM_LEAK
    eop_id: str | None = Field(default=None, max_length=64)
    target_git_sha: str | None = Field(default=None, max_length=64)
    replica_delta: int = Field(default=0, ge=-4, le=10)
    shed_pct: float = Field(default=0.0, ge=0.0, le=0.5)
    estimated_load_shift_pct: float | None = Field(default=None, ge=0.0, le=1.0)
    summary: str = Field(
        default="Operator What-If simulation against current live telemetry.",
        max_length=500,
    )
    synthetic_anomaly: bool = True
    refresh_timestamp: bool = True


def _sanitize_operator_reason(reason: str) -> str:
    cleaned = re.sub(r"[\r\n\x00]+", " ", reason).strip()
    return (cleaned or "Operator vetoed via 3-Line HITL Proof Card")[:300]
