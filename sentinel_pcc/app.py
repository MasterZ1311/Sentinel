"""FastAPI Control Plane entrypoint for Sentinel-PCC Layer 0 Base Solution."""

from __future__ import annotations

import hmac
import os
from dataclasses import dataclass

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from sentinel_pcc.contracts import (
    PoEMLedgerEntry,
    SignedInventoryEntry,
    SymptomEOP,
    VerificationRequest,
    VerificationVerdict,
)
from sentinel_pcc.extensions import ExtensionRegistry, build_default_registry
from sentinel_pcc.latch import ErlangRecurrenceLatch
from sentinel_pcc.ledger import PoEMLedger
from sentinel_pcc.taint import SignedInventoryRegistry, TaintValidationError
from sentinel_pcc.tvk import TrustedVerificationKernel

_DEV_HMAC_DEFAULT = "dev-local-change-in-prod-32bytes"
_DEV_CP_TOKEN_DEFAULT = "dev-control-plane-token"


def resolve_control_plane_token() -> str:
    """Resolve control plane auth token, failing closed if missing/default in prod."""
    env = os.getenv("SENTINEL_ENV", "sandbox").lower()
    token = os.getenv("SENTINEL_CONTROL_PLANE_TOKEN", _DEV_CP_TOKEN_DEFAULT)
    if env == "prod" and (not token or token == _DEV_CP_TOKEN_DEFAULT):
        raise RuntimeError("SENTINEL_CONTROL_PLANE_TOKEN must be set explicitly in prod")
    return token


def verify_control_plane_token(provided: str | None) -> bool:
    """Constant-time check for X-Control-Plane-Token header."""
    if not provided:
        return False
    expected = resolve_control_plane_token()
    return hmac.compare_digest(provided, expected)


@dataclass
class KernelState:
    """Container holding wired Layer 0 kernel components for stacking and testing."""

    inventory: SignedInventoryRegistry
    registry: ExtensionRegistry
    ledger: PoEMLedger
    latch: ErlangRecurrenceLatch
    tvk: TrustedVerificationKernel


class RegisterInventoryRequest(BaseModel):
    """Request schema for signing and registering a trusted asset."""

    asset_id: str = Field(..., min_length=2, max_length=64)
    asset_type: str
    allowed_git_shas: list[str] = Field(default_factory=list)
    environment: str = "sandbox"


def build_kernel_state(
    hmac_secret: str | None = None,
    ledger_path: str | None = None,
) -> KernelState:
    """Initialize wired Layer 0 Base Solution dependencies."""
    secret = hmac_secret or os.getenv("SENTINEL_HMAC_SECRET", _DEV_HMAC_DEFAULT)
    if os.getenv("SENTINEL_ENV", "sandbox").lower() == "prod" and secret == _DEV_HMAC_DEFAULT:
        raise RuntimeError("SENTINEL_HMAC_SECRET must be set explicitly in prod")
    db_path = ledger_path or os.getenv("SENTINEL_LEDGER_PATH", ":memory:")
    alpha = float(os.getenv("SENTINEL_N1_ALPHA", "0.75"))
    ttl = float(os.getenv("SENTINEL_TELEMETRY_TTL_SEC", "10.0"))
    max_r = int(os.getenv("SENTINEL_LATCH_MAX_R", "3"))
    win_sec = int(os.getenv("SENTINEL_LATCH_WINDOW_SEC", "300"))

    inventory = SignedInventoryRegistry(secret)
    registry = build_default_registry(inventory)
    ledger = PoEMLedger(db_path=db_path, hmac_secret=secret)
    latch = ErlangRecurrenceLatch(max_r=max_r, window_sec=win_sec)
    tvk = TrustedVerificationKernel(
        inventory=inventory,
        registry=registry,
        ledger=ledger,
        latch=latch,
        alpha=alpha,
        ttl_seconds=ttl,
    )
    return KernelState(
        inventory=inventory,
        registry=registry,
        ledger=ledger,
        latch=latch,
        tvk=tvk,
    )


def create_app(state: KernelState | None = None) -> FastAPI:
    """Construct FastAPI application around frozen Layer 0 contracts."""
    ks = state or build_kernel_state()
    app = FastAPI(
        title="Sentinel-PCC Control Plane (Layer 0 Base)",
        version="0.1.0",
        description="Zero-LLM Trusted Verification Kernel & PoEM Ledger for TRIVORA 2026",
    )
    app.state.kernel = ks

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "kernel": "sentinel-pcc-tvk", "version": "0.1.0"}

    @app.get("/api/v1/inventory", response_model=list[SignedInventoryEntry])
    def list_inventory() -> list[SignedInventoryEntry]:
        return ks.inventory.list_entries()

    @app.post("/api/v1/inventory", response_model=SignedInventoryEntry)
    def register_inventory(
        req: RegisterInventoryRequest,
        x_control_plane_token: str | None = Header(default=None, alias="X-Control-Plane-Token"),
    ) -> SignedInventoryEntry:
        if not verify_control_plane_token(x_control_plane_token):
            raise HTTPException(status_code=401, detail="invalid or missing X-Control-Plane-Token")
        if req.asset_type not in ("service", "deployment", "database", "cache", "eop"):
            raise HTTPException(status_code=400, detail="invalid asset_type")
        if req.environment not in ("sandbox", "staging", "prod"):
            raise HTTPException(status_code=400, detail="invalid environment")
        if ks.inventory.get_verified(req.asset_id) is not None:
            raise HTTPException(status_code=409, detail="asset already registered; overwrite forbidden")
        try:
            return ks.inventory.register(
                asset_id=req.asset_id,
                asset_type=req.asset_type,
                allowed_git_shas=req.allowed_git_shas,
                environment=req.environment,
            )
        except (TaintValidationError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/v1/eops", response_model=list[SymptomEOP])
    def list_eops() -> list[SymptomEOP]:
        return ks.registry.list_eops()

    @app.post("/api/v1/verify", response_model=VerificationVerdict)
    def verify_bundle(
        req: VerificationRequest,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> VerificationVerdict:
        try:
            return ks.tvk.verify(
                bundle=req.bundle,
                snapshot=req.snapshot,
                idempotency_key=idempotency_key,
            )
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.get("/api/v1/ledger", response_model=list[PoEMLedgerEntry])
    def get_ledger(incident_id: str | None = None) -> list[PoEMLedgerEntry]:
        return ks.ledger.list_entries(incident_id=incident_id)

    @app.get("/api/v1/ledger/verify")
    def verify_ledger_chain() -> dict[str, object]:
        valid, errors = ks.ledger.verify_chain()
        return {"chain_valid": valid, "errors": errors}

    @app.get("/api/v1/eval-summary")
    def get_eval_summary() -> dict[str, float | int]:
        return ks.tvk.eval_summary()

    @app.get("/api/v1/extensions")
    def get_extensions() -> dict[str, list[str]]:
        return ks.registry.summary()

    from sentinel_pcc.wiring import wire_control_plane

    wire_control_plane(app, ks)
    return app


app = create_app()
