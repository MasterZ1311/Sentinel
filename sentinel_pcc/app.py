"""FastAPI Control Plane entrypoint for Sentinel-PCC Layer 0 Base Solution."""

from __future__ import annotations

import hmac
import math
import os
import threading
import time
from collections import OrderedDict, deque
from contextlib import asynccontextmanager
from dataclasses import dataclass

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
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
from sentinel_pcc.remediation.actuator import strict_secrets_required
from sentinel_pcc.taint import SignedInventoryRegistry, TaintValidationError
from sentinel_pcc.tvk import TrustedVerificationKernel

_DEV_HMAC_DEFAULT = "dev-local-change-in-prod-32bytes"
_DEV_CP_TOKEN_DEFAULT = "dev-control-plane-token"
_DEV_CORS_ORIGINS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:4173",
    "http://127.0.0.1:4173",
    "http://localhost:8000",
    "http://127.0.0.1:8000",
]
_MUTATING_PATH_PREFIXES = (
    "/api/v1/verify",
    "/api/v1/inventory",
    "/api/v1/demo/",
    "/api/v1/incidents/",
)


class _SlidingWindowRateLimiter:
    """Bounded per-client sliding-window rate limiter for mutating control-plane endpoints."""

    def __init__(self, max_requests: int = 30, window_sec: float = 10.0, max_clients: int = 4096) -> None:
        self.max_requests = max(1, int(max_requests))
        self.window_sec = max(0.5, float(window_sec))
        self.max_clients = max(64, int(max_clients))
        self._lock = threading.Lock()
        self._buckets: OrderedDict[str, deque[float]] = OrderedDict()

    def allow(self, key: str) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - self.window_sec
        with self._lock:
            dq = self._buckets.get(key)
            if dq is None:
                dq = deque()
                self._buckets[key] = dq
            else:
                self._buckets.move_to_end(key)
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= self.max_requests:
                retry_after = max(1, math.ceil(dq[0] + self.window_sec - now))
                return (False, retry_after)
            dq.append(now)
            while len(self._buckets) > self.max_clients:
                self._buckets.popitem(last=False)
            return (True, 0)


def resolve_cors_origins() -> list[str]:
    """Resolve allowed CORS origins (explicit env override, or local Vite/preview in non-prod)."""
    raw = os.getenv("SENTINEL_CORS_ORIGINS", "").strip()
    if raw:
        return [o.strip() for o in raw.split(",") if o.strip()]
    if os.getenv("SENTINEL_ENV", "sandbox").lower() == "prod":
        return []
    return list(_DEV_CORS_ORIGINS)


def resolve_control_plane_token() -> str:
    """Resolve control plane auth token, failing closed if missing/default in prod or strict mode."""
    token = os.getenv("SENTINEL_CONTROL_PLANE_TOKEN", _DEV_CP_TOKEN_DEFAULT)
    if strict_secrets_required() and (not token or token == _DEV_CP_TOKEN_DEFAULT):
        raise RuntimeError("SENTINEL_CONTROL_PLANE_TOKEN must be set explicitly in strict mode")
    return token


def verify_control_plane_token(provided: str | None) -> bool:
    """Constant-time check for X-Control-Plane-Token header."""
    if not provided:
        return False
    expected = resolve_control_plane_token()
    return hmac.compare_digest(provided, expected)


def require_read_auth_if_configured(provided: str | None) -> None:
    """Enforce ``X-Control-Plane-Token`` on reads when ``SENTINEL_REQUIRE_AUTH_FOR_READS`` is enabled."""
    if os.getenv("SENTINEL_REQUIRE_AUTH_FOR_READS", "").lower() in ("1", "true", "yes"):
        if not verify_control_plane_token(provided):
            raise HTTPException(status_code=401, detail="invalid or missing X-Control-Plane-Token")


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
    if strict_secrets_required() and secret == _DEV_HMAC_DEFAULT:
        raise RuntimeError("SENTINEL_HMAC_SECRET must be set explicitly in strict mode")
    db_path = ledger_path or os.getenv("SENTINEL_LEDGER_PATH", ":memory:")
    alpha = float(os.getenv("SENTINEL_N1_ALPHA", "0.75"))
    ttl = float(os.getenv("SENTINEL_TELEMETRY_TTL_SEC", "10.0"))
    max_r = int(os.getenv("SENTINEL_LATCH_MAX_R", "3"))
    win_sec = int(os.getenv("SENTINEL_LATCH_WINDOW_SEC", "300"))

    inventory = SignedInventoryRegistry(secret, db_path=db_path)
    registry = build_default_registry(inventory)
    ledger = PoEMLedger(db_path=db_path, hmac_secret=secret)
    latch = ErlangRecurrenceLatch(max_r=max_r, window_sec=win_sec, db_path=db_path)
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

    @asynccontextmanager
    async def _lifespan(fast_app: FastAPI):
        orch = getattr(fast_app.state, "orchestrator", None)
        if orch is not None and hasattr(orch, "start_monitor"):
            orch.start_monitor()
        try:
            yield
        finally:
            if orch is not None and hasattr(orch, "stop_monitor"):
                orch.stop_monitor()
            if orch is not None and hasattr(orch, "close"):
                orch.close()
            ks.inventory.close()
            ks.latch.close()
            ks.ledger.close()

    app = FastAPI(
        title="Sentinel-PCC Control Plane (Layer 0 Base)",
        version="0.1.0",
        description="Zero-LLM Trusted Verification Kernel & PoEM Ledger for TRIVORA 2026",
        lifespan=_lifespan,
    )
    app.state.kernel = ks

    cors_origins = resolve_cors_origins()
    if cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=cors_origins,
            allow_credentials=False,
            allow_methods=["GET", "POST", "OPTIONS"],
            allow_headers=["Content-Type", "X-Control-Plane-Token", "Idempotency-Key"],
        )

    limiter = _SlidingWindowRateLimiter(
        max_requests=int(os.getenv("SENTINEL_RATE_LIMIT_MAX", "30")),
        window_sec=float(os.getenv("SENTINEL_RATE_LIMIT_WINDOW_SEC", "10.0")),
    )

    @app.middleware("http")
    async def mutating_rate_limit_middleware(request: Request, call_next):
        if request.method == "POST" and any(request.url.path.startswith(p) for p in _MUTATING_PATH_PREFIXES):
            client_ip = request.client.host if request.client else "unknown"
            bucket_key = f"{client_ip}:{request.url.path.rsplit('/', 1)[0]}"
            allowed, retry_after = limiter.allow(bucket_key)
            if not allowed:
                return JSONResponse(
                    status_code=429,
                    content={"detail": "rate_limit_exceeded"},
                    headers={"Retry-After": str(retry_after)},
                )
        return await call_next(request)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {
            "status": "ok",
            "kernel": "sentinel-pcc-tvk",
            "version": "0.1.0",
            "environment": os.getenv("SENTINEL_ENV", "sandbox").lower(),
        }

    @app.get("/api/v1/inventory", response_model=list[SignedInventoryEntry])
    def list_inventory(
        x_control_plane_token: str | None = Header(default=None, alias="X-Control-Plane-Token"),
    ) -> list[SignedInventoryEntry]:
        require_read_auth_if_configured(x_control_plane_token)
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
    def list_eops(
        x_control_plane_token: str | None = Header(default=None, alias="X-Control-Plane-Token"),
    ) -> list[SymptomEOP]:
        require_read_auth_if_configured(x_control_plane_token)
        return ks.registry.list_eops()

    @app.post("/api/v1/verify", response_model=VerificationVerdict)
    def verify_bundle(
        req: VerificationRequest,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> VerificationVerdict:
        try:
            verdict = ks.tvk.verify(
                bundle=req.bundle,
                snapshot=req.snapshot,
                idempotency_key=idempotency_key,
            )
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        orch = getattr(app.state, "orchestrator", None)
        if orch is not None and hasattr(orch, "record_external_verification"):
            orch.record_external_verification(req.bundle, verdict, req.snapshot)
        return verdict

    @app.get("/api/v1/ledger", response_model=list[PoEMLedgerEntry])
    def get_ledger(
        incident_id: str | None = None,
        x_control_plane_token: str | None = Header(default=None, alias="X-Control-Plane-Token"),
    ) -> list[PoEMLedgerEntry]:
        require_read_auth_if_configured(x_control_plane_token)
        return ks.ledger.list_entries(incident_id=incident_id)

    @app.get("/api/v1/ledger/verify")
    def verify_ledger_chain(
        x_control_plane_token: str | None = Header(default=None, alias="X-Control-Plane-Token"),
    ) -> dict[str, object]:
        require_read_auth_if_configured(x_control_plane_token)
        valid, errors = ks.ledger.verify_chain()
        return {"chain_valid": valid, "errors": errors}

    @app.get("/api/v1/eval-summary")
    def get_eval_summary(
        x_control_plane_token: str | None = Header(default=None, alias="X-Control-Plane-Token"),
    ) -> dict[str, float | int]:
        require_read_auth_if_configured(x_control_plane_token)
        return ks.tvk.eval_summary()

    @app.get("/api/v1/extensions")
    def get_extensions(
        x_control_plane_token: str | None = Header(default=None, alias="X-Control-Plane-Token"),
    ) -> dict[str, list[str]]:
        require_read_auth_if_configured(x_control_plane_token)
        return ks.registry.summary()

    from sentinel_pcc.wiring import wire_control_plane

    wire_control_plane(app, ks)
    return app


app = create_app()
