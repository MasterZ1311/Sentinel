"""FastAPI Control Plane entrypoint for Sentinel-PCC Layer 0 Base Solution."""

from __future__ import annotations

import base64
import hashlib
import hmac
import math
import os
import struct
import threading
import time
from collections import OrderedDict, deque
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Request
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
from sentinel_pcc.remediation.actuator import strict_secrets_required, validate_secret
from sentinel_pcc.runtime_caps import env_flag, inspect_runtime_capabilities, read_auth_enabled
from sentinel_pcc.taint import SignedInventoryRegistry, TaintValidationError
from sentinel_pcc.telemetry.live_host import RuntimeRequestTracker
from sentinel_pcc.tvk import TrustedVerificationKernel

_STRICT_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
    "worker-src 'self'; manifest-src 'self'; "
    "frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'"
)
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
    "/api/v1/monitor/",
    "/api/v1/simulate",
    "/api/v1/chaos/",
    "/api/v1/slos",
    "/api/v1/resilience/",
)
_INGEST_PATH_PREFIX = "/api/v1/telemetry/ingest"
_DEFAULT_MAX_BODY_BYTES = 2 * 1024 * 1024  # 2 MiB

_TOTP_LOCK = threading.Lock()
_USED_TOTP_CODES: OrderedDict[tuple[str, int, str], float] = OrderedDict()
_MAX_USED_TOTP_CODES = 4096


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


def resolve_cors_origin_regex() -> str | None:
    """Allow dynamic loopback ports for local multi-port dev/PWA testing outside prod."""
    if os.getenv("SENTINEL_CORS_ORIGINS", "").strip():
        return None
    if os.getenv("SENTINEL_ENV", "sandbox").lower() == "prod":
        return None
    return r"^https?://(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$"


def resolve_csp_header() -> str:
    """Build strict Content-Security-Policy with safe local/configured connect-src origins."""
    connect_sources = ["'self'"]
    if os.getenv("SENTINEL_ENV", "sandbox").lower() != "prod":
        connect_sources.extend(["http://127.0.0.1:*", "http://localhost:*"])
    for extra in (
        os.getenv("SENTINEL_CSP_CONNECT_ORIGINS", "").split(",")
        + os.getenv("SENTINEL_CORS_ORIGINS", "").split(",")
    ):
        cand = extra.strip()
        if cand.startswith(("http://", "https://")) and cand not in connect_sources:
            connect_sources.append(cand)
    connect_directive = " ".join(connect_sources)
    return (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        f"img-src 'self' data:; font-src 'self'; connect-src {connect_directive}; "
        "worker-src 'self'; manifest-src 'self'; "
        "frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'"
    )


def _read_secret_source(env_var: str, file_env_var: str) -> str | None:
    file_path = os.getenv(file_env_var, "").strip()
    if file_path:
        p = Path(file_path)
        if not p.is_file():
            raise RuntimeError(f"{file_env_var} points to missing file: {file_path}")
        return p.read_text(encoding="utf-8").strip()
    return os.getenv(env_var)


def _resolve_token_set(
    env_var: str,
    file_env_var: str,
    *,
    default_value: str | None = None,
    required: bool = True,
) -> tuple[str, ...]:
    raw = _read_secret_source(env_var, file_env_var)
    if raw is None:
        if not required:
            return ()
        raw = default_value if default_value is not None else ""
    candidates = [part.strip() for part in raw.split(",") if part.strip()]
    if not candidates:
        if not required:
            # validate_secret will still fail closed only when called for required secrets
            return ()
        validated = validate_secret(env_var, "", default_value=default_value)
        return (validated,) if validated else ()
    validated_tokens: list[str] = []
    for tok in candidates:
        res = validate_secret(env_var, tok, default_value=default_value)
        if res:
            validated_tokens.append(res)
    return tuple(validated_tokens)


def resolve_control_plane_tokens() -> tuple[str, ...]:
    """Resolve active and grace-period operator control-plane tokens (comma-separated or file-backed)."""
    return _resolve_token_set(
        "SENTINEL_CONTROL_PLANE_TOKEN",
        "SENTINEL_CONTROL_PLANE_TOKEN_FILE",
        default_value=_DEV_CP_TOKEN_DEFAULT,
        required=True,
    )


def resolve_ingest_tokens() -> tuple[str, ...]:
    """Resolve optional collector-only telemetry ingestion tokens."""
    return _resolve_token_set(
        "SENTINEL_INGEST_TOKEN",
        "SENTINEL_INGEST_TOKEN_FILE",
        default_value=None,
        required=False,
    )


def resolve_approver_tokens() -> tuple[str, ...]:
    """Resolve optional separate human-approver tokens for HITL sign-off."""
    return _resolve_token_set(
        "SENTINEL_APPROVER_TOKEN",
        "SENTINEL_APPROVER_TOKEN_FILE",
        default_value=None,
        required=False,
    )


def resolve_control_plane_token() -> str:
    """Resolve primary control plane auth token, failing closed if missing/weak/default in prod or strict mode."""
    tokens = resolve_control_plane_tokens()
    return tokens[0] if tokens else ""


def _matches_any_token(provided: str | None, candidates: tuple[str, ...]) -> bool:
    if not provided or not candidates:
        return False
    matched = False
    for expected in candidates:
        if hmac.compare_digest(provided, expected):
            matched = True
    return matched


def verify_control_plane_token(provided: str | None) -> bool:
    """Constant-time check for X-Control-Plane-Token against active operator/approver tokens."""
    if not provided:
        return False
    op_ok = _matches_any_token(provided, resolve_control_plane_tokens())
    app_ok = _matches_any_token(provided, resolve_approver_tokens())
    return op_ok or app_ok


def resolve_auth_scope(provided: str | None) -> str | None:
    """Return verified role scope: 'approver', 'operator', 'ingest', or None."""
    if not provided:
        return None
    if _matches_any_token(provided, resolve_approver_tokens()):
        return "approver"
    if _matches_any_token(provided, resolve_control_plane_tokens()):
        return "operator"
    if _matches_any_token(provided, resolve_ingest_tokens()):
        return "ingest"
    return None


def _decode_totp_secret(secret_b32: str) -> bytes | None:
    if not secret_b32:
        return None
    try:
        padded = secret_b32.strip().upper().replace(" ", "")
        padded += "=" * ((8 - len(padded) % 8) % 8)
        return base64.b32decode(padded, casefold=True)
    except Exception:
        return None


def _matched_totp_step(
    secret_b32: str,
    code: str | None,
    *,
    now_epoch: float | None = None,
    window: int = 1,
    step_sec: int = 30,
) -> tuple[str, int, str] | None:
    if not code:
        return None
    cleaned = code.strip().replace(" ", "")
    if not cleaned.isdigit() or len(cleaned) != 6:
        return None
    key = _decode_totp_secret(secret_b32)
    if key is None:
        return None
    ts = time.time() if now_epoch is None else float(now_epoch)
    counter = int(ts // max(1, step_sec))
    secret_hash = hashlib.sha256(key).hexdigest()[:24]
    matched_step: int | None = None
    for offset in range(-abs(window), abs(window) + 1):
        step = max(0, counter + offset)
        msg = struct.pack(">Q", step)
        digest = hmac.new(key, msg, hashlib.sha1).digest()
        pos = digest[-1] & 0x0F
        binary = struct.unpack(">I", digest[pos : pos + 4])[0] & 0x7FFFFFFF
        otp = f"{binary % 1_000_000:06d}"
        if hmac.compare_digest(cleaned, otp):
            matched_step = step
    if matched_step is None:
        return None
    return (secret_hash, matched_step, cleaned)


def verify_totp_code(
    secret_b32: str,
    code: str | None,
    *,
    now_epoch: float | None = None,
    window: int = 1,
    step_sec: int = 30,
    check_replay: bool = False,
    consume: bool = False,
) -> bool:
    """Verify an RFC 6238 6-digit TOTP code against a Base32 shared secret."""
    matched = _matched_totp_step(
        secret_b32,
        code,
        now_epoch=now_epoch,
        window=window,
        step_sec=step_sec,
    )
    if matched is None:
        return False
    if not check_replay and not consume:
        return True
    now_ts = time.time() if now_epoch is None else float(now_epoch)
    ttl = max(60.0, float(step_sec) * (abs(window) * 2 + 2))
    with _TOTP_LOCK:
        stale = [k for k, exp in _USED_TOTP_CODES.items() if exp <= now_ts]
        for k in stale:
            _USED_TOTP_CODES.pop(k, None)
        if matched in _USED_TOTP_CODES:
            return False
        if consume:
            _USED_TOTP_CODES[matched] = now_ts + ttl
            _USED_TOTP_CODES.move_to_end(matched)
            while len(_USED_TOTP_CODES) > _MAX_USED_TOTP_CODES:
                _USED_TOTP_CODES.popitem(last=False)
    return True


def mark_totp_used(
    secret_b32: str,
    code: str | None,
    *,
    now_epoch: float | None = None,
    window: int = 1,
    step_sec: int = 30,
) -> None:
    """Mark a validated TOTP code as consumed to block same-window replay."""
    matched = _matched_totp_step(
        secret_b32,
        code,
        now_epoch=now_epoch,
        window=window,
        step_sec=step_sec,
    )
    if matched is None:
        return
    now_ts = time.time() if now_epoch is None else float(now_epoch)
    ttl = max(60.0, float(step_sec) * (abs(window) * 2 + 2))
    with _TOTP_LOCK:
        _USED_TOTP_CODES[matched] = now_ts + ttl
        _USED_TOTP_CODES.move_to_end(matched)
        while len(_USED_TOTP_CODES) > _MAX_USED_TOTP_CODES:
            _USED_TOTP_CODES.popitem(last=False)


# read_auth_enabled moved to sentinel_pcc.runtime_caps (imported above)


def require_control_plane_token_dep(
    x_control_plane_token: str | None = Header(default=None, alias="X-Control-Plane-Token"),
) -> str:
    """FastAPI dependency enforcing operator/approver scope before body validation."""
    scope = resolve_auth_scope(x_control_plane_token)
    if scope == "ingest":
        raise HTTPException(
            status_code=403,
            detail="insufficient_scope: ingest token cannot trigger control-plane mutations",
        )
    if scope not in ("operator", "approver"):
        raise HTTPException(status_code=401, detail="invalid or missing X-Control-Plane-Token")
    return scope


def require_ingest_scope_dep(
    x_control_plane_token: str | None = Header(default=None, alias="X-Control-Plane-Token"),
) -> str:
    """FastAPI dependency allowing dedicated telemetry collectors as well as operators."""
    scope = resolve_auth_scope(x_control_plane_token)
    if scope not in ("ingest", "operator", "approver"):
        raise HTTPException(status_code=401, detail="invalid or missing X-Control-Plane-Token")
    return scope


def require_approver_token_dep(
    x_control_plane_token: str | None = Header(default=None, alias="X-Control-Plane-Token"),
) -> str:
    """FastAPI dependency enforcing dedicated approver scope on HITL endpoints when configured."""
    scope = resolve_auth_scope(x_control_plane_token)
    if scope == "ingest":
        raise HTTPException(
            status_code=403,
            detail="insufficient_scope: ingest token cannot approve or veto incidents",
        )
    if scope is None:
        raise HTTPException(status_code=401, detail="invalid or missing X-Control-Plane-Token")
    approver_tokens = resolve_approver_tokens()
    if approver_tokens and scope != "approver":
        raise HTTPException(
            status_code=403,
            detail="insufficient_scope: SENTINEL_APPROVER_TOKEN required for HITL actions",
        )
    return scope


def require_read_auth_if_configured(provided: str | None) -> None:
    """Enforce ``X-Control-Plane-Token`` (operator/approver scope) on reads when enabled."""
    if read_auth_enabled():
        scope = resolve_auth_scope(provided)
        if scope == "ingest":
            raise HTTPException(
                status_code=403,
                detail="insufficient_scope: ingest token cannot read control-plane state",
            )
        if scope not in ("operator", "approver"):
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
    *,
    seed_demo_inventory: bool | None = None,
) -> KernelState:
    """Initialize wired Layer 0 Base Solution dependencies."""
    raw_secret = hmac_secret if hmac_secret is not None else os.getenv("SENTINEL_HMAC_SECRET", _DEV_HMAC_DEFAULT)
    secret = validate_secret("SENTINEL_HMAC_SECRET", raw_secret, default_value=_DEV_HMAC_DEFAULT)
    resolve_control_plane_token()
    db_path = ledger_path or os.getenv("SENTINEL_LEDGER_PATH", ":memory:")
    alpha = float(os.getenv("SENTINEL_N1_ALPHA", "0.75"))
    ttl = float(os.getenv("SENTINEL_TELEMETRY_TTL_SEC", "10.0"))
    max_r = int(os.getenv("SENTINEL_LATCH_MAX_R", "3"))
    win_sec = int(os.getenv("SENTINEL_LATCH_WINDOW_SEC", "300"))

    inventory = SignedInventoryRegistry(secret, db_path=db_path)
    registry = build_default_registry(inventory, seed_demo_inventory=seed_demo_inventory)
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


def create_app(state: KernelState | None = None, *, wire: bool = True) -> FastAPI:
    """Construct FastAPI application around frozen Layer 0 contracts."""
    resolve_control_plane_token()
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
    request_tracker = RuntimeRequestTracker()
    app.state.request_tracker = request_tracker

    rate_max = int(os.getenv("SENTINEL_RATE_LIMIT_MAX", "30"))
    rate_win = float(os.getenv("SENTINEL_RATE_LIMIT_WINDOW_SEC", "10.0"))
    limiter = _SlidingWindowRateLimiter(max_requests=rate_max, window_sec=rate_win)
    ingest_limiter = _SlidingWindowRateLimiter(
        max_requests=int(os.getenv("SENTINEL_INGEST_RATE_LIMIT_MAX", str(max(120, rate_max * 4)))),
        window_sec=rate_win,
    )
    max_body_bytes = max(4096, int(os.getenv("SENTINEL_MAX_BODY_BYTES", str(_DEFAULT_MAX_BODY_BYTES))))

    def _resolve_client_ip(request: Request) -> str:
        peer = request.client.host if request.client else "unknown"
        trust_proxy = os.getenv("SENTINEL_TRUST_PROXY_HEADERS", "").strip().lower() in ("1", "true", "yes")
        if not trust_proxy:
            return peer
        trusted_raw = os.getenv("SENTINEL_TRUSTED_PROXY_IPS", "").strip()
        if trusted_raw:
            trusted_set = {p.strip() for p in trusted_raw.split(",") if p.strip()}
            if peer not in trusted_set:
                return peer
        forwarded_for = request.headers.get("x-forwarded-for", "").split(",")[-1].strip()
        return forwarded_for or peer

    # Registered innermost -> outermost so security headers, CORS, and metrics wrap 413/429 responses.
    @app.middleware("http")
    async def mutating_rate_limit_middleware(request: Request, call_next):
        if request.method == "POST":
            cl_header = request.headers.get("content-length", "").strip()
            if cl_header.isdigit() and int(cl_header) > max_body_bytes:
                return JSONResponse(status_code=413, content={"detail": "payload_too_large"})
            path = request.url.path
            if path.startswith(_INGEST_PATH_PREFIX):
                client_ip = _resolve_client_ip(request)
                allowed, retry_after = ingest_limiter.allow(f"{client_ip}:{path}")
                if not allowed:
                    return JSONResponse(
                        status_code=429,
                        content={"detail": "rate_limit_exceeded"},
                        headers={"Retry-After": str(retry_after)},
                    )
            elif any(path.startswith(p) for p in _MUTATING_PATH_PREFIXES):
                client_ip = _resolve_client_ip(request)
                allowed, retry_after = limiter.allow(f"{client_ip}:{path}")
                if not allowed:
                    return JSONResponse(
                        status_code=429,
                        content={"detail": "rate_limit_exceeded"},
                        headers={"Retry-After": str(retry_after)},
                    )
        return await call_next(request)

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        response.headers.setdefault("Content-Security-Policy", resolve_csp_header())
        return response

    cors_origins = resolve_cors_origins()
    cors_regex = resolve_cors_origin_regex()
    if cors_origins or cors_regex:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=cors_origins,
            allow_origin_regex=cors_regex,
            allow_credentials=False,
            allow_methods=["GET", "POST", "OPTIONS"],
            allow_headers=["Content-Type", "X-Control-Plane-Token", "Idempotency-Key", "X-MFA-Code"],
        )

    @app.middleware("http")
    async def runtime_metrics_middleware(request: Request, call_next):
        started = request_tracker.begin_request()
        status_code = 500
        try:
            response = await call_next(request)
            status_code = response.status_code
            return response
        finally:
            request_tracker.end_request(started, status_code)

    @app.get("/health")
    async def health() -> dict[str, object]:
        orch = getattr(app.state, "orchestrator", None)
        caps = inspect_runtime_capabilities(orch=orch, kernel=ks)
        return {
            "status": "ok",
            "kernel": "sentinel-pcc-tvk",
            "version": "0.1.0",
            "environment": caps["environment"],
            "shadow_mode": caps["shadow_mode"],
            "capabilities": caps,
        }

    @app.get("/api/v1/inventory", response_model=list[SignedInventoryEntry])
    def list_inventory(
        x_control_plane_token: str | None = Header(default=None, alias="X-Control-Plane-Token"),
    ) -> list[SignedInventoryEntry]:
        require_read_auth_if_configured(x_control_plane_token)
        return ks.inventory.list_entries()

    @app.post(
        "/api/v1/inventory",
        response_model=SignedInventoryEntry,
        dependencies=[Depends(require_control_plane_token_dep)],
    )
    def register_inventory(
        req: RegisterInventoryRequest,
    ) -> SignedInventoryEntry:
        if req.asset_type not in ("service", "deployment", "database", "cache", "eop"):
            raise HTTPException(status_code=400, detail="invalid asset_type")
        if req.environment not in ("sandbox", "staging", "prod"):
            raise HTTPException(status_code=400, detail="invalid environment")
        if ks.inventory.get_verified(req.asset_id) is not None:
            raise HTTPException(status_code=409, detail="asset already registered; overwrite forbidden")
        try:
            entry = ks.inventory.register(
                asset_id=req.asset_id,
                asset_type=req.asset_type,
                allowed_git_shas=req.allowed_git_shas,
                environment=req.environment,
            )
            orch = getattr(app.state, "orchestrator", None)
            if orch is not None and entry.asset_type != "eop" and entry.allowed_git_shas:
                inv_agent = getattr(orch, "investigator", None)
                if inv_agent is not None and hasattr(inv_agent, "known_good_shas"):
                    inv_agent.known_good_shas[entry.asset_id] = set(entry.allowed_git_shas)
                det = getattr(orch, "detector", None)
                if det is not None and hasattr(det, "set_baseline_sha"):
                    det.set_baseline_sha(entry.asset_id, entry.allowed_git_shas[0])
            return entry
        except (TaintValidationError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/v1/eops", response_model=list[SymptomEOP])
    def list_eops(
        x_control_plane_token: str | None = Header(default=None, alias="X-Control-Plane-Token"),
    ) -> list[SymptomEOP]:
        require_read_auth_if_configured(x_control_plane_token)
        return ks.registry.list_eops()

    @app.post(
        "/api/v1/verify",
        response_model=VerificationVerdict,
        dependencies=[Depends(require_control_plane_token_dep)],
    )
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
        limit: int = 200,
        offset: int = 0,
        x_control_plane_token: str | None = Header(default=None, alias="X-Control-Plane-Token"),
    ) -> list[PoEMLedgerEntry]:
        require_read_auth_if_configured(x_control_plane_token)
        return ks.ledger.list_entries(incident_id=incident_id, limit=limit, offset=offset)

    @app.get("/api/v1/ledger/verify")
    def verify_ledger_chain(
        since_seq: int | None = None,
        x_control_plane_token: str | None = Header(default=None, alias="X-Control-Plane-Token"),
    ) -> dict[str, object]:
        require_read_auth_if_configured(x_control_plane_token)
        valid, errors = ks.ledger.verify_chain(since_seq=since_seq)
        return {"chain_valid": valid, "errors": errors}

    @app.get("/api/v1/ledger/export")
    def export_ledger_chain(
        incident_id: str | None = None,
        limit: int = 500,
        x_control_plane_token: str | None = Header(default=None, alias="X-Control-Plane-Token"),
    ) -> dict[str, object]:
        require_read_auth_if_configured(x_control_plane_token)
        valid, errors = ks.ledger.verify_chain()
        entries = ks.ledger.list_entries(incident_id=incident_id, limit=limit, offset=0)
        return {
            "kernel": "sentinel-pcc-tvk",
            "environment": os.getenv("SENTINEL_ENV", "sandbox").lower(),
            "chain_valid": valid,
            "errors": errors,
            "entry_count": len(entries),
            "entries": [entry.model_dump(mode="json") for entry in entries],
        }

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

    if wire:
        from sentinel_pcc.wiring import wire_control_plane

        wire_control_plane(app, ks)
    return app


app = create_app()
