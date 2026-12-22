"""Plug-and-play configuration, SDK facade, push telemetry, and signed webhook adapters."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import time
import uuid
from collections import OrderedDict
from datetime import datetime, timezone
from urllib.parse import urlsplit
from pathlib import Path
from typing import Any, Callable, Literal

import httpx
import yaml
from fastapi import FastAPI
from pydantic import BaseModel, Field

from sentinel_pcc.contracts import (
    ActionType,
    CausalProofBundle,
    FiniteFloat,
    RemediationIntent,
    ServiceNode,
    SymptomEOP,
    TelemetrySnapshot,
    VerificationVerdict,
    utc_now,
)
from sentinel_pcc.net_utils import normalize_target_base_url, validate_webhook_url
from sentinel_pcc.remediation.eop_loader import register_eops_from_yaml
from sentinel_pcc.resilience import (
    BulkheadRejectedError,
    ResilienceCoordinator,
    compute_backoff_delay,
)
from sentinel_pcc.slo import SLOSpec
from sentinel_pcc.taint import _INJECTION_PATTERNS, _SAFE_ID_RE, _SAFE_SHA_RE


class ServiceSpec(BaseModel):
    """Declarative service / datastore asset definition for zero-code onboarding."""

    asset_id: str = Field(..., min_length=2, max_length=64)
    asset_type: Literal["service", "deployment", "database", "cache", "eop"] = "service"
    allowed_git_shas: list[str] = Field(default_factory=lambda: ["main"])
    environment: Literal["sandbox", "staging", "prod"] = "prod"


class GuardrailConfig(BaseModel):
    """Tuning parameters for the deterministic Layer 0 verification airlock."""

    alpha: FiniteFloat = Field(default=0.75, gt=0.0, le=1.0)
    ttl_seconds: FiniteFloat = Field(default=10.0, ge=1.0, le=300.0)
    hold_window_sec: FiniteFloat = Field(default=30.0, ge=0.0, le=600.0)
    latch_max_r: int = Field(default=3, ge=1, le=50)
    latch_window_sec: int = Field(default=300, ge=10, le=86400)
    shadow_mode: bool = False


class TelemetryAdapterConfig(BaseModel):
    """Telemetry ingest configuration (http pull, push ingest, or local memory sandbox)."""

    mode: Literal["memory", "http", "push"] = "memory"
    base_url: str | None = None


class ActuatorAdapterConfig(BaseModel):
    """Actuator execution configuration (webhook, sandbox, docker, or k8s_dryrun)."""

    mode: Literal["sandbox", "memory", "docker", "k8s_dryrun", "webhook"] = "sandbox"
    webhook_url: str | None = None
    webhook_timeout_sec: FiniteFloat = Field(default=15.0, ge=1.0, le=120.0)


class SentinelConfig(BaseModel):
    """Unified declarative configuration (sentinel.yaml) for plug-and-play production adoption."""

    version: str = "1.0"
    environment: Literal["sandbox", "staging", "prod"] = "prod"
    ledger_path: str = "./data/poem_ledger.db"
    eops_file: str | None = None
    services: list[ServiceSpec] = Field(default_factory=list, max_length=512)
    eops: list[SymptomEOP] = Field(default_factory=list, max_length=256)
    slos: list[SLOSpec] = Field(default_factory=list, max_length=512)
    telemetry: TelemetryAdapterConfig = Field(default_factory=TelemetryAdapterConfig)
    actuator: ActuatorAdapterConfig = Field(default_factory=ActuatorAdapterConfig)
    guardrails: GuardrailConfig = Field(default_factory=GuardrailConfig)

    @classmethod
    def from_yaml(cls, path: str | Path) -> SentinelConfig:
        """Load and validate SentinelConfig from a YAML file."""
        cfg_path = Path(path)
        if not cfg_path.is_file():
            raise FileNotFoundError(f"sentinel_config_not_found:{cfg_path}")
        raw = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
        if raw is None:
            raw = {}
        if not isinstance(raw, dict):
            raise ValueError("invalid_sentinel_config:expected_yaml_mapping")
        return cls.model_validate(raw)

    def apply_to_registry(self, registry: Any, inventory: Any, *, base_dir: Path | None = None) -> None:
        """Register configured services and EOPs into live registries without clobbering existing entries."""
        if self.eops_file:
            eop_path = Path(self.eops_file)
            if not eop_path.is_absolute() and base_dir is not None:
                eop_path = base_dir / eop_path
            if eop_path.is_file():
                register_eops_from_yaml(eop_path, registry, inventory, environment=self.environment)

        for eop in self.eops:
            registry.register_eop(eop)
            if inventory.get_verified(eop.eop_id) is None:
                inventory.register(eop.eop_id, "eop", [eop.ci_verified_sha], self.environment)

        for svc in self.services:
            if not _SAFE_ID_RE.fullmatch(svc.asset_id):
                raise ValueError(f"invalid_service_asset_id:{svc.asset_id}")
            for sha in svc.allowed_git_shas:
                if not _SAFE_SHA_RE.fullmatch(sha) or any(m in sha.lower() for m in _INJECTION_PATTERNS):
                    raise ValueError(f"invalid_service_sha:{sha}")
            existing = inventory.get_verified(svc.asset_id)
            if existing is None or existing.environment != svc.environment:
                inventory.register(
                    svc.asset_id,
                    svc.asset_type,
                    list(svc.allowed_git_shas),
                    svc.environment,
                )


class PushTelemetryAdapter:
    """Thread-safe push telemetry adapter for external OTel / Prometheus / webhook shippers."""

    def __init__(self, initial_snapshot: TelemetrySnapshot | None = None) -> None:
        self._lock = threading.RLock()
        self._latest: TelemetrySnapshot | None = initial_snapshot
        self._action_history: list[dict[str, Any]] = []

    def ingest(self, snapshot: TelemetrySnapshot) -> None:
        """Store the latest pushed TelemetrySnapshot."""
        with self._lock:
            self._latest = snapshot

    def fetch_snapshot(self) -> TelemetrySnapshot:
        """Return the latest ingested TelemetrySnapshot (or an empty fresh snapshot before first push)."""
        with self._lock:
            if self._latest is not None:
                return self._latest
            return TelemetrySnapshot(
                snapshot_id="snap-awaiting-ingest",
                captured_at=utc_now(),
                nodes=[],
                edges=[],
                spans=[],
                active_alerts=[],
            )

    def get_state(self) -> dict[str, Any]:
        """Return simplified node map for pre-execution rollback snapshots."""
        snap = self.fetch_snapshot()
        return {
            "nodes": {n.service_id: n.model_dump(mode="json") for n in snap.nodes},
            "active_alerts": list(snap.active_alerts),
            "spans": [sp.model_dump(mode="json") for sp in snap.spans],
        }

    def set_state(self, **_kwargs: Any) -> dict[str, Any]:
        return self.get_state()

    def reset(self) -> dict[str, Any]:
        with self._lock:
            self._latest = None
            self._action_history.clear()
        return self.get_state()

    def apply_action(self, intent: RemediationIntent, *, dry_run: bool = False) -> dict[str, Any]:
        entry = {
            "dry_run": dry_run,
            "target_id": intent.target_id,
            "action_type": intent.action_type.value,
            "timestamp": utc_now().isoformat(),
        }
        with self._lock:
            self._action_history.append(entry)
        return {"status": "dry_run_ok" if dry_run else "recorded", "action": entry}

    def close(self) -> None:
        return None


class WebhookNonceReplayGuard:
    """Bounded TTL cache preventing webhook nonce replay inside the signature skew window."""

    def __init__(self, max_entries: int = 4096) -> None:
        self._lock = threading.Lock()
        self._max_entries = max(64, int(max_entries))
        self._seen: OrderedDict[str, float] = OrderedDict()

    def check_and_record(self, nonce: str, *, now_epoch: float, ttl_sec: int) -> bool:
        clean = nonce.strip()
        if not clean:
            return False
        with self._lock:
            expired = [k for k, exp in self._seen.items() if exp <= now_epoch]
            for k in expired:
                self._seen.pop(k, None)
            if clean in self._seen:
                return False
            self._seen[clean] = now_epoch + max(1, int(ttl_sec))
            self._seen.move_to_end(clean)
            while len(self._seen) > self._max_entries:
                self._seen.popitem(last=False)
            return True


def verify_webhook_signature(
    headers: dict[str, str],
    raw_body: bytes,
    hmac_secret: str,
    *,
    max_skew_sec: int = 300,
    now_epoch: float | None = None,
    nonce_guard: WebhookNonceReplayGuard | None = None,
) -> tuple[bool, str]:
    """Verify replay-bounded X-Sentinel-Timestamp (<=300s) and HMAC-SHA256 webhook signatures."""
    norm_headers = {k.lower(): v for k, v in headers.items()}
    ts_raw = norm_headers.get("x-sentinel-timestamp", "").strip()
    sig_v2 = norm_headers.get("x-sentinel-signature-v2", "").strip()
    sig_v1 = norm_headers.get("x-sentinel-signature", "").strip()
    if not ts_raw or not sig_v2 or not sig_v1:
        return (False, "missing_timestamp_or_signature_headers")

    try:
        ts_val = int(ts_raw)
    except ValueError:
        return (False, "invalid_webhook_timestamp")

    current_ts = int(time.time() if now_epoch is None else now_epoch)
    if abs(current_ts - ts_val) > max(1, int(max_skew_sec)):
        return (False, "webhook_timestamp_outside_replay_window")

    secret_bytes = hmac_secret.encode("utf-8")
    expected_v1 = "sha256=" + hmac.new(secret_bytes, raw_body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig_v1, expected_v1):
        return (False, "webhook_signature_v1_mismatch")

    signed_payload = f"{ts_raw}.".encode("utf-8") + raw_body
    expected_v2 = f"t={ts_raw},v1=" + hmac.new(secret_bytes, signed_payload, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig_v2, expected_v2):
        return (False, "webhook_signature_v2_mismatch")

    if nonce_guard is not None:
        try:
            body_json = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return (False, "invalid_webhook_json")
        nonce = str(body_json.get("nonce", "") if isinstance(body_json, dict) else "").strip()
        if not nonce or not nonce_guard.check_and_record(nonce, now_epoch=float(current_ts), ttl_sec=max_skew_sec):
            return (False, "webhook_nonce_replayed_or_missing")

    return (True, "webhook_signature_valid")


class WebhookActuatorClient:
    """Signed HTTPS webhook adapter bridging Sentinel-PCC to any production orchestrator (K8s/Argo/Lambda/SSM)."""

    def __init__(
        self,
        webhook_url: str,
        *,
        hmac_secret: str,
        timeout_sec: float = 15.0,
        http_client: httpx.Client | None = None,
        allowed_hosts: tuple[str, ...] | list[str] | None = None,
        require_https: bool | None = None,
        block_private_ips: bool | None = None,
        resilience: ResilienceCoordinator | None = None,
        max_retries: int = 1,
    ) -> None:
        is_prod = os.getenv("SENTINEL_ENV", "sandbox").lower() == "prod"
        allow_insecure_http = os.getenv("SENTINEL_WEBHOOK_ALLOW_INSECURE_HTTP", "").strip().lower() in (
            "1",
            "true",
            "yes",
        )
        resolved_https = require_https if require_https is not None else (is_prod and not allow_insecure_http)

        env_hosts = tuple(
            h.strip()
            for h in os.getenv("SENTINEL_WEBHOOK_ALLOWED_HOSTS", "").split(",")
            if h.strip()
        )
        resolved_hosts = tuple(allowed_hosts) if allowed_hosts is not None else env_hosts
        if is_prod and not resolved_hosts and http_client is None:
            raise ValueError(
                "webhook_ssrf_blocked:SENTINEL_WEBHOOK_ALLOWED_HOSTS allowlist required in prod"
            )

        env_block_private = os.getenv("SENTINEL_WEBHOOK_BLOCK_PRIVATE_IPS", "").strip().lower()
        if block_private_ips is not None:
            resolved_block_private = block_private_ips
        elif env_block_private in ("1", "true", "yes"):
            resolved_block_private = True
        elif env_block_private in ("0", "false", "no"):
            resolved_block_private = False
        else:
            resolved_block_private = is_prod

        normalized = validate_webhook_url(
            webhook_url,
            require_https=resolved_https,
            allowed_hosts=resolved_hosts,
            block_private_ips=resolved_block_private,
            resolve_dns=False,
        )
        self.webhook_url = normalized
        self._allowed_hosts = resolved_hosts
        self._require_https = resolved_https
        self._block_private_ips = resolved_block_private
        self._secret = hmac_secret.encode("utf-8")
        self.timeout_sec = max(1.0, float(timeout_sec))
        self.max_retries = max(0, min(3, int(max_retries)))
        self.resilience = resilience or ResilienceCoordinator()
        parsed_wh = urlsplit(normalized)
        self._breaker_key = f"webhook:{parsed_wh.netloc or 'endpoint'}"
        self._owns_client = http_client is None
        self._client = http_client or httpx.Client(
            timeout=self.timeout_sec,
            trust_env=False,
            follow_redirects=False,
        )

    def _sign_body(self, raw_body: bytes) -> str:
        return "sha256=" + hmac.new(self._secret, raw_body, hashlib.sha256).hexdigest()

    def _sign_v2(self, ts_str: str, raw_body: bytes) -> str:
        msg = f"{ts_str}.".encode("utf-8") + raw_body
        digest = hmac.new(self._secret, msg, hashlib.sha256).hexdigest()
        return f"t={ts_str},v1={digest}"

    def dispatch(
        self,
        phase: Literal["dry_run", "execute", "rollback"],
        intent: RemediationIntent,
        *,
        incident_id: str | None = None,
    ) -> tuple[bool, str]:
        """POST replay-bounded HMAC-signed remediation intent through circuit breaker & bulkhead."""
        breaker = self.resilience.breaker_for(self._breaker_key)
        allowed, cb_reason = breaker.allow_request()
        if not allowed:
            return (False, f"webhook_circuit_open:{phase}:{cb_reason}")

        if self._owns_client:
            try:
                validate_webhook_url(
                    self.webhook_url,
                    require_https=self._require_https,
                    allowed_hosts=self._allowed_hosts,
                    block_private_ips=self._block_private_ips,
                    resolve_dns=True,
                )
            except ValueError as exc:
                return (False, f"webhook_ssrf_blocked:{phase}:{exc}")

        now_unix = int(time.time())
        ts_str = str(now_unix)
        # Preserve identical nonce across transient network retries so webhook receivers can deduplicate cleanly
        payload = {
            "phase": phase,
            "incident_id": incident_id or "",
            "timestamp": datetime.fromtimestamp(now_unix, tz=timezone.utc).isoformat(),
            "nonce": uuid.uuid4().hex,
            "intent": intent.model_dump(mode="json"),
        }
        raw_body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "X-Sentinel-Timestamp": ts_str,
            "X-Sentinel-Signature": self._sign_body(raw_body),
            "X-Sentinel-Signature-V2": self._sign_v2(ts_str, raw_body),
            "X-Sentinel-Phase": phase,
        }

        bulkhead_key = f"webhook_target:{intent.target_id}"
        try:
            with self.resilience.bulkheads.guard(bulkhead_key):
                last_err = ""
                for attempt in range(self.max_retries + 1):
                    try:
                        resp = self._client.post(self.webhook_url, content=raw_body, headers=headers)
                    except httpx.HTTPError as exc:
                        last_err = f"webhook_http_error:{phase}:{type(exc).__name__}:{exc}"
                        if attempt < self.max_retries:
                            time.sleep(compute_backoff_delay(attempt, base_delay_sec=0.02, max_delay_sec=0.1))
                            continue
                        breaker.record_failure()
                        return (False, last_err)

                    if 300 <= resp.status_code < 400:
                        breaker.record_failure()
                        return (False, f"webhook_redirect_blocked:{resp.status_code}:{phase}")
                    if resp.status_code in (429, 502, 503, 504) and attempt < self.max_retries:
                        last_err = f"webhook_status_{resp.status_code}:{phase}"
                        time.sleep(compute_backoff_delay(attempt, base_delay_sec=0.02, max_delay_sec=0.1))
                        continue
                    if resp.status_code >= 500:
                        breaker.record_failure()
                        return (False, f"webhook_status_{resp.status_code}:{phase}")
                    if resp.status_code >= 400:
                        return (False, f"webhook_status_{resp.status_code}:{phase}")

                    breaker.record_success()
                    return (True, f"webhook_{phase}_ok:status_{resp.status_code}")

                breaker.record_failure()
                return (False, last_err or f"webhook_failed:{phase}")
        except BulkheadRejectedError as exc:
            return (False, f"webhook_bulkhead_rejected:{phase}:{exc}")

    def close(self) -> None:
        if self._owns_client:
            self._client.close()


class SentinelAirlock:
    """Plug-and-play SDK facade wrapping Sentinel-PCC kernel, YAML config, custom hooks, and FastAPI app."""

    def __init__(
        self,
        *,
        config: SentinelConfig | None = None,
        services: list[ServiceSpec | dict[str, Any]] | None = None,
        eops: list[SymptomEOP | dict[str, Any]] | None = None,
        hmac_secret: str | None = None,
        ledger_path: str | None = None,
        telemetry_source: Any = None,
        base_dir: Path | None = None,
    ) -> None:
        cfg = config or SentinelConfig()
        if services:
            parsed_svcs = [
                s if isinstance(s, ServiceSpec) else ServiceSpec.model_validate(s)
                for s in services
            ]
            cfg = cfg.model_copy(update={"services": [*cfg.services, *parsed_svcs]})
        if eops:
            parsed_eops = [
                e if isinstance(e, SymptomEOP) else SymptomEOP.model_validate(e)
                for e in eops
            ]
            cfg = cfg.model_copy(update={"eops": [*cfg.eops, *parsed_eops]})

        self.config = cfg
        self.base_dir = base_dir
        self._hmac_secret = hmac_secret
        self._ledger_path = ledger_path
        self._telemetry_source = telemetry_source
        self._execute_handlers: dict[str, Callable[[RemediationIntent], tuple[bool, str]]] = {}
        self._dry_run_handlers: dict[str, Callable[[RemediationIntent], tuple[bool, str]]] = {}
        self._app: FastAPI | None = None

    @classmethod
    def from_yaml(
        cls,
        path: str | Path,
        *,
        hmac_secret: str | None = None,
        telemetry_source: Any = None,
    ) -> SentinelAirlock:
        """Build a plug-and-play SentinelAirlock directly from sentinel.yaml."""
        cfg_path = Path(path)
        cfg = SentinelConfig.from_yaml(cfg_path)
        return cls(
            config=cfg,
            hmac_secret=hmac_secret,
            ledger_path=cfg.ledger_path,
            telemetry_source=telemetry_source,
            base_dir=cfg_path.resolve().parent,
        )

    def on_execute(
        self, target_id: str = "*"
    ) -> Callable[[Callable[[RemediationIntent], tuple[bool, str]]], Callable[[RemediationIntent], tuple[bool, str]]]:
        """Decorator registering a custom remediation execution handler for a service or '*' wildcard."""

        def _decorator(fn: Callable[[RemediationIntent], tuple[bool, str]]):
            self._execute_handlers[target_id] = fn
            return fn

        return _decorator

    def on_dry_run(
        self, target_id: str = "*"
    ) -> Callable[[Callable[[RemediationIntent], tuple[bool, str]]], Callable[[RemediationIntent], tuple[bool, str]]]:
        """Decorator registering a custom dry-run handler for a service or '*' wildcard."""

        def _decorator(fn: Callable[[RemediationIntent], tuple[bool, str]]):
            self._dry_run_handlers[target_id] = fn
            return fn

        return _decorator

    def _dispatch_execute(self, intent: RemediationIntent) -> tuple[bool, str]:
        handler = self._execute_handlers.get(intent.target_id) or self._execute_handlers.get("*")
        if handler is None:
            return (False, f"no_execute_handler_for:{intent.target_id}")
        return handler(intent)

    def _dispatch_dry_run(self, intent: RemediationIntent) -> tuple[bool, str]:
        handler = self._dry_run_handlers.get(intent.target_id) or self._dry_run_handlers.get("*")
        if handler is None:
            return (True, f"sdk_dry_run_ok:{intent.action_type.value}:{intent.target_id}")
        return handler(intent)

    def app(self) -> FastAPI:
        """Build and return the fully wired FastAPI control-plane application."""
        if self._app is not None:
            return self._app

        from sentinel_pcc.app import build_kernel_state, create_app
        from sentinel_pcc.remediation.actuator import SandboxRecoveryActuator
        from sentinel_pcc.wiring import wire_control_plane

        resolved_ledger = (
            self._ledger_path
            or os.getenv("SENTINEL_LEDGER_PATH", "").strip()
            or self.config.ledger_path
        )
        has_explicit_config = bool(
            self.base_dir is not None
            or self.config.services
            or self.config.telemetry.mode == "push"
        )
        ks = build_kernel_state(
            hmac_secret=self._hmac_secret,
            ledger_path=resolved_ledger,
            seed_demo_inventory=not has_explicit_config,
        )
        ks.tvk.alpha = float(self.config.guardrails.alpha)
        ks.tvk.ttl_seconds = float(self.config.guardrails.ttl_seconds)
        self.config.apply_to_registry(ks.registry, ks.inventory, base_dir=self.base_dir)

        fast_app = create_app(ks, wire=False)
        custom_actuator = None
        if self._execute_handlers or self._dry_run_handlers:
            root_sec = self._hmac_secret or os.getenv("SENTINEL_HMAC_SECRET", "dev-local-change-in-prod-32bytes")
            custom_actuator = SandboxRecoveryActuator(
                mode=self.config.actuator.mode if self.config.actuator.mode != "webhook" else "sandbox",
                hmac_secret=root_sec,
                ledger=ks.ledger,
                inventory=ks.inventory,
                registry=ks.registry,
                action_callback=self._dispatch_execute,
                dry_run_callback=self._dispatch_dry_run,
            )

        wire_control_plane(
            fast_app,
            ks,
            telemetry_source=self._telemetry_source,
            actuator=custom_actuator,
            hmac_secret=self._hmac_secret,
            config=self.config,
        )
        self._app = fast_app
        return fast_app

    def ingest(
        self,
        payload: Any,
        *,
        source_format: Literal["auto", "sentinel", "alertmanager", "otlp", "simple"] = "auto",
    ) -> TelemetrySnapshot:
        """Normalize an external telemetry payload (Alertmanager/OTLP/simple/sentinel) and push into adapter."""
        from sentinel_pcc.telemetry.adapters import normalize_telemetry_payload

        _fmt, snap = normalize_telemetry_payload(payload, source_format=source_format)
        fast_app = self.app()
        orch = getattr(fast_app.state, "orchestrator", None)
        telemetry = getattr(orch, "telemetry", None)
        if telemetry is None or not hasattr(telemetry, "ingest"):
            raise ValueError("airlock_ingest_requires_push_telemetry_mode")
        telemetry.ingest(snap)
        return snap

    def guard(
        self,
        bundle: CausalProofBundle,
        snapshot: TelemetrySnapshot,
        *,
        idempotency_key: str | None = None,
    ) -> VerificationVerdict:
        """Synchronously evaluate a bundle through TVK using this airlock's config."""
        fast_app = self.app()
        return fast_app.state.kernel.tvk.verify(
            bundle=bundle,
            snapshot=snapshot,
            idempotency_key=idempotency_key,
        )


def create_airlock(
    config_path: str | Path | None = None,
    **kwargs: Any,
) -> SentinelAirlock:
    """Construct a plug-and-play SentinelAirlock from YAML or keyword overrides."""
    resolved_path = config_path or os.getenv("SENTINEL_CONFIG_PATH")
    if resolved_path:
        return SentinelAirlock.from_yaml(resolved_path, **kwargs)
    return SentinelAirlock(**kwargs)


def render_starter_config() -> str:
    """Return a clean starter sentinel.yaml template for rapid production onboarding."""
    return yaml.safe_dump(
        {
            "version": "1.0",
            "environment": "staging",
            "ledger_path": "./data/poem_ledger.db",
            "eops_file": "eops/starter_eops.yaml",
            "services": [
                {
                    "asset_id": "checkout-api",
                    "asset_type": "service",
                    "allowed_git_shas": ["a1b2c3d4"],
                    "environment": "staging",
                },
                {
                    "asset_id": "checkout-db",
                    "asset_type": "database",
                    "allowed_git_shas": ["pg16-stable"],
                    "environment": "staging",
                },
            ],
            "telemetry": {"mode": "push"},
            "actuator": {
                "mode": "webhook",
                "webhook_url": "https://ops-runner.internal/sentinel/actuate",
                "webhook_timeout_sec": 15.0,
            },
            "guardrails": {
                "alpha": 0.75,
                "ttl_seconds": 10.0,
                "hold_window_sec": 30.0,
                "latch_max_r": 3,
                "latch_window_sec": 300,
            },
        },
        sort_keys=False,
    )
