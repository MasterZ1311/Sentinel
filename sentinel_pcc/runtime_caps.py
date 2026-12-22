"""Live runtime capability inspection for truthful UI and health reporting."""

from __future__ import annotations

import os
from typing import Any


def env_flag(name: str, default: bool = False) -> bool:
    """Parse a boolean environment variable safely."""
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def read_auth_enabled() -> bool:
    """Return True when read endpoints require X-Control-Plane-Token (default True in prod)."""
    raw = os.getenv("SENTINEL_REQUIRE_AUTH_FOR_READS", "").strip().lower()
    if raw in ("1", "true", "yes"):
        return True
    if raw in ("0", "false", "no"):
        return False
    return os.getenv("SENTINEL_ENV", "sandbox").strip().lower() == "prod"


def _has_env_or_file(env_var: str, file_env_var: str) -> bool:
    return bool(os.getenv(env_var, "").strip() or os.getenv(file_env_var, "").strip())


def inspect_runtime_capabilities(orch: Any = None, kernel: Any = None) -> dict[str, Any]:
    """Inspect active runtime enforcement and provider state without exposing secrets."""
    env_name = os.getenv("SENTINEL_ENV", "sandbox").strip().lower() or "sandbox"

    resolved_kernel = kernel if kernel is not None else getattr(orch, "kernel", None)
    ledger = getattr(resolved_kernel, "ledger", None)
    telemetry = getattr(orch, "telemetry", None)
    actuator = getattr(orch, "actuator", None)
    investigator = getattr(orch, "investigator", None)

    telemetry_cls = type(telemetry).__name__ if telemetry is not None else ""
    if telemetry_cls == "LiveHostTelemetrySource":
        sandbox_mode = "live"
    elif telemetry_cls == "PushTelemetryAdapter":
        sandbox_mode = "push"
    elif telemetry is not None and getattr(telemetry, "mode", None):
        sandbox_mode = str(getattr(telemetry, "mode"))
    else:
        sandbox_mode = os.getenv("SENTINEL_SANDBOX_MODE", "memory").strip().lower() or "memory"

    actuator_mode = (
        str(getattr(actuator, "mode"))
        if actuator is not None and getattr(actuator, "mode", None)
        else (os.getenv("SENTINEL_ACTUATOR_MODE", "sandbox").strip().lower() or "sandbox")
    )

    llm_provider = (
        str(getattr(investigator, "provider"))
        if investigator is not None and getattr(investigator, "provider", None)
        else (os.getenv("SENTINEL_LLM_PROVIDER", "mock").strip().lower() or "mock")
    )
    llm_model = (
        str(getattr(investigator, "model", ""))
        if investigator is not None
        else os.getenv("SENTINEL_LLM_MODEL", "").strip()
    )
    has_api_key = (
        bool(getattr(investigator, "api_key", ""))
        if investigator is not None
        else bool(os.getenv("SENTINEL_LLM_API_KEY", "").strip())
    )
    llm_is_live = llm_provider not in ("mock", "deterministic") and has_api_key

    has_ckpt_dir = bool(
        (ledger is not None and getattr(ledger, "_checkpoint_dir", None))
        or os.getenv("SENTINEL_CHECKPOINT_DIR", "").strip()
    )
    has_s3_bucket = bool(
        (ledger is not None and getattr(ledger, "_s3_bucket", None))
        or os.getenv("SENTINEL_CHECKPOINT_S3_BUCKET", "").strip()
    )
    has_kms_key = bool(
        (ledger is not None and getattr(ledger, "_kms_key_id", None))
        or os.getenv("SENTINEL_KMS_KEY_ID", "").strip()
    )
    worm_checkpoint_active = bool(has_ckpt_dir or has_s3_bucket or has_kms_key)
    if has_s3_bucket or has_kms_key:
        worm_checkpoint_mode = "s3_kms"
    elif has_ckpt_dir:
        worm_checkpoint_mode = "local_dir"
    else:
        worm_checkpoint_mode = "none"

    monitor_status = orch.get_monitor_status() if orch is not None and hasattr(orch, "get_monitor_status") else {}
    shadow_mode = (
        bool(getattr(orch, "shadow_mode", False))
        if orch is not None
        else env_flag("SENTINEL_SHADOW_MODE", False)
    )
    monitor_enabled = (
        bool(getattr(orch, "monitor_enabled", False))
        if orch is not None
        else env_flag("SENTINEL_AUTONOMOUS_MONITOR", False)
    )
    monitor_running = bool(monitor_status.get("running", False))

    return {
        "environment": env_name,
        "sandbox_mode": sandbox_mode,
        "actuator_mode": actuator_mode,
        "llm_provider": llm_provider,
        "llm_model": llm_model,
        "llm_is_live": llm_is_live,
        "mfa_enabled": _has_env_or_file("SENTINEL_MFA_SECRET", "SENTINEL_MFA_SECRET_FILE"),
        "signed_hitl_required": env_flag("SENTINEL_REQUIRE_SIGNED_HITL", False),
        "read_auth_required": read_auth_enabled(),
        "ingest_token_configured": _has_env_or_file("SENTINEL_INGEST_TOKEN", "SENTINEL_INGEST_TOKEN_FILE"),
        "approver_token_configured": _has_env_or_file("SENTINEL_APPROVER_TOKEN", "SENTINEL_APPROVER_TOKEN_FILE"),
        "worm_checkpoint_active": worm_checkpoint_active,
        "worm_checkpoint_mode": worm_checkpoint_mode,
        "autonomous_monitor_enabled": monitor_enabled,
        "autonomous_monitor_running": monitor_running,
        "shadow_mode": shadow_mode,
        "demo_endpoints_enabled": env_name != "prod",
    }
