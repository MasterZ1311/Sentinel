"""Dry-run & sandboxed RecoveryActuator with HMAC HITL signing and PoEM receipts."""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import os
import re
import subprocess
import threading
from collections import OrderedDict
from collections.abc import Callable
from typing import Any

import httpx

from sentinel_pcc.contracts import (
    ActionType,
    PoEMLedgerEntry,
    RemediationIntent,
    SymptomEOP,
    VerdictStatus,
    VerificationVerdict,
)
from sentinel_pcc.extensions import ExtensionRegistry
from sentinel_pcc.ledger import PoEMLedger
from sentinel_pcc.net_utils import normalize_target_base_url
from sentinel_pcc.taint import (
    SignedInventoryRegistry,
    _INJECTION_PATTERNS as _INJECTION_MARKERS,
    _SAFE_ID_RE,
    _SAFE_SHA_RE,
    _SAFE_TOKEN_RE,
)

DEFAULT_HMAC_SECRET = "dev-local-change-in-prod-32bytes"
DEFAULT_SANDBOX_TOKEN = "dev-sandbox-token"

_SAFE_OPERATOR_RE = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9._@-]{0,63}\Z")
_ALLOWED_MODES = ("sandbox", "memory", "docker", "k8s_dryrun", "webhook")


def strict_secrets_required() -> bool:
    """Return True in prod or when SENTINEL_REQUIRE_STRONG_SECRETS is explicitly enabled."""
    return os.getenv("SENTINEL_ENV", "sandbox").lower() == "prod" or (
        os.getenv("SENTINEL_REQUIRE_STRONG_SECRETS", "").lower() in ("1", "true", "yes")
    )


def validate_secret(
    name: str,
    value: str | None,
    *,
    default_value: str | None = None,
    min_len: int = 16,
) -> str:
    """Validate a configured secret, failing closed in prod/strict mode if weak, empty, or default."""
    resolved = "" if value is None else value.strip()
    if strict_secrets_required():
        if not resolved or (default_value is not None and resolved == default_value) or len(resolved) < min_len:
            raise RuntimeError(
                f"{name} must be a non-empty secret of at least {min_len} characters in strict mode"
            )
    return resolved


def _run_allowlisted_subprocess(cmd: list[str], timeout_sec: float = 15.0) -> tuple[bool, str]:
    """Execute strict parameterized argv CLI command (zero shell) when explicitly opted in."""
    try:
        proc = subprocess.run(
            cmd,
            shell=False,
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return (False, f"subprocess_error:{type(exc).__name__}:{exc}")
    snippet = (proc.stdout or proc.stderr or "").strip().splitlines()
    tail = snippet[-1][:160] if snippet else ""
    if proc.returncode == 0:
        return (True, f"subprocess_ok:{' '.join(cmd)}" + (f" | {tail}" if tail else ""))
    return (False, f"subprocess_rc_{proc.returncode}:{' '.join(cmd)}" + (f" | {tail}" if tail else ""))

_DEFAULT_ROLLBACK_ACTION: dict[ActionType, ActionType] = {
    ActionType.RESTART_SERVICE: ActionType.SCALE_REPLICAS,
    ActionType.SCALE_REPLICAS: ActionType.SCALE_REPLICAS,
    ActionType.ROLLBACK_SHA: ActionType.ROLLBACK_SHA,
    ActionType.THROTTLE_POOL: ActionType.SCALE_REPLICAS,
    ActionType.SHED_NONCRITICAL: ActionType.SCALE_REPLICAS,
}


def _default_memory_state() -> dict[str, dict[str, Any]]:
    return {
        "api-gateway": {
            "service_id": "api-gateway",
            "node_type": "gateway",
            "replicas": 3,
            "healthy_replicas": 3,
            "cpu_util": 0.40,
            "mem_util": 0.45,
            "p99_latency_ms": 65.0,
            "error_rate": 0.005,
            "active_connections": 20,
            "max_connections": 500,
            "current_git_sha": "a1b2c3d4",
            "shed_pct": 0.0,
        },
        "orders-service": {
            "service_id": "orders-service",
            "node_type": "service",
            "replicas": 3,
            "healthy_replicas": 3,
            "cpu_util": 0.45,
            "mem_util": 0.55,
            "p99_latency_ms": 95.0,
            "error_rate": 0.01,
            "active_connections": 35,
            "max_connections": 200,
            "current_git_sha": "a1b2c3d4",
            "shed_pct": 0.0,
        },
        "orders-db": {
            "service_id": "orders-db",
            "node_type": "database",
            "replicas": 1,
            "healthy_replicas": 1,
            "cpu_util": 0.35,
            "mem_util": 0.50,
            "p99_latency_ms": 20.0,
            "error_rate": 0.0,
            "active_connections": 35,
            "max_connections": 100,
            "current_git_sha": "pg16-stable",
            "shed_pct": 0.0,
        },
        "session-cache": {
            "service_id": "session-cache",
            "node_type": "cache",
            "replicas": 1,
            "healthy_replicas": 1,
            "cpu_util": 0.25,
            "mem_util": 0.40,
            "p99_latency_ms": 8.0,
            "error_rate": 0.0,
            "active_connections": 15,
            "max_connections": 200,
            "current_git_sha": "redis7-stable",
            "shed_pct": 0.0,
        },
    }


def _has_control_or_injection(value: str) -> bool:
    if not value.isascii() or "\n" in value or "\r" in value or "\x00" in value:
        return True
    lowered = value.lower()
    return any(marker in lowered for marker in _INJECTION_MARKERS)


def _safe_default_incident_id(prefix: str, eop_id: str, target_id: str) -> str:
    return re.sub(r"[\r\n\x00|]+", "_", f"{prefix}:{eop_id}:{target_id}")[:128]


def _validate_identifier(value: str, field_name: str, pattern: re.Pattern[str] = _SAFE_ID_RE) -> str | None:
    if not isinstance(value, str) or _has_control_or_injection(value) or not pattern.fullmatch(value):
        return f"invalid_{field_name}"
    return None


def _validate_intent(intent: RemediationIntent) -> str | None:
    for field_name, val in (("target_id", intent.target_id), ("eop_id", intent.eop_id)):
        err = _validate_identifier(val, field_name, _SAFE_ID_RE)
        if err is not None:
            return err

    if intent.action_type not in tuple(ActionType):
        return "invalid_action_type"

    tok_err = _validate_identifier(
        intent.pre_signed_rollback_token, "pre_signed_rollback_token", _SAFE_TOKEN_RE
    )
    if tok_err is not None:
        return tok_err

    if intent.target_git_sha is not None:
        sha_err = _validate_identifier(intent.target_git_sha, "target_git_sha", _SAFE_SHA_RE)
        if sha_err is not None:
            return sha_err

    if intent.action_type == ActionType.ROLLBACK_SHA and not intent.target_git_sha:
        return "rollback_sha_requires_target_git_sha"

    return None


def sign_hitl_approval(
    verdict_id: str,
    secret: str | None = None,
    operator: str | None = None,
) -> str:
    """Create an HMAC-SHA256 HITL approval token bound to a verdict_id."""
    if not isinstance(verdict_id, str) or not verdict_id or ":" in verdict_id or _has_control_or_injection(verdict_id):
        raise ValueError("invalid_verdict_id")
    resolved_secret = (secret or os.getenv("SENTINEL_HMAC_SECRET", DEFAULT_HMAC_SECRET)).encode("utf-8")

    if operator is not None:
        if _has_control_or_injection(operator) or not _SAFE_OPERATOR_RE.fullmatch(operator):
            raise ValueError("invalid_operator_id")
        payload = f"hitl-approval:{verdict_id}:{operator}".encode("utf-8")
        sig = hmac.new(resolved_secret, payload, hashlib.sha256).hexdigest()
        return f"{operator}:{sig}"

    payload = f"hitl-approval:{verdict_id}".encode("utf-8")
    return hmac.new(resolved_secret, payload, hashlib.sha256).hexdigest()


def verify_hitl_approval(
    verdict_id: str,
    token: str,
    secret: str | None = None,
    *,
    expected_operator: str | None = None,
) -> bool:
    """Verify an HMAC-SHA256 HITL approval token in constant time."""
    if (
        not isinstance(verdict_id, str)
        or not isinstance(token, str)
        or not verdict_id
        or not token
        or ":" in verdict_id
        or _has_control_or_injection(verdict_id)
        or _has_control_or_injection(token)
    ):
        return False

    resolved_secret = (secret or os.getenv("SENTINEL_HMAC_SECRET", DEFAULT_HMAC_SECRET)).encode("utf-8")
    if ":" in token:
        operator, sig = token.split(":", 1)
        if not operator or not sig or not _SAFE_OPERATOR_RE.fullmatch(operator):
            return False
        if expected_operator is not None and not hmac.compare_digest(operator, expected_operator):
            return False
        payload = f"hitl-approval:{verdict_id}:{operator}".encode("utf-8")
        expected = hmac.new(resolved_secret, payload, hashlib.sha256).hexdigest()
        return hmac.compare_digest(sig, expected)

    if expected_operator is not None:
        return False

    payload = f"hitl-approval:{verdict_id}".encode("utf-8")
    expected = hmac.new(resolved_secret, payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(token, expected)


def build_cli_command(
    intent: RemediationIntent,
    mode: str = "k8s_dryrun",
    dry_run: bool = True,
    namespace: str = "default",
    current_replicas: int = 3,
) -> list[str]:
    """Build strict allowlisted parameterized CLI argv list without any shell interpolation."""
    if mode not in ("k8s_dryrun", "docker"):
        raise ValueError(f"unsupported_cli_mode:{mode}")
    intent_err = _validate_intent(intent)
    if intent_err is not None:
        raise ValueError(f"unsafe_intent:{intent_err}")
    ns_err = _validate_identifier(namespace, "namespace", _SAFE_ID_RE)
    if ns_err is not None:
        raise ValueError(ns_err)
    if current_replicas < 1:
        raise ValueError("current_replicas_must_be_positive")

    target = intent.target_id
    target_replicas = max(1, current_replicas + intent.replica_delta)

    if mode == "k8s_dryrun":
        dry_flag = "--dry-run=server"
        if intent.action_type == ActionType.RESTART_SERVICE:
            return ["kubectl", "rollout", "restart", f"deployment/{target}", "-n", namespace, dry_flag]
        if intent.action_type == ActionType.SCALE_REPLICAS:
            return ["kubectl", "scale", f"deployment/{target}", f"--replicas={target_replicas}", "-n", namespace, dry_flag]
        if intent.action_type == ActionType.ROLLBACK_SHA:
            sha = intent.target_git_sha
            assert sha is not None
            return [
                "kubectl",
                "set",
                "image",
                f"deployment/{target}",
                f"{target}=sentinel/{target}:{sha}",
                "-n",
                namespace,
                dry_flag,
            ]
        if intent.action_type == ActionType.THROTTLE_POOL:
            pct = int(round(max(intent.shed_pct, intent.estimated_load_shift_pct) * 100))
            return [
                "kubectl",
                "annotate",
                f"deployment/{target}",
                f"sentinel.io/pool-throttle-pct={pct}",
                "--overwrite",
                "-n",
                namespace,
                dry_flag,
            ]
        if intent.action_type == ActionType.SHED_NONCRITICAL:
            pct = int(round(intent.shed_pct * 100))
            return [
                "kubectl",
                "annotate",
                f"deployment/{target}",
                f"sentinel.io/shed-noncritical-pct={pct}",
                "--overwrite",
                "-n",
                namespace,
                dry_flag,
            ]
        raise ValueError(f"unsupported_action:{intent.action_type}")

    # Docker Compose parameterized argv list (zero shell invocation)
    prefix = ["docker", "compose", "--dry-run"] if dry_run else ["docker", "compose"]
    if intent.action_type == ActionType.RESTART_SERVICE:
        return [*prefix, "restart", target]
    if intent.action_type == ActionType.SCALE_REPLICAS:
        return [*prefix, "up", "-d", "--no-deps", "--scale", f"{target}={target_replicas}", target]
    if intent.action_type == ActionType.ROLLBACK_SHA:
        return [*prefix, "restart", target]
    if intent.action_type == ActionType.THROTTLE_POOL:
        return [*prefix, "kill", "-s", "USR1", target]
    if intent.action_type == ActionType.SHED_NONCRITICAL:
        return [*prefix, "kill", "-s", "USR2", target]
    raise ValueError(f"unsupported_action:{intent.action_type}")


class SandboxRecoveryActuator:
    """Controlled dry-run, HITL-gated, and rollback-capable RecoveryActuator."""

    def __init__(
        self,
        mode: str | None = None,
        target_base_url: str | None = None,
        sandbox_token: str | None = None,
        hmac_secret: str | None = None,
        ledger: PoEMLedger | None = None,
        inventory: SignedInventoryRegistry | None = None,
        registry: ExtensionRegistry | None = None,
        state_reader: Callable[[], dict[str, Any]] | None = None,
        state_writer: Callable[[dict[str, Any]], None] | None = None,
        action_callback: Callable[[RemediationIntent], tuple[bool, str]] | None = None,
        dry_run_callback: Callable[[RemediationIntent], tuple[bool, str]] | None = None,
        rollback_callback: Callable[[RemediationIntent], tuple[bool, str]] | None = None,
        http_client: httpx.Client | Any | None = None,
        command_runner: Callable[[list[str]], tuple[bool, str]] | None = None,
        initial_state: dict[str, dict[str, Any]] | None = None,
    ) -> None:
        resolved_mode = mode or os.getenv("SENTINEL_ACTUATOR_MODE", "sandbox")
        if resolved_mode not in _ALLOWED_MODES:
            raise ValueError(f"unsupported_actuator_mode:{resolved_mode}")

        self.mode = resolved_mode
        env_url = os.getenv("SENTINEL_TARGET_BASE_URL")
        self.target_base_url = normalize_target_base_url(target_base_url or env_url)
        self._explicit_http = http_client is not None or target_base_url is not None or bool(env_url)
        raw_sandbox_token = (
            sandbox_token
            if sandbox_token is not None
            else os.getenv("SENTINEL_SANDBOX_TOKEN", DEFAULT_SANDBOX_TOKEN)
        )
        self._sandbox_token = raw_sandbox_token
        raw_hmac = hmac_secret if hmac_secret is not None else os.getenv("SENTINEL_HMAC_SECRET", DEFAULT_HMAC_SECRET)
        self._hmac_secret = validate_secret("SENTINEL_HMAC_SECRET", raw_hmac, default_value=DEFAULT_HMAC_SECRET)
        self.ledger = ledger
        self.inventory = inventory
        self.registry = registry
        self.state_reader = state_reader
        self.state_writer = state_writer
        self.action_callback = action_callback
        self.dry_run_callback = dry_run_callback
        self.rollback_callback = rollback_callback
        self._http_client = http_client
        if self._use_http() and self._http_client is None:
            self._sandbox_token = validate_secret(
                "SENTINEL_SANDBOX_TOKEN",
                raw_sandbox_token,
                default_value=DEFAULT_SANDBOX_TOKEN,
            )
        self._pooled_http_client: httpx.Client | None = (
            httpx.Client(base_url=self.target_base_url, timeout=5.0, trust_env=False)
            if (http_client is None and self.target_base_url is not None)
            else None
        )
        self.command_runner = command_runner

        self._lock = threading.RLock()
        self._max_snapshots = 1024
        self._max_consumed = 4096
        self._memory_state: dict[str, dict[str, Any]] = copy.deepcopy(
            initial_state if initial_state is not None else _default_memory_state()
        )
        self._pre_snapshots: OrderedDict[tuple[str, str], dict[str, Any]] = OrderedDict()
        self._consumed_verdicts: OrderedDict[str, None] = OrderedDict()
        self.last_ledger_entry: PoEMLedgerEntry | None = None

    def close(self) -> None:
        """Close owned pooled HTTP client if created."""
        with self._lock:
            if self._pooled_http_client is not None:
                self._pooled_http_client.close()
                self._pooled_http_client = None

    def _use_http(self) -> bool:
        return (
            self.mode == "sandbox"
            and self.action_callback is None
            and self.state_writer is None
            and (self._http_client is not None or self.target_base_url is not None)
        )

    def _record_ledger(
        self,
        incident_id: str,
        event_type: str,
        payload: dict[str, Any],
        verdict_status: str,
    ) -> PoEMLedgerEntry | None:
        if self.ledger is None:
            return None
        entry = self.ledger.append_step(
            incident_id=incident_id,
            event_type=event_type,
            cpb_payload=json.dumps(payload, sort_keys=True, default=str),
            verdict_status=verdict_status,
        )
        self.last_ledger_entry = entry
        return entry

    def get_memory_state(self) -> dict[str, dict[str, Any]]:
        """Return a deep copy of internal in-memory target state for tests."""
        with self._lock:
            return copy.deepcopy(self._memory_state)

    def set_memory_state(self, state: dict[str, dict[str, Any]]) -> None:
        """Replace internal in-memory target state for simulation tests."""
        with self._lock:
            self._memory_state = copy.deepcopy(state)

    def _http_headers(self) -> dict[str, str]:
        return {"X-Sandbox-Token": self._sandbox_token}

    def _active_http_client(self) -> httpx.Client | Any | None:
        with self._lock:
            if self._http_client is not None:
                return self._http_client
            if self._pooled_http_client is None and self.target_base_url is not None:
                self._pooled_http_client = httpx.Client(base_url=self.target_base_url, timeout=5.0)
            return self._pooled_http_client

    def _http_get_state(self) -> dict[str, Any] | None:
        client = self._active_http_client()
        if client is None:
            return None
        try:
            resp = client.get("/admin/state", headers=self._http_headers())
            if resp.status_code == 200:
                data = resp.json()
                if isinstance(data, dict):
                    return data
        except Exception:
            return None
        return None

    def _http_post_action(self, intent: RemediationIntent, dry_run: bool = False) -> tuple[bool, str]:
        client = self._active_http_client()
        if client is None:
            return (False, "http_target_unconfigured")
        payload = intent.model_dump(mode="json")
        payload["dry_run"] = dry_run
        try:
            resp = client.post("/admin/action", json=payload, headers=self._http_headers())
            if 200 <= resp.status_code < 300:
                prefix = "sandbox_http_dry_run_ok" if dry_run else "sandbox_http_executed"
                return (True, f"{prefix}:{intent.action_type.value}:{intent.target_id}")
            return (False, f"sandbox_http_error:{resp.status_code}:{resp.text[:160]}")
        except Exception as exc:
            return (False, f"sandbox_http_exception:{type(exc).__name__}")

    def _capture_state(self) -> dict[str, Any]:
        if self.state_reader is not None:
            return copy.deepcopy(self.state_reader())
        if self._use_http():
            http_state = self._http_get_state()
            if http_state is not None:
                return http_state
        with self._lock:
            return copy.deepcopy(self._memory_state)

    def _validate_policy_and_inventory(self, intent: RemediationIntent) -> str | None:
        err = _validate_intent(intent)
        if err is not None:
            return err

        if self.inventory is not None:
            target_entry = self.inventory.get_verified(intent.target_id)
            if target_entry is None:
                return f"unregistered_or_tampered_target:{intent.target_id}"
            eop_entry = self.inventory.get_verified(intent.eop_id)
            if eop_entry is None or eop_entry.asset_type != "eop":
                return f"unregistered_eop:{intent.eop_id}"
            if intent.target_git_sha is not None and intent.target_git_sha not in target_entry.allowed_git_shas:
                return f"unauthorized_git_sha:{intent.target_git_sha}"

        if self.registry is not None:
            eop = self.registry.get_eop(intent.eop_id)
            if eop is None:
                return f"eop_not_in_registry:{intent.eop_id}"
            if intent.action_type not in eop.allowed_actions:
                return f"action_not_allowed_by_eop:{intent.action_type.value}"

        return None

    def _apply_memory_action(self, intent: RemediationIntent) -> tuple[bool, str]:
        with self._lock:
            node = self._memory_state.get(intent.target_id)
            if node is None:
                return (False, f"unknown_target:{intent.target_id}")

            if intent.action_type == ActionType.RESTART_SERVICE:
                node["mem_util"] = min(float(node.get("mem_util", 0.5)), 0.45)
                node["p99_latency_ms"] = min(float(node.get("p99_latency_ms", 85.0)), 95.0)
                node["error_rate"] = min(float(node.get("error_rate", 0.01)), 0.01)
                node["healthy_replicas"] = int(node.get("replicas", 1))
            elif intent.action_type == ActionType.SCALE_REPLICAS:
                new_replicas = max(1, int(node.get("replicas", 1)) + intent.replica_delta)
                node["replicas"] = new_replicas
                node["healthy_replicas"] = new_replicas
                if intent.replica_delta > 0:
                    scale_ratio = 1.0 / (1.0 + 0.25 * intent.replica_delta)
                    node["cpu_util"] = round(float(node.get("cpu_util", 0.5)) * scale_ratio, 4)
                    node["p99_latency_ms"] = round(float(node.get("p99_latency_ms", 100.0)) * scale_ratio, 2)
            elif intent.action_type == ActionType.ROLLBACK_SHA:
                node["current_git_sha"] = intent.target_git_sha
                node["p99_latency_ms"] = min(float(node.get("p99_latency_ms", 85.0)), 90.0)
                node["error_rate"] = min(float(node.get("error_rate", 0.01)), 0.01)
            elif intent.action_type == ActionType.THROTTLE_POOL:
                shed = max(0.2, intent.estimated_load_shift_pct)
                for svc in self._memory_state.values():
                    if svc.get("node_type") in ("database", "cache"):
                        svc["active_connections"] = max(
                            5, int(round(int(svc.get("active_connections", 40)) * (1.0 - shed * 0.5)))
                        )
                node["p99_latency_ms"] = min(float(node.get("p99_latency_ms", 100.0)), 140.0)
                node["error_rate"] = min(float(node.get("error_rate", 0.01)), 0.015)
            elif intent.action_type == ActionType.SHED_NONCRITICAL:
                node["shed_pct"] = intent.shed_pct
                factor = max(0.4, 1.0 - intent.shed_pct)
                node["cpu_util"] = round(float(node.get("cpu_util", 0.5)) * factor, 4)
                node["mem_util"] = round(float(node.get("mem_util", 0.5)) * max(0.6, factor), 4)
                node["p99_latency_ms"] = round(float(node.get("p99_latency_ms", 120.0)) * factor, 2)
                node["error_rate"] = min(float(node.get("error_rate", 0.01)), 0.015)

            return (True, f"sandbox_memory_executed:{intent.action_type.value}:{intent.target_id}")

    def dry_run(
        self,
        intent: RemediationIntent,
        incident_id: str | None = None,
        *,
        record_ledger: bool = True,
    ) -> tuple[bool, str]:
        """Validate remediation preconditions and run non-mutating dry-run flight check."""
        inc_id = incident_id or _safe_default_incident_id("dryrun", intent.eop_id, intent.target_id)

        def _log_dry_run(payload: dict[str, Any], status: str) -> None:
            if record_ledger:
                self._record_ledger(inc_id, "dry_run", payload, status)

        policy_err = self._validate_policy_and_inventory(intent)
        if policy_err is not None:
            _log_dry_run({"intent": intent.model_dump(mode="json"), "error": policy_err}, "dry_run_failed")
            return (False, f"dry_run_failed:{policy_err}")

        current_replicas = 3
        if self.state_reader is not None:
            raw_state = self.state_reader()
            nodes = raw_state.get("nodes") if isinstance(raw_state.get("nodes"), dict) else raw_state
            if isinstance(nodes, dict) and isinstance(nodes.get(intent.target_id), dict):
                current_replicas = int(nodes[intent.target_id].get("replicas", 3))
        elif not self._use_http() and self.action_callback is None:
            with self._lock:
                node = self._memory_state.get(intent.target_id)
                if node is None:
                    err = f"unknown_target:{intent.target_id}"
                    _log_dry_run({"intent": intent.model_dump(mode="json"), "error": err}, "dry_run_failed")
                    return (False, f"dry_run_failed:{err}")
                current_replicas = int(node.get("replicas", 3))

        if (
            intent.action_type == ActionType.SCALE_REPLICAS
            and current_replicas + intent.replica_delta < 1
        ):
            err = "scale_below_one_replica"
            _log_dry_run({"intent": intent.model_dump(mode="json"), "error": err}, "dry_run_failed")
            return (False, f"dry_run_failed:{err}")

        if self.mode in ("docker", "k8s_dryrun"):
            cmd = build_cli_command(intent, mode=self.mode, dry_run=True, current_replicas=current_replicas)
            if self.command_runner is not None:
                ok, msg = self.command_runner(cmd)
            elif os.getenv("SENTINEL_SUBPROCESS_ACTUATOR", "").lower() in ("1", "true", "yes"):
                ok, msg = _run_allowlisted_subprocess(cmd)
            else:
                ok, msg = (True, f"dry_run_cli_ok:{' '.join(cmd)}")
            _log_dry_run(
                {"intent": intent.model_dump(mode="json"), "cmd": cmd, "message": msg},
                "dry_run_passed" if ok else "dry_run_failed",
            )
            return (ok, msg if ok else f"dry_run_failed:{msg}")

        if self.dry_run_callback is not None:
            ok, msg = self.dry_run_callback(intent)
            _log_dry_run(
                {"intent": intent.model_dump(mode="json"), "message": msg},
                "dry_run_passed" if ok else "dry_run_failed",
            )
            return (ok, msg if ok else f"dry_run_failed:{msg}")

        if self._use_http():
            http_state = self._http_get_state()
            if http_state is not None and isinstance(http_state.get("nodes"), dict):
                if intent.target_id not in http_state["nodes"]:
                    err = f"unknown_target_in_sandbox:{intent.target_id}"
                    _log_dry_run({"intent": intent.model_dump(mode="json"), "error": err}, "dry_run_failed")
                    return (False, f"dry_run_failed:{err}")
            ok_http, msg_http = self._http_post_action(intent, dry_run=True)
            _log_dry_run(
                {"intent": intent.model_dump(mode="json"), "mode": self.mode, "message": msg_http},
                "dry_run_passed" if ok_http else "dry_run_failed",
            )
            return (ok_http, msg_http if ok_http else f"dry_run_failed:{msg_http}")

        msg = f"dry_run_ok:{self.mode}:{intent.action_type.value}:{intent.target_id}"
        _log_dry_run({"intent": intent.model_dump(mode="json"), "mode": self.mode, "message": msg}, "dry_run_passed")
        return (True, msg)

    def execute(
        self,
        intent: RemediationIntent,
        verdict: VerificationVerdict | None = None,
        hitl_token: str | None = None,
        incident_id: str | None = None,
    ) -> tuple[bool, str]:
        """Execute remediation ONLY when authorized by a valid TVK verdict or signed HITL token."""
        inc_id = incident_id or (
            verdict.incident_id
            if verdict is not None
            else _safe_default_incident_id("unverified", intent.eop_id, intent.target_id)
        )

        if verdict is None:
            self._record_ledger(
                inc_id,
                "execution_refused",
                {"intent": intent.model_dump(mode="json"), "reason": "missing_verdict"},
                "refused_missing_verdict",
            )
            return (False, "execution_refused:missing_verdict")

        if verdict.status == VerdictStatus.REJECTED_TAINT:
            self._record_ledger(
                inc_id,
                "execution_refused",
                {"intent": intent.model_dump(mode="json"), "verdict_id": verdict.verdict_id, "reason": "rejected_taint"},
                "refused_rejected_taint",
            )
            return (False, "execution_refused:rejected_taint")

        auto_authorized = verdict.approved_to_execute is True and verdict.status == VerdictStatus.APPROVED_AUTO
        hitl_authorized = (
            verdict.status == VerdictStatus.AWAITING_HITL
            and verdict.requires_hitl is True
            and hitl_token is not None
            and verify_hitl_approval(verdict.verdict_id, hitl_token, self._hmac_secret)
        )
        if not (auto_authorized or hitl_authorized):
            reason = (
                "invalid_or_missing_hitl_token"
                if verdict.requires_hitl
                else f"verdict_{verdict.status.value}_not_approved"
            )
            self._record_ledger(
                inc_id,
                "execution_refused",
                {"intent": intent.model_dump(mode="json"), "verdict_id": verdict.verdict_id, "reason": reason},
                f"refused:{reason}",
            )
            return (False, f"execution_refused:{reason}")

        policy_err = self._validate_policy_and_inventory(intent)
        if policy_err is not None:
            self._record_ledger(
                inc_id,
                "execution_refused",
                {"intent": intent.model_dump(mode="json"), "verdict_id": verdict.verdict_id, "reason": policy_err},
                f"refused:{policy_err}",
            )
            return (False, f"execution_refused:{policy_err}")

        if self.ledger is not None and hasattr(self.ledger, "verify_and_consume_verdict"):
            intent_sha256 = hashlib.sha256(intent.model_dump_json().encode("utf-8")).hexdigest()
            bound_ok, bound_reason = self.ledger.verify_and_consume_verdict(
                verdict.verdict_id,
                intent_sha256,
                verdict.ledger_entry_hmac,
            )
            if not bound_ok:
                self._record_ledger(
                    inc_id,
                    "execution_refused",
                    {
                        "intent": intent.model_dump(mode="json"),
                        "verdict_id": verdict.verdict_id,
                        "reason": bound_reason,
                    },
                    f"refused:{bound_reason}",
                )
                return (False, f"execution_refused:{bound_reason}")
        else:
            with self._lock:
                if verdict.verdict_id in self._consumed_verdicts:
                    self._record_ledger(
                        inc_id,
                        "execution_refused",
                        {
                            "intent": intent.model_dump(mode="json"),
                            "verdict_id": verdict.verdict_id,
                            "reason": "verdict_replay_blocked",
                        },
                        "refused:verdict_replay_blocked",
                    )
                    return (False, "execution_refused:verdict_replay_blocked")
                self._consumed_verdicts[verdict.verdict_id] = None
                self._consumed_verdicts.move_to_end(verdict.verdict_id)
                while len(self._consumed_verdicts) > self._max_consumed:
                    self._consumed_verdicts.popitem(last=False)

        pre_snapshot = self._capture_state()
        snap_key = (inc_id, intent.pre_signed_rollback_token)
        with self._lock:
            self._pre_snapshots[snap_key] = copy.deepcopy(pre_snapshot)
            self._pre_snapshots.move_to_end(snap_key)
            while len(self._pre_snapshots) > self._max_snapshots:
                self._pre_snapshots.popitem(last=False)

        if self.mode in ("docker", "k8s_dryrun"):
            current_replicas = 3
            nodes = pre_snapshot.get("nodes") if isinstance(pre_snapshot.get("nodes"), dict) else pre_snapshot
            if isinstance(nodes, dict) and isinstance(nodes.get(intent.target_id), dict):
                current_replicas = int(nodes[intent.target_id].get("replicas", 3))
            cmd = build_cli_command(
                intent,
                mode=self.mode,
                dry_run=(self.mode == "k8s_dryrun"),
                current_replicas=current_replicas,
            )
            if self.command_runner is not None:
                ok, msg = self.command_runner(cmd)
            elif os.getenv("SENTINEL_SUBPROCESS_ACTUATOR", "").lower() in ("1", "true", "yes"):
                ok, msg = _run_allowlisted_subprocess(cmd)
            else:
                ok, msg = (True, f"cli_executed:{' '.join(cmd)}")
        elif self.action_callback is not None:
            ok, msg = self.action_callback(intent)
        elif self._use_http():
            ok, msg = self._http_post_action(intent)
        else:
            ok, msg = self._apply_memory_action(intent)

        pre_hash = hashlib.sha256(json.dumps(pre_snapshot, sort_keys=True, default=str).encode("utf-8")).hexdigest()
        hitl_operator = hitl_token.split(":", 1)[0] if (hitl_authorized and hitl_token and ":" in hitl_token) else None
        self._record_ledger(
            inc_id,
            "execute",
            {
                "intent": intent.model_dump(mode="json"),
                "verdict_id": verdict.verdict_id,
                "hitl_authorized": hitl_authorized,
                "operator": hitl_operator,
                "pre_state_sha256": pre_hash,
                "message": msg,
            },
            "executed" if ok else "execution_failed",
        )
        return (ok, msg)

    def _build_rollback_intent(
        self,
        intent: RemediationIntent,
        rollback_action: ActionType,
        pre_snapshot: dict[str, Any] | None,
    ) -> RemediationIntent:
        target_sha = intent.target_git_sha
        if pre_snapshot is not None:
            nodes = pre_snapshot.get("nodes") if isinstance(pre_snapshot.get("nodes"), dict) else pre_snapshot
            if isinstance(nodes, dict) and isinstance(nodes.get(intent.target_id), dict):
                prev_sha = nodes[intent.target_id].get("current_git_sha")
                if isinstance(prev_sha, str) and _SAFE_SHA_RE.fullmatch(prev_sha):
                    target_sha = prev_sha

        if rollback_action == ActionType.ROLLBACK_SHA and not target_sha:
            rollback_action = ActionType.SCALE_REPLICAS

        inv_delta = -intent.replica_delta if intent.action_type == ActionType.SCALE_REPLICAS else 0
        inv_delta = max(-4, min(10, inv_delta))

        return RemediationIntent(
            target_id=intent.target_id,
            eop_id=intent.eop_id,
            action_type=rollback_action,
            target_git_sha=target_sha if rollback_action == ActionType.ROLLBACK_SHA else None,
            replica_delta=inv_delta,
            shed_pct=0.0,
            estimated_load_shift_pct=0.0,
            pre_signed_rollback_token=intent.pre_signed_rollback_token,
        )

    def rollback(
        self,
        intent: RemediationIntent,
        eop: SymptomEOP | None = None,
        incident_id: str | None = None,
        event_type: str = "rollback",
    ) -> tuple[bool, str]:
        """Restore pre-execution state or run compensating rollback using pre-signed token."""
        inc_id = incident_id or _safe_default_incident_id("rollback", intent.eop_id, intent.target_id)
        intent_err = _validate_intent(intent)
        if intent_err is not None:
            self._record_ledger(
                inc_id,
                event_type,
                {"intent": intent.model_dump(mode="json"), "error": intent_err},
                "rollback_failed",
            )
            return (False, f"rollback_failed:{intent_err}")

        with self._lock:
            snap_hit = self._pre_snapshots.get((inc_id, intent.pre_signed_rollback_token))
            pre_snapshot = copy.deepcopy(snap_hit)

        rollback_action = eop.rollback_action if eop is not None else _DEFAULT_ROLLBACK_ACTION[intent.action_type]
        rb_intent = self._build_rollback_intent(intent, rollback_action, pre_snapshot)

        if self.rollback_callback is not None:
            ok, msg = self.rollback_callback(rb_intent)
        elif self.mode == "webhook":
            ok, msg = (False, "webhook_rollback_not_configured")
        elif self.mode in ("sandbox", "memory") and self.state_writer is not None and pre_snapshot is not None:
            try:
                self.state_writer(copy.deepcopy(pre_snapshot))
            except Exception as exc:
                err_msg = f"rollback_state_writer_error:{type(exc).__name__}:{exc}"
                self._record_ledger(
                    inc_id,
                    event_type,
                    {"intent": intent.model_dump(mode="json"), "error": err_msg},
                    "rollback_failed",
                )
                return (False, err_msg)
            ok, msg = (True, f"rollback_restored_snapshot:{intent.pre_signed_rollback_token}")
        elif self.mode in ("docker", "k8s_dryrun"):
            cmd = build_cli_command(rb_intent, mode=self.mode, dry_run=(self.mode == "k8s_dryrun"))
            if self.command_runner is not None:
                ok, msg = self.command_runner(cmd)
            elif os.getenv("SENTINEL_SUBPROCESS_ACTUATOR", "").lower() in ("1", "true", "yes"):
                ok, msg = _run_allowlisted_subprocess(cmd)
            else:
                ok, msg = (True, f"rollback_cli_executed:{' '.join(cmd)}")
        elif self.action_callback is not None:
            ok, msg = self.action_callback(rb_intent)
        elif self._use_http():
            ok, msg = self._http_post_action(rb_intent)
        else:
            if pre_snapshot is not None:
                with self._lock:
                    self._memory_state = copy.deepcopy(pre_snapshot)
                ok, msg = (True, f"rollback_restored_memory_state:{intent.pre_signed_rollback_token}")
            else:
                ok, msg = self._apply_memory_action(rb_intent)

        self._record_ledger(
            inc_id,
            event_type,
            {
                "original_intent": intent.model_dump(mode="json"),
                "rollback_intent": rb_intent.model_dump(mode="json"),
                "rollback_token": intent.pre_signed_rollback_token,
                "had_pre_snapshot": pre_snapshot is not None,
                "message": msg,
            },
            "rolled_back" if ok else "rollback_failed",
        )
        return (ok, msg)
