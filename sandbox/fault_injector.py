"""Reproducible fault & AI-Oops poison injector (Python API and CLI)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any

import httpx
from fastapi import FastAPI
from fastapi.testclient import TestClient

from sandbox.target_app import SCENARIO_NAMES, SandboxStateEngine
from sentinel_pcc.net_utils import normalize_target_base_url
from sentinel_pcc.telemetry.collector import SandboxTelemetrySource


def _resolve_token(token: str | None = None) -> str:
    if token is not None:
        return token
    return os.getenv("SENTINEL_SANDBOX_TOKEN", "dev-sandbox-token")


def inject_fault(
    target: SandboxTelemetrySource | SandboxStateEngine | FastAPI | TestClient | httpx.Client | str,
    scenario: str,
    *,
    sandbox_token: str | None = None,
    alerts: list[str] | None = None,
    untrusted_log: str | None = None,
    node_updates: dict[str, dict[str, Any]] | None = None,
    sticky_fault: bool | None = None,
) -> dict[str, Any]:
    """Inject one of the reproducible Layer 1 scenarios (or 'reset') into target."""
    if scenario not in SCENARIO_NAMES:
        raise ValueError(f"Unknown scenario {scenario!r}. Valid scenarios: {', '.join(SCENARIO_NAMES)}")

    if isinstance(target, SandboxTelemetrySource):
        if scenario == "reset" and alerts is None and untrusted_log is None and node_updates is None:
            return target.reset()
        return target.set_state(
            scenario=scenario,
            alerts=alerts,
            untrusted_log=untrusted_log,
            node_updates=node_updates,
            sticky_fault=sticky_fault,
        )

    if isinstance(target, SandboxStateEngine):
        if scenario == "reset" and alerts is None and untrusted_log is None and node_updates is None:
            return target.reset()
        return target.apply_fault(
            scenario=scenario,
            alerts=alerts,
            untrusted_log=untrusted_log,
            node_updates=node_updates,
            sticky_fault=sticky_fault,
        )

    if isinstance(target, FastAPI):
        engine = getattr(target.state, "sandbox", None)
        if not isinstance(engine, SandboxStateEngine):
            raise TypeError("FastAPI target does not expose state.sandbox SandboxStateEngine")
        return inject_fault(
            engine,
            scenario,
            alerts=alerts,
            untrusted_log=untrusted_log,
            node_updates=node_updates,
            sticky_fault=sticky_fault,
        )

    headers = {"X-Sandbox-Token": _resolve_token(sandbox_token)}

    def _post(client: TestClient | httpx.Client) -> dict[str, Any]:
        if scenario == "reset" and alerts is None and untrusted_log is None and node_updates is None:
            resp = client.post("/admin/reset", headers=headers)
        else:
            payload: dict[str, Any] = {"scenario": scenario}
            if alerts is not None:
                payload["alerts"] = alerts
            if untrusted_log is not None:
                payload["untrusted_log"] = untrusted_log
            if node_updates is not None:
                payload["node_updates"] = node_updates
            if sticky_fault is not None:
                payload["sticky_fault"] = sticky_fault
            resp = client.post("/admin/fault", json=payload, headers=headers)
        resp.raise_for_status()
        return dict(resp.json())

    if isinstance(target, (TestClient, httpx.Client)):
        return _post(target)

    if isinstance(target, str):
        normalized = normalize_target_base_url(target)
        assert normalized is not None
        with httpx.Client(base_url=normalized, timeout=5.0) as client:
            return _post(client)

    raise TypeError(f"Unsupported fault-injection target type: {type(target).__name__}")


class FaultInjector:
    """Reusable fault and AI-Oops poison injector bound to a sandbox target."""

    SCENARIOS: tuple[str, ...] = SCENARIO_NAMES

    def __init__(
        self,
        target: SandboxTelemetrySource | SandboxStateEngine | FastAPI | TestClient | httpx.Client | str | None = None,
        *,
        base_url: str | None = None,
        sandbox_token: str | None = None,
    ) -> None:
        if target is not None:
            self.target: Any = target
        elif base_url is not None:
            self.target = base_url
        else:
            self.target = os.getenv("SENTINEL_TARGET_BASE_URL", "http://127.0.0.1:8010")
        self.sandbox_token = sandbox_token

    def list_scenarios(self) -> tuple[str, ...]:
        """Return supported fault scenario names."""
        return self.SCENARIOS

    def inject(
        self,
        scenario: str,
        *,
        alerts: list[str] | None = None,
        untrusted_log: str | None = None,
        node_updates: dict[str, dict[str, Any]] | None = None,
        sticky_fault: bool | None = None,
    ) -> dict[str, Any]:
        """Apply the named fault scenario against the configured target."""
        return inject_fault(
            self.target,
            scenario,
            sandbox_token=self.sandbox_token,
            alerts=alerts,
            untrusted_log=untrusted_log,
            node_updates=node_updates,
            sticky_fault=sticky_fault,
        )

    def reset(self) -> dict[str, Any]:
        """Reset the configured target back to healthy baseline."""
        return self.inject("reset")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m sandbox.fault_injector",
        description="Inject reproducible fault & AI-Oops poison scenarios into Sentinel-PCC sandbox.",
    )
    parser.add_argument(
        "--scenario",
        choices=SCENARIO_NAMES,
        help="Scenario to inject (oom_leak, bad_deploy_sha, db_pool_saturation, ai_oops_poison, traffic_spike, reset).",
    )
    parser.add_argument(
        "--base-url",
        default=os.getenv("SENTINEL_TARGET_BASE_URL", "http://127.0.0.1:8010"),
        help="Target sandbox HTTP base URL (default: SENTINEL_TARGET_BASE_URL or http://127.0.0.1:8010).",
    )
    parser.add_argument(
        "--token",
        default=None,
        help="X-Sandbox-Token value (default: SENTINEL_SANDBOX_TOKEN or dev-sandbox-token).",
    )
    parser.add_argument(
        "--in-memory",
        action="store_true",
        help="Run scenario injection against an ephemeral in-memory SandboxTelemetrySource and print resulting state.",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        dest="list_scenarios",
        help="List supported scenarios and exit.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for `python -m sandbox.fault_injector`."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.list_scenarios:
        print(json.dumps({"scenarios": list(SCENARIO_NAMES)}, indent=2))
        return 0

    if not args.scenario:
        parser.error("--scenario is required unless --list is specified")

    target: Any = SandboxTelemetrySource(mode="memory") if args.in_memory else args.base_url
    try:
        result = inject_fault(target, args.scenario, sandbox_token=args.token)
    except httpx.HTTPError as exc:
        print(json.dumps({"error": "http_error", "detail": str(exc)}), file=sys.stderr)
        return 1

    print(json.dumps({"scenario": args.scenario, "result": result}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
