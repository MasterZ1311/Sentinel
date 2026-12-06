"""Telemetry adapter collecting live Prometheus/OTel or deterministic sandbox snapshots."""

from __future__ import annotations

import math
import os
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from typing import Any, Literal

import httpx
from fastapi.testclient import TestClient
from prometheus_client.parser import text_string_to_metric_families

from sentinel_pcc.contracts import (
    ActionType,
    CausalSpan,
    RemediationIntent,
    ServiceEdge,
    ServiceNode,
    TelemetrySnapshot,
    utc_normalize,
    utc_now,
)
from sentinel_pcc.net_utils import normalize_target_base_url


def _parse_prometheus_metrics(metrics_text: str) -> dict[str, dict[str, Any]]:
    """Parse Prometheus text exposition into per-service metric dicts."""
    parsed: dict[str, dict[str, Any]] = {}
    metric_map = {
        "sentinel_service_replicas": ("replicas", int),
        "sentinel_service_healthy_replicas": ("healthy_replicas", int),
        "sentinel_service_cpu_util": ("cpu_util", float),
        "sentinel_service_mem_util": ("mem_util", float),
        "sentinel_service_p99_latency_ms": ("p99_latency_ms", float),
        "sentinel_service_error_rate": ("error_rate", float),
        "sentinel_service_active_connections": ("active_connections", int),
        "sentinel_service_max_connections": ("max_connections", int),
        "sentinel_service_shed_pct": ("shed_pct", float),
    }

    for family in text_string_to_metric_families(metrics_text):
        if family.name == "sentinel_service_info":
            for sample in family.samples:
                svc = sample.labels.get("service")
                if not svc:
                    continue
                bucket = parsed.setdefault(svc, {})
                if "node_type" in sample.labels:
                    bucket["node_type"] = sample.labels["node_type"]
                if "git_sha" in sample.labels:
                    bucket["current_git_sha"] = sample.labels["git_sha"]
            continue

        target_spec = metric_map.get(family.name)
        if target_spec is None:
            continue
        field_name, caster = target_spec
        for sample in family.samples:
            svc = sample.labels.get("service")
            if not svc:
                continue
            val = float(sample.value)
            if not math.isfinite(val):
                continue
            bucket = parsed.setdefault(svc, {})
            if "node_type" in sample.labels and "node_type" not in bucket:
                bucket["node_type"] = sample.labels["node_type"]
            bucket[field_name] = caster(val)

    return parsed


def _parse_iso_dt(raw: str | datetime) -> datetime:
    dt = raw if isinstance(raw, datetime) else datetime.fromisoformat(raw)
    return utc_normalize(dt)


def _merge_alerts_and_logs(alerts: Any, logs: Any) -> list[str]:
    merged: list[str] = [str(item) for item in (alerts or [])]
    seen = set(merged)
    for raw_log in logs or []:
        text = str(raw_log).strip()
        if not text or text in seen:
            continue
        prefixed = text if text.startswith("[log]") else f"[log] {text}"
        if prefixed not in seen:
            merged.append(prefixed)
            seen.add(prefixed)
    return merged


class SandboxTelemetrySource:
    """Layer 1 adapter satisfying `sentinel_pcc.contracts.TelemetrySource`.

    Supports both:
      - ``mode="memory"``: fast deterministic in-memory 3-tier state simulation.
      - ``mode="http"`` / ``mode="testclient"``: live scraping of `/metrics`
        (Prometheus text), `/topology` (JSON), and `/spans` (JSON buffer).
    """

    def __init__(
        self,
        mode: Literal["memory", "http", "testclient"] | None = None,
        base_url: str | None = None,
        sandbox_token: str | None = None,
        timeout_sec: float = 2.5,
        http_client: httpx.Client | TestClient | None = None,
        app: Any | None = None,
        engine: Any | None = None,
    ) -> None:
        if mode is None:
            if http_client is not None or base_url is not None:
                resolved_mode: Literal["memory", "http", "testclient"] = "http"
            elif app is not None:
                resolved_mode = "testclient"
            else:
                resolved_mode = "memory"
        else:
            resolved_mode = mode

        self.mode = resolved_mode
        raw_url = base_url if base_url is not None else os.getenv("SENTINEL_TARGET_BASE_URL", "http://127.0.0.1:8010")
        normalized = normalize_target_base_url(raw_url, default="http://127.0.0.1:8010")
        assert normalized is not None
        self.base_url = normalized
        self._sandbox_token = sandbox_token
        self.timeout_sec = max(0.2, float(timeout_sec))
        self._owns_client = False
        self._client: httpx.Client | TestClient | None = None
        self._engine: Any | None = None
        self._executor: ThreadPoolExecutor | None = None

        if self.mode == "memory":
            from sandbox.target_app import SandboxStateEngine

            self._engine = engine or SandboxStateEngine()
        elif self.mode == "testclient":
            if http_client is not None:
                self._client = http_client
            else:
                from sandbox.target_app import create_target_app

                target_app = app or create_target_app(engine=engine, sandbox_token=sandbox_token)
                self._client = TestClient(target_app)
                self._owns_client = True
        else:
            if http_client is not None:
                self._client = http_client
            else:
                timeout_cfg = httpx.Timeout(self.timeout_sec, connect=min(1.5, self.timeout_sec))
                self._client = httpx.Client(
                    base_url=self.base_url,
                    timeout=timeout_cfg,
                    trust_env=False,
                )
                self._owns_client = True
                self._executor = ThreadPoolExecutor(max_workers=3)

    def _token_headers(self) -> dict[str, str]:
        token = (
            self._sandbox_token
            if self._sandbox_token is not None
            else os.getenv("SENTINEL_SANDBOX_TOKEN", "dev-sandbox-token")
        )
        return {"X-Sandbox-Token": token}

    def close(self) -> None:
        """Close owned HTTP/TestClient and thread-pool resources."""
        if self._executor is not None:
            self._executor.shutdown(wait=False)
            self._executor = None
        if self._owns_client and self._client is not None:
            self._client.close()

    def __enter__(self) -> SandboxTelemetrySource:
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()

    def fetch_snapshot(self) -> TelemetrySnapshot:
        """Fetch a fresh TelemetrySnapshot (<= 10s TTL) from memory or target HTTP endpoints."""
        if self.mode == "memory":
            assert self._engine is not None
            st = self._engine.get_state()
            nodes = [
                ServiceNode(
                    service_id=n["service_id"],
                    node_type=n["node_type"],
                    replicas=n["replicas"],
                    healthy_replicas=n["healthy_replicas"],
                    cpu_util=n["cpu_util"],
                    mem_util=n["mem_util"],
                    p99_latency_ms=n["p99_latency_ms"],
                    error_rate=n["error_rate"],
                    active_connections=n["active_connections"],
                    max_connections=n["max_connections"],
                    current_git_sha=n["current_git_sha"],
                )
                for n in st["nodes"].values()
            ]
            edges = [ServiceEdge(source=e["source"], target=e["target"]) for e in st["edges"]]
            spans = [
                CausalSpan(
                    span_id=sp["span_id"],
                    parent_span_id=sp.get("parent_span_id"),
                    service_id=sp["service_id"],
                    timestamp=_parse_iso_dt(sp["timestamp"]),
                    metric_key=sp["metric_key"],
                    metric_value=sp["metric_value"],
                    anomaly_zscore=sp.get("anomaly_zscore", 0.0),
                )
                for sp in st["spans"]
            ]
            return TelemetrySnapshot(
                snapshot_id=f"snap-{uuid.uuid4().hex[:12]}",
                captured_at=utc_now(),
                nodes=nodes,
                edges=edges,
                spans=spans,
                active_alerts=_merge_alerts_and_logs(
                    st.get("active_alerts", []), st.get("untrusted_logs", [])
                ),
            )

        assert self._client is not None
        if self._executor is not None and isinstance(self._client, httpx.Client):
            f_metrics = self._executor.submit(self._client.get, "/metrics")
            f_topo = self._executor.submit(self._client.get, "/topology")
            f_spans = self._executor.submit(self._client.get, "/spans")
            metrics_resp = f_metrics.result()
            topo_resp = f_topo.result()
            spans_resp = f_spans.result()
        else:
            metrics_resp = self._client.get("/metrics")
            topo_resp = self._client.get("/topology")
            spans_resp = self._client.get("/spans")
        metrics_resp.raise_for_status()
        topo_resp.raise_for_status()
        spans_resp.raise_for_status()

        prom_by_service = _parse_prometheus_metrics(metrics_resp.text)
        topo_data = topo_resp.json()
        raw_spans = spans_resp.json()
        if isinstance(raw_spans, dict):
            raw_spans = raw_spans.get("spans", [])

        nodes: list[ServiceNode] = []
        for topo_node in topo_data.get("nodes", []):
            svc_id = topo_node["service_id"]
            prom = prom_by_service.get(svc_id, {})
            nodes.append(
                ServiceNode(
                    service_id=svc_id,
                    node_type=prom.get("node_type", topo_node.get("node_type", "service")),
                    replicas=int(prom.get("replicas", topo_node["replicas"])),
                    healthy_replicas=int(prom.get("healthy_replicas", topo_node["healthy_replicas"])),
                    cpu_util=min(1.0, max(0.0, float(prom.get("cpu_util", topo_node["cpu_util"])))),
                    mem_util=min(1.0, max(0.0, float(prom.get("mem_util", topo_node["mem_util"])))),
                    p99_latency_ms=max(0.0, float(prom.get("p99_latency_ms", topo_node["p99_latency_ms"]))),
                    error_rate=min(1.0, max(0.0, float(prom.get("error_rate", topo_node["error_rate"])))),
                    active_connections=int(prom.get("active_connections", topo_node["active_connections"])),
                    max_connections=int(prom.get("max_connections", topo_node["max_connections"])),
                    current_git_sha=str(prom.get("current_git_sha", topo_node["current_git_sha"])),
                )
            )

        edges = [ServiceEdge(source=e["source"], target=e["target"]) for e in topo_data.get("edges", [])]
        spans = [
            CausalSpan(
                span_id=sp["span_id"],
                parent_span_id=sp.get("parent_span_id"),
                service_id=sp["service_id"],
                timestamp=_parse_iso_dt(sp["timestamp"]),
                metric_key=sp["metric_key"],
                metric_value=float(sp["metric_value"]),
                anomaly_zscore=float(sp.get("anomaly_zscore", 0.0)),
            )
            for sp in raw_spans
        ]
        spans.sort(key=lambda item: item.timestamp)

        raw_captured_at = topo_data.get("captured_at")
        captured_at = _parse_iso_dt(raw_captured_at) if raw_captured_at else utc_now()

        return TelemetrySnapshot(
            snapshot_id=f"snap-{uuid.uuid4().hex[:12]}",
            captured_at=captured_at,
            nodes=nodes,
            edges=edges,
            spans=spans,
            active_alerts=_merge_alerts_and_logs(
                topo_data.get("active_alerts", []), topo_data.get("untrusted_logs", [])
            ),
        )

    def get_state(self) -> dict[str, Any]:
        """Return current mutable sandbox state."""
        if self.mode == "memory":
            assert self._engine is not None
            return self._engine.get_state()
        assert self._client is not None
        resp = self._client.get("/admin/state", headers=self._token_headers())
        resp.raise_for_status()
        return dict(resp.json())

    def reset(self) -> dict[str, Any]:
        """Reset sandbox state back to healthy baseline."""
        if self.mode == "memory":
            assert self._engine is not None
            return self._engine.reset()
        assert self._client is not None
        resp = self._client.post("/admin/reset", headers=self._token_headers())
        resp.raise_for_status()
        data = resp.json()
        return dict(data.get("state", data))

    def set_state(
        self,
        state_or_service: dict[str, Any] | str | None = None,
        *,
        service_id: str | None = None,
        scenario: str | None = None,
        updates: dict[str, Any] | None = None,
        node_updates: dict[str, dict[str, Any]] | None = None,
        alerts: list[str] | None = None,
        untrusted_log: str | None = None,
        spans: list[dict[str, Any]] | None = None,
        sticky_fault: bool | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        """Mutate sandbox state via scenario name, service overrides, or raw alert/span injection."""
        resolved_node_updates: dict[str, dict[str, Any]] = {
            k: dict(v) for k, v in (node_updates or {}).items()
        }
        resolved_service = service_id
        resolved_updates = dict(updates or {})
        resolved_scenario = scenario
        resolved_alerts = alerts
        resolved_untrusted_log = untrusted_log
        resolved_spans = spans
        resolved_sticky = sticky_fault

        if isinstance(state_or_service, str):
            resolved_service = resolved_service or state_or_service
        elif isinstance(state_or_service, dict):
            known_top_keys = {
                "scenario",
                "service_id",
                "updates",
                "node_updates",
                "alerts",
                "active_alerts",
                "untrusted_log",
                "spans",
                "sticky_fault",
            }
            for key, val in state_or_service.items():
                if key == "scenario":
                    resolved_scenario = resolved_scenario or val
                elif key == "service_id":
                    resolved_service = resolved_service or val
                elif key == "updates" and isinstance(val, dict):
                    resolved_updates.update(val)
                elif key == "node_updates" and isinstance(val, dict):
                    resolved_node_updates.update(val)
                elif key in ("alerts", "active_alerts") and isinstance(val, list):
                    resolved_alerts = list(val)
                elif key == "untrusted_log":
                    resolved_untrusted_log = val
                elif key == "spans" and isinstance(val, list):
                    resolved_spans = list(val)
                elif key == "sticky_fault":
                    resolved_sticky = bool(val)
                elif key not in known_top_keys and isinstance(val, dict):
                    resolved_node_updates[key] = dict(val)

        if kwargs:
            if resolved_service:
                resolved_updates.update(kwargs)
            else:
                for key, val in kwargs.items():
                    if isinstance(val, dict):
                        resolved_node_updates[key] = dict(val)

        if self.mode == "memory":
            assert self._engine is not None
            return self._engine.apply_fault(
                scenario=resolved_scenario,
                service_id=resolved_service,
                updates=resolved_updates or None,
                node_updates=resolved_node_updates or None,
                alerts=resolved_alerts,
                untrusted_log=resolved_untrusted_log,
                spans=resolved_spans,
                sticky_fault=resolved_sticky,
            )

        assert self._client is not None
        payload: dict[str, Any] = {
            "scenario": resolved_scenario,
            "service_id": resolved_service,
            "updates": resolved_updates or None,
            "node_updates": resolved_node_updates or None,
            "alerts": resolved_alerts,
            "untrusted_log": resolved_untrusted_log,
            "spans": resolved_spans,
            "sticky_fault": resolved_sticky,
        }
        resp = self._client.post(
            "/admin/fault",
            json={k: v for k, v in payload.items() if v is not None},
            headers=self._token_headers(),
        )
        resp.raise_for_status()
        data = resp.json()
        return dict(data.get("state", data))

    def apply_action(
        self,
        action: RemediationIntent | dict[str, Any] | ActionType | str,
        *,
        target_id: str | None = None,
        target_git_sha: str | None = None,
        replica_delta: int = 0,
        shed_pct: float = 0.0,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Apply a remediation action against the in-memory or HTTP sandbox."""
        if isinstance(action, RemediationIntent):
            action_type = action.action_type.value
            resolved_target = action.target_id
            resolved_sha = action.target_git_sha
            resolved_delta = action.replica_delta
            resolved_shed = action.shed_pct
        elif isinstance(action, dict):
            raw_act = action["action_type"]
            action_type = raw_act.value if isinstance(raw_act, ActionType) else str(raw_act)
            resolved_target = str(action.get("target_id") or target_id)
            resolved_sha = action.get("target_git_sha", target_git_sha)
            resolved_delta = int(action.get("replica_delta", replica_delta))
            resolved_shed = float(action.get("shed_pct", shed_pct))
            dry_run = bool(action.get("dry_run", dry_run))
        else:
            action_type = action.value if isinstance(action, ActionType) else str(action)
            if not target_id:
                raise ValueError("target_id is required when passing raw action_type")
            resolved_target = target_id
            resolved_sha = target_git_sha
            resolved_delta = replica_delta
            resolved_shed = shed_pct

        if self.mode == "memory":
            assert self._engine is not None
            return self._engine.apply_action(
                action_type=action_type,
                target_id=resolved_target,
                target_git_sha=resolved_sha,
                replica_delta=resolved_delta,
                shed_pct=resolved_shed,
                dry_run=dry_run,
            )

        assert self._client is not None
        resp = self._client.post(
            "/admin/action",
            json={
                "action_type": action_type,
                "target_id": resolved_target,
                "target_git_sha": resolved_sha,
                "replica_delta": resolved_delta,
                "shed_pct": resolved_shed,
                "dry_run": dry_run,
            },
            headers=self._token_headers(),
        )
        resp.raise_for_status()
        return dict(resp.json())
