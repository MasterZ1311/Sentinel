"""Plug-and-play external telemetry normalizers (Alertmanager, OTLP JSON, flat fleet metrics)."""

from __future__ import annotations

import math
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from sentinel_pcc.contracts import (
    CausalSpan,
    ServiceEdge,
    ServiceNode,
    TelemetrySnapshot,
    utc_normalize,
    utc_now,
)

SourceFormat = Literal["auto", "sentinel", "alertmanager", "otlp", "simple"]
_VALID_NODE_TYPES = frozenset({"service", "database", "cache", "gateway"})


def _safe_float(value: Any, default: float = 0.0) -> float:
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return default
    return parsed if math.isfinite(parsed) else default


def _clamp01(value: Any, default: float = 0.0) -> float:
    val = _safe_float(value, default)
    return max(0.0, min(1.0, val))


def _safe_int(value: Any, default: int = 1, minimum: int = 0) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    return max(minimum, parsed)


def _parse_iso_dt(raw: Any, fallback: datetime | None = None) -> datetime:
    base = fallback or utc_now()
    if isinstance(raw, datetime):
        return utc_normalize(raw)
    if isinstance(raw, str) and raw.strip():
        text = raw.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            return utc_normalize(datetime.fromisoformat(text))
        except ValueError:
            pass
    return base


def _infer_node_type(service_id: str, raw_type: Any = None) -> str:
    candidate = str(raw_type or "").strip().lower()
    if candidate in _VALID_NODE_TYPES:
        return candidate
    low = service_id.lower()
    if "gateway" in low or "ingress" in low or "edge" in low:
        return "gateway"
    if any(tok in low for tok in ("db", "postgres", "mysql", "rds", "mongo", "sql")):
        return "database"
    if any(tok in low for tok in ("cache", "redis", "memcached")):
        return "cache"
    return "service"


def _otlp_attrs_to_dict(attrs: Any) -> dict[str, Any]:
    """Flatten OTLP KeyValue array [{'key': ..., 'value': {'stringValue': ...}}] into dict."""
    out: dict[str, Any] = {}
    if isinstance(attrs, dict):
        return dict(attrs)
    if not isinstance(attrs, list):
        return out
    for item in attrs:
        if not isinstance(item, dict):
            continue
        key = str(item.get("key") or "").strip()
        if not key:
            continue
        raw_val = item.get("value")
        if isinstance(raw_val, dict):
            if "stringValue" in raw_val:
                out[key] = raw_val["stringValue"]
            elif "intValue" in raw_val:
                out[key] = _safe_int(raw_val["intValue"], 0, minimum=-10_000_000)
            elif "doubleValue" in raw_val:
                out[key] = _safe_float(raw_val["doubleValue"], 0.0)
            elif "boolValue" in raw_val:
                out[key] = bool(raw_val["boolValue"])
        elif raw_val is not None:
            out[key] = raw_val
    return out


def _infer_metric_signal(node: ServiceNode) -> tuple[str, float, float]:
    """Infer primary telemetry signal key, value, and anomaly z-score from node metrics."""
    pool_ratio = node.active_connections / max(1, node.max_connections)
    if node.node_type in ("database", "cache") and pool_ratio >= 0.78:
        z = round(max(3.0, min(6.5, 2.5 + (pool_ratio - 0.75) * 14.0)), 3)
        return ("db.pool_ratio", round(pool_ratio, 4), z)
    if node.mem_util >= 0.78:
        z = round(max(2.8, min(6.5, 2.4 + (node.mem_util - 0.75) * 15.0)), 3)
        return (f"{node.service_id}.mem_util", round(node.mem_util, 4), z)
    if node.cpu_util >= 0.80:
        z = round(max(2.6, min(6.0, 2.2 + (node.cpu_util - 0.75) * 14.0)), 3)
        return (f"{node.service_id}.cpu_util", round(node.cpu_util, 4), z)
    if node.p99_latency_ms >= 220.0 or node.error_rate >= 0.03:
        lat_z = 2.0 + (max(0.0, node.p99_latency_ms - 120.0) / 100.0)
        err_z = 2.0 + node.error_rate * 40.0
        if node.error_rate >= 0.03 and err_z >= lat_z:
            return (f"{node.service_id}.error_rate", round(node.error_rate, 4), round(min(6.5, err_z), 3))
        return (f"{node.service_id}.p99_ms", round(node.p99_latency_ms, 2), round(min(6.5, lat_z), 3))
    if node.healthy_replicas < node.replicas:
        return (f"{node.service_id}.healthy_replicas", float(node.healthy_replicas), 3.4)
    return (f"{node.service_id}.p99_ms", round(node.p99_latency_ms, 2), 0.35)


def _generate_spans_from_topology(
    nodes: list[ServiceNode],
    edges: list[ServiceEdge],
    captured_at: datetime,
) -> list[CausalSpan]:
    """Construct causal spans ordered by severity/topology so t_cause <= t_effect holds cleanly."""
    signals = {n.service_id: _infer_metric_signal(n) for n in nodes}
    ordered = sorted(nodes, key=lambda n: signals[n.service_id][2], reverse=True)
    parent_by_target: dict[str, str] = {}
    for edge in edges:
        parent_by_target.setdefault(edge.target, edge.source)

    spans: list[CausalSpan] = []
    span_id_by_svc: dict[str, str] = {}
    base_offset = max(2, len(ordered))
    for idx, node in enumerate(ordered):
        sid = f"sp-{node.service_id}-{uuid.uuid4().hex[:6]}"
        span_id_by_svc[node.service_id] = sid
        m_key, m_val, z = signals[node.service_id]
        # Highest anomaly (probable root) starts earliest unless explicit parent has higher anomaly
        spans.append(
            CausalSpan(
                span_id=sid,
                parent_span_id=None,
                service_id=node.service_id,
                timestamp=captured_at - timedelta(seconds=max(1, base_offset - idx)),
                metric_key=m_key,
                metric_value=m_val,
                anomaly_zscore=z,
            )
        )

    # Link secondary symptom spans to most anomalous service when causal flow exists
    if len(spans) >= 2 and abs(spans[0].anomaly_zscore) >= 2.0:
        root_sid = spans[0].span_id
        for idx in range(1, len(spans)):
            if abs(spans[idx].anomaly_zscore) >= 1.5:
                spans[idx] = spans[idx].model_copy(update={"parent_span_id": root_sid})
    return spans


def normalize_simple_metrics_payload(payload: dict[str, Any] | list[dict[str, Any]]) -> TelemetrySnapshot:
    """Normalize flat fleet service health JSON into a validated TelemetrySnapshot."""
    now = utc_now()
    if isinstance(payload, list):
        raw_services = payload
        raw_edges: list[dict[str, Any]] = []
        raw_alerts: list[Any] = []
        snap_id = f"snap-simple-{uuid.uuid4().hex[:8]}"
        captured_at = now
    else:
        raw_services = list(payload.get("services") or payload.get("nodes") or [])
        raw_edges = list(payload.get("edges") or [])
        raw_alerts = list(payload.get("active_alerts") or payload.get("alerts") or [])
        snap_id = str(payload.get("snapshot_id") or f"snap-simple-{uuid.uuid4().hex[:8]}")
        captured_at = _parse_iso_dt(payload.get("captured_at"), fallback=now)

    nodes: list[ServiceNode] = []
    edges: list[ServiceEdge] = []
    seen_edges: set[tuple[str, str]] = set()
    for item in raw_services:
        if not isinstance(item, dict):
            continue
        svc_id = str(item.get("service_id") or item.get("id") or item.get("name") or "").strip()
        if not svc_id:
            continue
        replicas = _safe_int(item.get("replicas", 2), default=2, minimum=1)
        healthy = _safe_int(item.get("healthy_replicas", replicas), default=replicas, minimum=0)
        node = ServiceNode(
            service_id=svc_id,
            node_type=_infer_node_type(svc_id, item.get("node_type") or item.get("type")),
            replicas=replicas,
            healthy_replicas=min(healthy, replicas),
            cpu_util=_clamp01(item.get("cpu_util", item.get("cpu", 0.35)), default=0.35),
            mem_util=_clamp01(item.get("mem_util", item.get("mem", 0.45)), default=0.45),
            p99_latency_ms=max(0.0, _safe_float(item.get("p99_latency_ms", item.get("p99_ms", item.get("latency_ms", 45.0))), 45.0)),
            error_rate=_clamp01(item.get("error_rate", 0.002), default=0.002),
            active_connections=_safe_int(item.get("active_connections", 20), default=20, minimum=0),
            max_connections=_safe_int(item.get("max_connections", 200), default=200, minimum=1),
            current_git_sha=str(item.get("current_git_sha") or item.get("git_sha") or "main")[:64],
            shed_pct=_clamp01(item.get("shed_pct", 0.0), default=0.0),
        )
        nodes.append(node)
        for dep in item.get("depends_on") or item.get("targets") or []:
            tgt = str(dep).strip()
            if tgt and tgt != svc_id and (svc_id, tgt) not in seen_edges:
                seen_edges.add((svc_id, tgt))
                edges.append(ServiceEdge(source=svc_id, target=tgt))

    for e in raw_edges:
        if isinstance(e, dict):
            src = str(e.get("source") or "").strip()
            tgt = str(e.get("target") or "").strip()
            if src and tgt and (src, tgt) not in seen_edges:
                seen_edges.add((src, tgt))
                edges.append(ServiceEdge(source=src, target=tgt))

    spans = _generate_spans_from_topology(nodes, edges, captured_at)
    alerts = [str(a) for a in raw_alerts if str(a).strip()]
    if not alerts:
        for sp in spans:
            if abs(sp.anomaly_zscore) >= 2.0:
                alerts.append(f"{sp.service_id}: {sp.metric_key}={sp.metric_value} (z={sp.anomaly_zscore})")

    return TelemetrySnapshot(
        snapshot_id=snap_id,
        captured_at=captured_at,
        nodes=nodes,
        edges=edges,
        spans=spans,
        active_alerts=alerts,
    )


def normalize_alertmanager_payload(payload: dict[str, Any]) -> TelemetrySnapshot:
    """Normalize a Prometheus Alertmanager webhook JSON payload into a TelemetrySnapshot."""
    now = utc_now()
    raw_alerts = list(payload.get("alerts") or [])
    metrics_overrides = payload.get("metrics") if isinstance(payload.get("metrics"), dict) else {}
    raw_edges = list(payload.get("edges") or [])

    nodes_map: dict[str, dict[str, Any]] = {}
    alert_texts: list[str] = []
    spans: list[CausalSpan] = []

    for svc_key, m_vals in metrics_overrides.items():
        if isinstance(m_vals, dict):
            nodes_map[str(svc_key)] = dict(m_vals)

    for idx, alert in enumerate(raw_alerts):
        if not isinstance(alert, dict):
            continue
        status = str(alert.get("status") or "firing").lower()
        labels = alert.get("labels") if isinstance(alert.get("labels"), dict) else {}
        ann = alert.get("annotations") if isinstance(alert.get("annotations"), dict) else {}
        svc = str(
            labels.get("service")
            or labels.get("service_id")
            or labels.get("app")
            or labels.get("job")
            or "unknown-service"
        ).strip()
        alertname = str(labels.get("alertname") or "Alert").strip()
        summary = str(ann.get("summary") or ann.get("description") or alertname).strip()
        alert_texts.append(f"[{status.upper()}] {svc}: {alertname} - {summary}")

        entry = nodes_map.setdefault(svc, {})
        if "git_sha" in labels and "current_git_sha" not in entry:
            entry["current_git_sha"] = str(labels["git_sha"])
        if status == "firing":
            low_name = f"{alertname} {summary}".lower()
            if "oom" in low_name or "mem" in low_name:
                entry.setdefault("mem_util", 0.91)
                entry.setdefault("p99_latency_ms", 380.0)
                entry.setdefault("error_rate", 0.04)
                metric_key = str(labels.get("metric_key") or f"{svc}.mem_util")
                metric_val = _safe_float(ann.get("metric_value"), entry["mem_util"])
                z_score = _safe_float(ann.get("zscore"), 4.3)
            elif "pool" in low_name or "db" in low_name or "connection" in low_name:
                entry.setdefault("active_connections", 92)
                entry.setdefault("max_connections", 100)
                entry.setdefault("p99_latency_ms", 420.0)
                metric_key = str(labels.get("metric_key") or "db.pool_ratio")
                metric_val = _safe_float(ann.get("metric_value"), 0.92)
                z_score = _safe_float(ann.get("zscore"), 4.4)
            elif "sha" in low_name or "deploy" in low_name or "error" in low_name:
                entry.setdefault("error_rate", 0.11)
                entry.setdefault("p99_latency_ms", 510.0)
                metric_key = str(labels.get("metric_key") or f"{svc}.error_rate")
                metric_val = _safe_float(ann.get("metric_value"), entry["error_rate"])
                z_score = _safe_float(ann.get("zscore"), 4.6)
            else:
                entry.setdefault("cpu_util", 0.89)
                entry.setdefault("p99_latency_ms", 310.0)
                entry.setdefault("error_rate", 0.03)
                metric_key = str(labels.get("metric_key") or f"{svc}.cpu_util")
                metric_val = _safe_float(ann.get("metric_value"), entry["cpu_util"])
                z_score = _safe_float(ann.get("zscore"), 3.6)

            starts_at = _parse_iso_dt(alert.get("startsAt"), fallback=now - timedelta(seconds=max(1, 5 - idx)))
            if starts_at > now:
                starts_at = now - timedelta(seconds=1)
            spans.append(
                CausalSpan(
                    span_id=f"sp-am-{idx}-{uuid.uuid4().hex[:6]}",
                    parent_span_id=spans[0].span_id if idx > 0 and spans else None,
                    service_id=svc,
                    timestamp=starts_at,
                    metric_key=metric_key,
                    metric_value=metric_val,
                    anomaly_zscore=z_score,
                )
            )

    nodes = [
        ServiceNode(
            service_id=svc_id,
            node_type=_infer_node_type(svc_id, info.get("node_type")),
            replicas=_safe_int(info.get("replicas", 3), default=3, minimum=1),
            healthy_replicas=min(
                _safe_int(info.get("healthy_replicas", info.get("replicas", 3)), default=3, minimum=0),
                _safe_int(info.get("replicas", 3), default=3, minimum=1),
            ),
            cpu_util=_clamp01(info.get("cpu_util", 0.35), default=0.35),
            mem_util=_clamp01(info.get("mem_util", 0.45), default=0.45),
            p99_latency_ms=max(0.0, _safe_float(info.get("p99_latency_ms", 65.0), 65.0)),
            error_rate=_clamp01(info.get("error_rate", 0.005), default=0.005),
            active_connections=_safe_int(info.get("active_connections", 25), default=25, minimum=0),
            max_connections=_safe_int(info.get("max_connections", 200), default=200, minimum=1),
            current_git_sha=str(info.get("current_git_sha") or "main")[:64],
            shed_pct=_clamp01(info.get("shed_pct", 0.0), default=0.0),
        )
        for svc_id, info in nodes_map.items()
    ]
    edges: list[ServiceEdge] = []
    for e in raw_edges:
        if isinstance(e, dict) and e.get("source") and e.get("target"):
            edges.append(ServiceEdge(source=str(e["source"]), target=str(e["target"])))
    if not edges and len(nodes) >= 2:
        for i in range(len(nodes) - 1):
            edges.append(ServiceEdge(source=nodes[i].service_id, target=nodes[i + 1].service_id))

    if not spans and nodes:
        spans = _generate_spans_from_topology(nodes, edges, now)

    return TelemetrySnapshot(
        snapshot_id=f"snap-am-{uuid.uuid4().hex[:8]}",
        captured_at=now,
        nodes=nodes,
        edges=edges,
        spans=spans,
        active_alerts=alert_texts,
    )


def normalize_otlp_payload(payload: dict[str, Any]) -> TelemetrySnapshot:
    """Normalize OpenTelemetry OTLP trace/resourceSpans JSON into a TelemetrySnapshot."""
    now = utc_now()
    resource_spans = list(payload.get("resourceSpans") or [])
    service_stats: dict[str, dict[str, Any]] = {}
    span_service: dict[str, str] = {}
    raw_spans: list[tuple[str, dict[str, Any]]] = []

    for rs in resource_spans:
        if not isinstance(rs, dict):
            continue
        res = rs.get("resource") if isinstance(rs.get("resource"), dict) else {}
        r_attrs = _otlp_attrs_to_dict(res.get("attributes"))
        svc = str(r_attrs.get("service.name") or r_attrs.get("service") or "unknown-service").strip()
        bucket = service_stats.setdefault(
            svc,
            {
                "git_sha": str(r_attrs.get("git.commit.sha") or r_attrs.get("service.version") or "main")[:64],
                "latencies": [],
                "errors": 0,
                "total": 0,
                "mem_util": 0.40,
                "cpu_util": 0.35,
                "replicas": _safe_int(r_attrs.get("service.replicas", 3), 3, minimum=1),
            },
        )
        for ss in rs.get("scopeSpans") or rs.get("instrumentationLibrarySpans") or []:
            if not isinstance(ss, dict):
                continue
            for sp in ss.get("spans") or []:
                if not isinstance(sp, dict):
                    continue
                sid = str(sp.get("spanId") or uuid.uuid4().hex[:12])
                span_service[sid] = svc
                raw_spans.append((svc, sp))

    edges: list[ServiceEdge] = []
    seen_edges: set[tuple[str, str]] = set()
    causal_spans: list[CausalSpan] = []
    alerts: list[str] = []

    for idx, (svc, sp) in enumerate(raw_spans):
        sid = str(sp.get("spanId") or f"otlp-{idx}")
        parent_id = str(sp.get("parentSpanId") or "").strip() or None
        s_attrs = _otlp_attrs_to_dict(sp.get("attributes"))
        bucket = service_stats[svc]
        bucket["total"] += 1

        if parent_id and parent_id in span_service:
            parent_svc = span_service[parent_id]
            if parent_svc != svc and (parent_svc, svc) not in seen_edges:
                seen_edges.add((parent_svc, svc))
                edges.append(ServiceEdge(source=parent_svc, target=svc))

        status_obj = sp.get("status") if isinstance(sp.get("status"), dict) else {}
        status_code = str(status_obj.get("code") or "").upper()
        is_error = status_code in ("2", "STATUS_CODE_ERROR", "ERROR") or _safe_int(s_attrs.get("http.status_code", 200), 200) >= 500
        if is_error:
            bucket["errors"] += 1

        # Compute duration ms when start/end nanos provided; keep timestamp recent within TTL if simulated
        start_ns = _safe_int(sp.get("startTimeUnixNano", 0), 0, minimum=0)
        end_ns = _safe_int(sp.get("endTimeUnixNano", 0), 0, minimum=0)
        duration_ms = _safe_float(s_attrs.get("latency_ms"), 0.0)
        if duration_ms <= 0.0 and end_ns > start_ns > 0:
            duration_ms = (end_ns - start_ns) / 1_000_000.0
        duration_ms = max(5.0, duration_ms or 45.0)
        bucket["latencies"].append(duration_ms)

        if "mem_util" in s_attrs:
            bucket["mem_util"] = max(bucket["mem_util"], _clamp01(s_attrs["mem_util"]))
        if "cpu_util" in s_attrs:
            bucket["cpu_util"] = max(bucket["cpu_util"], _clamp01(s_attrs["cpu_util"]))

        z_raw = _safe_float(s_attrs.get("anomaly_zscore"), 0.0)
        if z_raw == 0.0:
            if is_error:
                z_raw = 3.8
            elif duration_ms >= 250.0:
                z_raw = min(6.0, 2.2 + duration_ms / 250.0)
            else:
                z_raw = 0.4

        sp_ts = now - timedelta(seconds=max(1, len(raw_spans) - idx))
        if start_ns > 0:
            dt_ns = datetime.fromtimestamp(start_ns / 1_000_000_000.0, tz=timezone.utc)
            if abs((now - dt_ns).total_seconds()) <= 9.0:
                sp_ts = dt_ns

        metric_key = str(s_attrs.get("metric_key") or f"{svc}.p99_ms")
        metric_val = _safe_float(s_attrs.get("metric_value"), duration_ms)
        causal_spans.append(
            CausalSpan(
                span_id=sid,
                parent_span_id=parent_id,
                service_id=svc,
                timestamp=sp_ts,
                metric_key=metric_key,
                metric_value=round(metric_val, 3),
                anomaly_zscore=round(z_raw, 3),
            )
        )
        if abs(z_raw) >= 2.5 or is_error:
            alerts.append(f"OTLP span {sid} ({svc}): {sp.get('name', 'request')} duration={round(duration_ms, 1)}ms z={round(z_raw, 2)}")

    nodes: list[ServiceNode] = []
    for svc, st in service_stats.items():
        lats = sorted(st["latencies"]) or [40.0]
        p99 = lats[min(len(lats) - 1, int(0.99 * (len(lats) - 1)))]
        err_rate = st["errors"] / max(1, st["total"])
        nodes.append(
            ServiceNode(
                service_id=svc,
                node_type=_infer_node_type(svc),
                replicas=st["replicas"],
                healthy_replicas=st["replicas"],
                cpu_util=_clamp01(st["cpu_util"], 0.35),
                mem_util=_clamp01(st["mem_util"], 0.45),
                p99_latency_ms=round(p99, 2),
                error_rate=round(_clamp01(err_rate, 0.0), 4),
                active_connections=25,
                max_connections=200,
                current_git_sha=st["git_sha"],
            )
        )

    return TelemetrySnapshot(
        snapshot_id=f"snap-otlp-{uuid.uuid4().hex[:8]}",
        captured_at=now,
        nodes=nodes,
        edges=edges,
        spans=causal_spans,
        active_alerts=alerts,
    )


def normalize_telemetry_payload(
    payload: Any,
    *,
    source_format: SourceFormat = "auto",
) -> tuple[str, TelemetrySnapshot]:
    """Auto-detect or parse explicit external telemetry payload into TelemetrySnapshot."""
    fmt = source_format
    if fmt == "auto":
        if isinstance(payload, list):
            fmt = "simple"
        elif isinstance(payload, dict):
            if "resourceSpans" in payload:
                fmt = "otlp"
            elif "alerts" in payload and isinstance(payload.get("alerts"), list) and "nodes" not in payload:
                fmt = "alertmanager"
            elif "nodes" in payload and "spans" in payload and "snapshot_id" in payload:
                fmt = "sentinel"
            else:
                fmt = "simple"
        else:
            raise ValueError("unsupported_telemetry_payload_type")

    if fmt == "sentinel":
        return ("sentinel", TelemetrySnapshot.model_validate(payload))
    if fmt == "alertmanager":
        if not isinstance(payload, dict):
            raise ValueError("alertmanager_payload_must_be_object")
        return ("alertmanager", normalize_alertmanager_payload(payload))
    if fmt == "otlp":
        if not isinstance(payload, dict):
            raise ValueError("otlp_payload_must_be_object")
        return ("otlp", normalize_otlp_payload(payload))
    if fmt == "simple":
        if not isinstance(payload, (dict, list)):
            raise ValueError("simple_payload_must_be_object_or_list")
        return ("simple", normalize_simple_metrics_payload(payload))
    raise ValueError(f"unsupported_telemetry_format:{fmt}")
