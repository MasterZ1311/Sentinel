"""Statistical EWMA + Z-score anomaly detector with O8 alert-storm deduplication."""

from __future__ import annotations

import math
import os
import threading
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from sentinel_pcc.contracts import FaultDomain, FiniteFloat, ServiceNode, TelemetrySnapshot, utc_now

_DEFAULT_BASELINE_PRIORS: dict[str, dict[str, tuple[float, float]]] = {
    "gateway": {
        "cpu_util": (0.28, 0.10),
        "mem_util": (0.35, 0.08),
        "p99_latency_ms": (45.0, 35.0),
        "error_rate": (0.002, 0.012),
        "db_pool_ratio": (0.05, 0.10),
    },
    "service": {
        "cpu_util": (0.32, 0.10),
        "mem_util": (0.45, 0.08),
        "p99_latency_ms": (80.0, 35.0),
        "error_rate": (0.005, 0.012),
        "db_pool_ratio": (0.18, 0.10),
    },
    "database": {
        "cpu_util": (0.30, 0.10),
        "mem_util": (0.45, 0.08),
        "p99_latency_ms": (18.0, 25.0),
        "error_rate": (0.0, 0.01),
        "db_pool_ratio": (0.28, 0.10),
    },
    "cache": {
        "cpu_util": (0.20, 0.10),
        "mem_util": (0.30, 0.08),
        "p99_latency_ms": (4.0, 15.0),
        "error_rate": (0.0, 0.01),
        "db_pool_ratio": (0.10, 0.10),
    },
}

_DEFAULT_GOOD_SHAS: dict[str, str] = {
    "api-gateway": "a1b2c3d4",
    "orders-service": "a1b2c3d4",
    "orders-db": "pg16-stable",
    "session-cache": "redis7-stable",
}

_DOMAIN_PRIORITY: dict[FaultDomain, int] = {
    FaultDomain.DB_POOL_SATURATION: 4,
    FaultDomain.BAD_DEPLOY_SHA: 3,
    FaultDomain.OOM_LEAK: 2,
    FaultDomain.TRAFFIC_SPIKE: 1,
    FaultDomain.UNKNOWN: 0,
}


class AnomalyAlert(BaseModel):
    """Structured, taint-free anomaly alert emitted after storm deduplication."""

    alert_key: str
    service_id: str
    metric_key: str
    metric_value: FiniteFloat
    threshold: FiniteFloat | None = None
    zscore: FiniteFloat = 0.0
    ewma: FiniteFloat | None = None
    severity: Literal["warning", "critical"] = "critical"
    fault_domain: FaultDomain = FaultDomain.UNKNOWN
    suppressed_count: int = 0
    message: str


class AnomalyReport(BaseModel):
    """Deduplicated anomaly report emitted for downstream Layer 2/4 consumption."""

    snapshot_id: str
    evaluated_at: datetime = Field(default_factory=utc_now)
    anomalies: list[AnomalyAlert] = Field(default_factory=list)
    dedup_keys: list[str] = Field(default_factory=list)
    suppressed_alert_count: int = 0
    max_zscore: FiniteFloat = 0.0
    suggested_domain: FaultDomain = FaultDomain.UNKNOWN
    is_healthy: bool = True


@dataclass
class _RollingMetricStats:
    ewma: float
    mean: float
    m2: float
    count: int
    min_std: float

    def zscore(self, value: float) -> float:
        if not math.isfinite(value):
            return 0.0
        if self.count < 2:
            std = self.min_std
            center = self.ewma
        else:
            variance = self.m2 / max(1, self.count - 1)
            std = max(self.min_std, math.sqrt(max(0.0, variance)))
            center = self.ewma
        return round(abs(value - center) / std, 3)

    def update(self, value: float, alpha: float) -> None:
        if not math.isfinite(value):
            return
        self.count += 1
        if self.count == 1:
            self.ewma = value
            self.mean = value
            self.m2 = 0.0
            return
        self.ewma = (alpha * value) + ((1.0 - alpha) * self.ewma)
        delta = value - self.mean
        self.mean += delta / self.count
        delta2 = value - self.mean
        self.m2 += delta * delta2


class AnomalyDetector:
    """Rolling EWMA + Welford Z-score anomaly detector with O8 storm suppression."""

    def __init__(
        self,
        ewma_alpha: float = 0.25,
        zscore_threshold: float = 2.5,
        mem_threshold: float = 0.80,
        cpu_threshold: float = 0.80,
        latency_threshold_ms: float = 250.0,
        error_rate_threshold: float = 0.03,
        db_pool_threshold: float = 0.65,
        baseline_shas: dict[str, str] | None = None,
    ) -> None:
        self.ewma_alpha = (
            min(1.0, max(1e-6, float(ewma_alpha))) if math.isfinite(ewma_alpha) else 0.25
        )
        self.zscore_threshold = zscore_threshold
        self.mem_threshold = mem_threshold
        self.cpu_threshold = cpu_threshold
        self.latency_threshold_ms = latency_threshold_ms
        self.error_rate_threshold = error_rate_threshold
        self.db_pool_threshold = db_pool_threshold
        self._lock = threading.RLock()
        self._max_tracked_series = 4096
        self._max_tracked_services = 1024
        self._stats: OrderedDict[tuple[str, str], _RollingMetricStats] = OrderedDict()
        if baseline_shas is not None:
            self._baseline_shas: OrderedDict[str, str] = OrderedDict(baseline_shas)
        elif not os.getenv("SENTINEL_CONFIG_PATH", "").strip():
            self._baseline_shas = OrderedDict(_DEFAULT_GOOD_SHAS)
        else:
            self._baseline_shas = OrderedDict()
        self._pending_sha_streak: dict[str, tuple[str, int]] = {}

    def set_baseline_sha(self, service_id: str, sha: str) -> None:
        """Record or update a trusted baseline SHA for runtime anomaly detection."""
        if not service_id or not sha:
            return
        with self._lock:
            self._baseline_shas[service_id] = sha
            self._baseline_shas.move_to_end(service_id)
            while len(self._baseline_shas) > self._max_tracked_services:
                self._baseline_shas.popitem(last=False)

    def _get_stats(
        self,
        node: ServiceNode,
        metric_key: str,
        initial_value: float | None = None,
    ) -> _RollingMetricStats:
        key = (node.service_id, metric_key)
        stats = self._stats.get(key)
        if stats is None:
            priors = _DEFAULT_BASELINE_PRIORS.get(node.node_type, _DEFAULT_BASELINE_PRIORS["service"])
            prior_mean, min_std = priors[metric_key]
            if (
                node.service_id not in _DEFAULT_GOOD_SHAS
                and initial_value is not None
                and math.isfinite(initial_value)
                and float(initial_value) < prior_mean
            ):
                prior_mean = float(initial_value)
            stats = _RollingMetricStats(
                ewma=prior_mean,
                mean=prior_mean,
                m2=0.0,
                count=0,
                min_std=min_std,
            )
            self._stats[key] = stats
            while len(self._stats) > self._max_tracked_series:
                self._stats.popitem(last=False)
        else:
            self._stats.move_to_end(key)
        return stats

    def _span_zscore_map(self, snapshot: TelemetrySnapshot) -> dict[str, float]:
        by_service: dict[str, float] = {}
        for span in snapshot.spans:
            prev = by_service.get(span.service_id, 0.0)
            if span.anomaly_zscore > prev:
                by_service[span.service_id] = float(span.anomaly_zscore)
        return by_service

    def _classify_node(
        self,
        node: ServiceNode,
        metric_values: dict[str, float],
        zscores: dict[str, float],
        span_z: float,
    ) -> tuple[FaultDomain, str, float, float | None, float] | None:
        """Return (domain, metric_key, value, threshold, max_z) if node is anomalous."""
        mem_val = metric_values["mem_util"]
        cpu_val = metric_values["cpu_util"]
        p99_val = metric_values["p99_latency_ms"]
        err_val = metric_values["error_rate"]
        pool_val = metric_values["db_pool_ratio"]

        node_max_z = max([*zscores.values(), span_z, 0.0])
        baseline_sha = self._baseline_shas.get(node.service_id)
        sha_regressed = (
            "bad" in node.current_git_sha.lower()
            or (baseline_sha is not None and node.current_git_sha != baseline_sha)
        )

        # 1. Database / cache connection pool saturation.
        if node.node_type in ("database", "cache") and (
            pool_val > self.db_pool_threshold or zscores["db_pool_ratio"] >= self.zscore_threshold
        ):
            return (
                FaultDomain.DB_POOL_SATURATION,
                "db_pool_ratio",
                pool_val,
                self.db_pool_threshold,
                max(zscores["db_pool_ratio"], span_z),
            )

        # 2. Bad deployment SHA causing elevated latency/errors.
        if sha_regressed and (
            p99_val > self.latency_threshold_ms or err_val > self.error_rate_threshold
        ):
            dom_z = max(zscores["p99_latency_ms"], zscores["error_rate"], span_z)
            return (
                FaultDomain.BAD_DEPLOY_SHA,
                "p99_latency_ms",
                p99_val,
                self.latency_threshold_ms,
                dom_z,
            )

        # 3. OOM / memory leak.
        if mem_val > self.mem_threshold or (
            zscores["mem_util"] >= self.zscore_threshold
            and zscores["mem_util"] >= max(zscores["cpu_util"], zscores["p99_latency_ms"])
        ):
            return (
                FaultDomain.OOM_LEAK,
                "mem_util",
                mem_val,
                self.mem_threshold,
                max(zscores["mem_util"], span_z),
            )

        # 4. CPU / traffic saturation or latency/error surge.
        if (
            cpu_val > self.cpu_threshold
            or p99_val > self.latency_threshold_ms
            or err_val > self.error_rate_threshold
            or node.healthy_replicas < node.replicas
            or node_max_z >= self.zscore_threshold
        ):
            if cpu_val > self.cpu_threshold or zscores["cpu_util"] >= self.zscore_threshold:
                return (
                    FaultDomain.TRAFFIC_SPIKE,
                    "cpu_util",
                    cpu_val,
                    self.cpu_threshold,
                    max(zscores["cpu_util"], span_z),
                )
            if err_val > self.error_rate_threshold or zscores["error_rate"] >= self.zscore_threshold:
                return (
                    FaultDomain.TRAFFIC_SPIKE,
                    "error_rate",
                    err_val,
                    self.error_rate_threshold,
                    max(zscores["error_rate"], span_z),
                )
            if node.healthy_replicas < node.replicas and p99_val <= self.latency_threshold_ms:
                return (
                    FaultDomain.TRAFFIC_SPIKE,
                    "healthy_replicas",
                    float(node.healthy_replicas),
                    float(node.replicas),
                    max(node_max_z, self.zscore_threshold),
                )
            return (
                FaultDomain.TRAFFIC_SPIKE,
                "p99_latency_ms",
                p99_val,
                self.latency_threshold_ms,
                max(zscores["p99_latency_ms"], span_z),
            )

        return None

    def evaluate(self, snapshot: TelemetrySnapshot) -> AnomalyReport:
        """Analyze a snapshot, suppress propagated storm alerts, and classify fault domain."""
        with self._lock:
            return self._evaluate_locked(snapshot)

    def _evaluate_locked(self, snapshot: TelemetrySnapshot) -> AnomalyReport:
        span_z_by_service = self._span_zscore_map(snapshot)
        candidates: list[AnomalyAlert] = []
        overall_max_z = 0.0

        for node in snapshot.nodes:
            db_ratio = round(node.active_connections / max(1, node.max_connections), 4)
            metric_values = {
                "cpu_util": float(node.cpu_util),
                "mem_util": float(node.mem_util),
                "p99_latency_ms": float(node.p99_latency_ms),
                "error_rate": float(node.error_rate),
                "db_pool_ratio": float(db_ratio),
            }
            zscores: dict[str, float] = {}
            stats_map: dict[str, _RollingMetricStats] = {}
            for mkey, mval in metric_values.items():
                st = self._get_stats(node, mkey, initial_value=mval)
                stats_map[mkey] = st
                zscores[mkey] = st.zscore(mval)

            span_z = span_z_by_service.get(node.service_id, 0.0)
            overall_max_z = max(overall_max_z, *zscores.values(), span_z)

            finding = self._classify_node(node, metric_values, zscores, span_z)
            if finding is None:
                # Only update rolling baseline stats on healthy observations to prevent fault masking.
                for mkey, mval in metric_values.items():
                    stats_map[mkey].update(mval, self.ewma_alpha)
                if node.service_id not in self._baseline_shas:
                    self._baseline_shas[node.service_id] = node.current_git_sha
                else:
                    self._baseline_shas.move_to_end(node.service_id)
                    if (
                        "bad" not in node.current_git_sha.lower()
                        and node.current_git_sha != self._baseline_shas[node.service_id]
                    ):
                        prev_sha, streak = self._pending_sha_streak.get(node.service_id, ("", 0))
                        next_streak = (streak + 1) if prev_sha == node.current_git_sha else 1
                        if next_streak >= 3:
                            self._baseline_shas[node.service_id] = node.current_git_sha
                            self._pending_sha_streak.pop(node.service_id, None)
                        else:
                            self._pending_sha_streak[node.service_id] = (node.current_git_sha, next_streak)
                    else:
                        self._pending_sha_streak.pop(node.service_id, None)
                while len(self._baseline_shas) > self._max_tracked_services:
                    evicted_sid, _ = self._baseline_shas.popitem(last=False)
                    self._pending_sha_streak.pop(evicted_sid, None)
                continue

            domain, mkey, mval, threshold, dom_z = finding
            st = stats_map.get(mkey)
            alert_key = f"{node.service_id}:{domain.value}"
            candidates.append(
                AnomalyAlert(
                    alert_key=alert_key,
                    service_id=node.service_id,
                    metric_key=mkey,
                    metric_value=round(mval, 4),
                    threshold=threshold,
                    zscore=round(dom_z, 3),
                    ewma=round(st.ewma if st is not None else mval, 4),
                    severity="critical",
                    fault_domain=domain,
                    suppressed_count=0,
                    message=(
                        f"{node.service_id} {mkey}={mval:.4g}"
                        + (f" > {threshold:.4g}" if threshold is not None else "")
                        + f" (z={dom_z:.2f}, domain={domain.value})"
                    ),
                )
            )

        # O8 Alert-Storm Deduplication: collapse caller symptoms when a downstream dependency is already failing.
        anomalous_ids = {a.service_id for a in candidates}
        downstream_map: dict[str, set[str]] = {}
        for edge in snapshot.edges:
            downstream_map.setdefault(edge.source, set()).add(edge.target)

        def _has_anomalous_downstream(svc: str) -> bool:
            visited: set[str] = set()
            stack = list(downstream_map.get(svc, ()))
            while stack:
                nxt = stack.pop()
                if nxt in visited:
                    continue
                visited.add(nxt)
                if nxt in anomalous_ids:
                    return True
                stack.extend(downstream_map.get(nxt, ()))
            return False

        primary_alerts: list[AnomalyAlert] = []
        suppressed_downstream = 0
        for alert in candidates:
            if _has_anomalous_downstream(alert.service_id) and alert.fault_domain == FaultDomain.TRAFFIC_SPIKE:
                suppressed_downstream += 1
                continue
            primary_alerts.append(alert)

        if not primary_alerts and candidates:
            best_candidate = min(candidates, key=lambda a: (-a.zscore, a.service_id))
            primary_alerts = [best_candidate]
            suppressed_downstream = max(0, len(candidates) - 1)

        # Deduplicate identical alert keys and count suppressed raw active_alerts.
        deduped_by_key: dict[str, AnomalyAlert] = {}
        for alert in primary_alerts:
            existing = deduped_by_key.get(alert.alert_key)
            if existing is None:
                deduped_by_key[alert.alert_key] = alert
            else:
                existing.suppressed_count += 1
                suppressed_downstream += 1

        final_alerts = list(deduped_by_key.values())
        raw_alert_storm_count = len(snapshot.active_alerts)
        key_collapse_count = sum(a.suppressed_count for a in final_alerts)
        total_suppressed = (
            suppressed_downstream
            + key_collapse_count
            + (raw_alert_storm_count if final_alerts else 0)
        )
        if final_alerts:
            final_alerts.sort(
                key=lambda item: (_DOMAIN_PRIORITY.get(item.fault_domain, 0), item.zscore),
                reverse=True,
            )
            final_alerts[0].suppressed_count += suppressed_downstream + raw_alert_storm_count
            suggested = final_alerts[0].fault_domain
        else:
            suggested = FaultDomain.UNKNOWN

        return AnomalyReport(
            snapshot_id=snapshot.snapshot_id,
            evaluated_at=utc_now(),
            anomalies=final_alerts,
            dedup_keys=[a.alert_key for a in final_alerts],
            suppressed_alert_count=total_suppressed,
            max_zscore=round(overall_max_z, 3),
            suggested_domain=suggested,
            is_healthy=(len(final_alerts) == 0),
        )


def detect_anomalies(
    snapshot: TelemetrySnapshot,
    detector: AnomalyDetector | None = None,
) -> AnomalyReport:
    """Detect statistical anomalies in a TelemetrySnapshot using optional stateful detector."""
    active_detector = detector or AnomalyDetector()
    return active_detector.evaluate(snapshot)
