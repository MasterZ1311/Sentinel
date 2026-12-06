"""SLO error-budget tracker & Google SRE multi-window burn-rate policy engine."""

from __future__ import annotations

import math
import threading
import time
from collections import defaultdict, deque
from typing import Any

from pydantic import BaseModel, Field

from sentinel_pcc.contracts import FiniteFloat, TelemetrySnapshot


class SLOSpec(BaseModel):
    """Per-service Service Level Objective & error-budget policy."""

    service_id: str = Field(..., min_length=1, max_length=64)
    target_availability: float = Field(default=0.999, gt=0.9, lt=1.0)
    window_days: int = Field(default=30, ge=7, le=90)
    max_p99_latency_ms: FiniteFloat = Field(default=250.0, gt=1.0)
    fast_burn_threshold: float = Field(default=14.4, gt=1.0)
    slow_burn_threshold: float = Field(default=6.0, gt=1.0)
    freeze_auto_below_budget_pct: float = Field(default=10.0, ge=0.0, le=100.0)
    enforce_budget_freeze: bool = False


class SLOBudgetStatus(BaseModel):
    """Evaluated error budget, burn rate, and automated policy posture."""

    service_id: str
    target_availability: float
    window_days: int
    total_budget_minutes: FiniteFloat
    remaining_budget_pct: FiniteFloat
    burn_rate_1h: FiniteFloat
    burn_rate_6h: FiniteFloat
    p99_latency_ms: FiniteFloat
    latency_slo_breached: bool
    fast_burn_alert: bool
    slow_burn_alert: bool
    budget_exhausted: bool
    freeze_autonomous_changes: bool
    samples: int
    reason: str


def compute_allowed_budget_minutes(target_availability: float, window_days: int) -> float:
    """Compute total allowable downtime/error budget minutes in SLO window."""
    error_ratio = max(1e-7, 1.0 - float(target_availability))
    return round(float(window_days) * 24.0 * 60.0 * error_ratio, 3)


def generate_promql_rules(spec: SLOSpec) -> dict[str, str]:
    """Generate multi-window fast/slow burn-rate PromQL alerting rules per Google SRE Workbook."""
    err_budget = round(1.0 - spec.target_availability, 6)
    svc = spec.service_id
    return {
        "fast_burn_page_1h_5m": (
            f"(sentinel_service_error_rate{{service=\"{svc}\"}} > ({spec.fast_burn_threshold} * {err_budget})) "
            f"and (avg_over_time(sentinel_service_error_rate{{service=\"{svc}\"}}[1h]) > ({spec.fast_burn_threshold} * {err_budget}))"
        ),
        "slow_burn_ticket_6h_30m": (
            f"(avg_over_time(sentinel_service_error_rate{{service=\"{svc}\"}}[6h]) > ({spec.slow_burn_threshold} * {err_budget})) "
            f"and (sentinel_service_p99_latency_ms{{service=\"{svc}\"}} > {spec.max_p99_latency_ms})"
        ),
    }


class SLOPolicyEngine:
    """Thread-safe multi-window burn-rate & error-budget evaluator across microservices."""

    def __init__(self, specs: list[SLOSpec] | None = None) -> None:
        self._lock = threading.RLock()
        self._specs: dict[str, SLOSpec] = {}
        self._samples: dict[str, deque[tuple[float, float, float]]] = defaultdict(
            lambda: deque(maxlen=2048)
        )
        for spec in specs or []:
            self.register_slo(spec)

    def register_slo(self, spec: SLOSpec) -> SLOSpec:
        with self._lock:
            self._specs[spec.service_id] = spec
            return spec

    def list_slos(self) -> list[SLOSpec]:
        with self._lock:
            return list(self._specs.values())

    def get_slo(self, service_id: str) -> SLOSpec:
        with self._lock:
            return self._specs.get(service_id) or SLOSpec(service_id=service_id)

    def record_snapshot(self, snapshot: TelemetrySnapshot, *, now_epoch: float | None = None) -> None:
        """Ingest instantaneous error rates & p99 latency into per-service sliding windows."""
        ts = time.time() if now_epoch is None else float(now_epoch)
        with self._lock:
            for node in snapshot.nodes:
                err = node.error_rate if math.isfinite(node.error_rate) else 0.0
                lat = node.p99_latency_ms if math.isfinite(node.p99_latency_ms) else 0.0
                self._samples[node.service_id].append((ts, max(0.0, err), max(0.0, lat)))

    def _window_avg_error(
        self,
        samples: deque[tuple[float, float, float]],
        cutoff: float,
        fallback_err: float,
    ) -> float:
        vals = [err for ts, err, _lat in samples if ts >= cutoff]
        if not vals:
            return fallback_err
        return sum(vals) / len(vals)

    def evaluate_service(
        self,
        service_id: str,
        *,
        instant_error_rate: float | None = None,
        instant_p99_ms: float | None = None,
        now_epoch: float | None = None,
    ) -> SLOBudgetStatus:
        ts = time.time() if now_epoch is None else float(now_epoch)
        with self._lock:
            spec = self.get_slo(service_id)
            samples = self._samples.get(service_id, deque())
            latest_err = samples[-1][1] if samples else 0.0
            latest_lat = samples[-1][2] if samples else 0.0
            eff_err = instant_error_rate if instant_error_rate is not None else latest_err
            eff_lat = instant_p99_ms if instant_p99_ms is not None else latest_lat
            if not math.isfinite(eff_err):
                eff_err = 0.0
            if not math.isfinite(eff_lat):
                eff_lat = 0.0

            allowed_ratio = max(1e-7, 1.0 - spec.target_availability)
            err_1h = self._window_avg_error(samples, ts - 3600.0, eff_err)
            err_6h = self._window_avg_error(samples, ts - 21600.0, eff_err)
            if instant_error_rate is not None:
                # Blend latest observed point so sudden spikes surface immediately
                err_1h = max(err_1h, eff_err)
                err_6h = max(err_6h, (err_6h + eff_err) / 2.0)

            burn_1h = round(err_1h / allowed_ratio, 3)
            burn_6h = round(err_6h / allowed_ratio, 3)

            # Budget remaining estimated from recent burn across observed samples + instant fault spike
            avg_all = (
                sum(err for _t, err, _l in samples) / len(samples)
                if samples
                else eff_err
            )
            consumed_ratio = min(1.0, max(0.0, (avg_all / allowed_ratio) * (6.0 / (spec.window_days * 24.0)) + (eff_err * 2.0)))
            remaining_pct = round(max(0.0, (1.0 - consumed_ratio) * 100.0), 2)
            total_min = compute_allowed_budget_minutes(spec.target_availability, spec.window_days)

            fast_alert = burn_1h >= spec.fast_burn_threshold
            slow_alert = burn_6h >= spec.slow_burn_threshold
            lat_breach = eff_lat > spec.max_p99_latency_ms
            exhausted = remaining_pct <= spec.freeze_auto_below_budget_pct
            freeze = bool(spec.enforce_budget_freeze and (exhausted or (fast_alert and slow_alert)))

            if freeze:
                reason = f"slo_budget_freeze:remaining_{remaining_pct:.1f}%_burn1h_{burn_1h:.1f}x"
            elif fast_alert:
                reason = f"slo_fast_burn_warning:{burn_1h:.1f}x_threshold_{spec.fast_burn_threshold}x"
            elif slow_alert:
                reason = f"slo_slow_burn_warning:{burn_6h:.1f}x_threshold_{spec.slow_burn_threshold}x"
            elif lat_breach:
                reason = f"slo_latency_breach:{eff_lat:.1f}ms_gt_{spec.max_p99_latency_ms:.1f}ms"
            else:
                reason = "slo_error_budget_healthy"

            return SLOBudgetStatus(
                service_id=service_id,
                target_availability=spec.target_availability,
                window_days=spec.window_days,
                total_budget_minutes=total_min,
                remaining_budget_pct=remaining_pct,
                burn_rate_1h=burn_1h,
                burn_rate_6h=burn_6h,
                p99_latency_ms=round(eff_lat, 2),
                latency_slo_breached=lat_breach,
                fast_burn_alert=fast_alert,
                slow_burn_alert=slow_alert,
                budget_exhausted=exhausted,
                freeze_autonomous_changes=freeze,
                samples=len(samples),
                reason=reason,
            )

    def status_summary(self, snapshot: TelemetrySnapshot | None = None) -> dict[str, Any]:
        with self._lock:
            node_map = {n.service_id: n for n in (snapshot.nodes if snapshot else [])}
            all_ids = sorted(set(self._specs.keys()) | set(self._samples.keys()) | set(node_map.keys()))
            statuses = []
            for svc_id in all_ids:
                n = node_map.get(svc_id)
                st = self.evaluate_service(
                    svc_id,
                    instant_error_rate=n.error_rate if n else None,
                    instant_p99_ms=n.p99_latency_ms if n else None,
                )
                statuses.append(
                    {
                        **st.model_dump(mode="json"),
                        "promql_rules": generate_promql_rules(self.get_slo(svc_id)),
                    }
                )
            return {
                "service_count": len(statuses),
                "fast_burn_alerts": sum(1 for s in statuses if s["fast_burn_alert"]),
                "frozen_services": [s["service_id"] for s in statuses if s["freeze_autonomous_changes"]],
                "services": statuses,
            }
