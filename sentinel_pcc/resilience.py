"""Per-target Circuit Breakers, Bulkhead concurrency isolation & jittered exponential backoff."""

from __future__ import annotations

import random
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any, Literal

CircuitState = Literal["closed", "open", "half_open"]


def compute_backoff_delay(
    attempt: int,
    *,
    base_delay_sec: float = 0.05,
    max_delay_sec: float = 1.5,
) -> float:
    """Compute bounded full-jitter exponential backoff delay in seconds."""
    exp = min(max_delay_sec, max(0.0, base_delay_sec) * (2 ** max(0, attempt)))
    if exp <= 0.0:
        return 0.0
    return round(random.uniform(exp * 0.5, exp), 4)


class BulkheadRejectedError(RuntimeError):
    """Raised when per-target bulkhead concurrency slots are saturated."""


class TargetCircuitBreaker:
    """Thread-safe CLOSED -> OPEN -> HALF_OPEN circuit breaker for external targets."""

    def __init__(
        self,
        name: str,
        *,
        failure_threshold: int = 3,
        recovery_timeout_sec: float = 30.0,
        half_open_max_calls: int = 1,
    ) -> None:
        self.name = name
        self.failure_threshold = max(1, int(failure_threshold))
        self.recovery_timeout_sec = max(0.05, float(recovery_timeout_sec))
        self.half_open_max_calls = max(1, int(half_open_max_calls))
        self._lock = threading.Lock()
        self._state: CircuitState = "closed"
        self._consecutive_failures = 0
        self._opened_at: float | None = None
        self._half_open_inflight = 0
        self._total_successes = 0
        self._total_failures = 0
        self._total_short_circuits = 0

    @property
    def state(self) -> CircuitState:
        with self._lock:
            self._maybe_transition_locked(time.monotonic())
            return self._state

    def _maybe_transition_locked(self, now_mono: float) -> None:
        if (
            self._state == "open"
            and self._opened_at is not None
            and (now_mono - self._opened_at) >= self.recovery_timeout_sec
        ):
            self._state = "half_open"
            self._half_open_inflight = 0

    def allow_request(self, *, now_mono: float | None = None) -> tuple[bool, str]:
        ts = time.monotonic() if now_mono is None else float(now_mono)
        with self._lock:
            self._maybe_transition_locked(ts)
            if self._state == "closed":
                return (True, "circuit_closed")
            if self._state == "open":
                self._total_short_circuits += 1
                remaining = 0.0
                if self._opened_at is not None:
                    remaining = max(0.0, self.recovery_timeout_sec - (ts - self._opened_at))
                return (False, f"circuit_open:retry_after_{remaining:.1f}s")
            # HALF_OPEN: admit bounded probe calls
            if self._half_open_inflight < self.half_open_max_calls:
                self._half_open_inflight += 1
                return (True, "circuit_half_open_probe")
            self._total_short_circuits += 1
            return (False, "circuit_half_open_busy")

    def record_success(self) -> None:
        with self._lock:
            self._total_successes += 1
            self._consecutive_failures = 0
            self._opened_at = None
            self._half_open_inflight = 0
            self._state = "closed"

    def record_failure(self, *, now_mono: float | None = None) -> CircuitState:
        ts = time.monotonic() if now_mono is None else float(now_mono)
        with self._lock:
            self._total_failures += 1
            self._consecutive_failures += 1
            if self._state == "half_open":
                self._state = "open"
                self._opened_at = ts
                self._half_open_inflight = 0
            elif self._consecutive_failures >= self.failure_threshold:
                self._state = "open"
                self._opened_at = ts
                self._half_open_inflight = 0
            return self._state

    def reset(self) -> None:
        with self._lock:
            self._state = "closed"
            self._consecutive_failures = 0
            self._opened_at = None
            self._half_open_inflight = 0

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            self._maybe_transition_locked(time.monotonic())
            return {
                "name": self.name,
                "state": self._state,
                "consecutive_failures": self._consecutive_failures,
                "failure_threshold": self.failure_threshold,
                "recovery_timeout_sec": self.recovery_timeout_sec,
                "total_successes": self._total_successes,
                "total_failures": self._total_failures,
                "total_short_circuits": self._total_short_circuits,
            }


class BulkheadPool:
    """Per-target concurrency bulkhead preventing a wedged dependency from starving siblings."""

    def __init__(self, default_max_concurrent: int = 8, acquire_timeout_sec: float = 0.25) -> None:
        self.default_max_concurrent = max(1, int(default_max_concurrent))
        self.acquire_timeout_sec = max(0.0, float(acquire_timeout_sec))
        self._lock = threading.Lock()
        self._semaphores: dict[str, threading.BoundedSemaphore] = {}
        self._limits: dict[str, int] = {}
        self._active: dict[str, int] = {}
        self._rejected: dict[str, int] = {}

    def configure_target(self, key: str, max_concurrent: int) -> None:
        limit = max(1, int(max_concurrent))
        with self._lock:
            self._limits[key] = limit
            self._semaphores[key] = threading.BoundedSemaphore(limit)
            self._active.setdefault(key, 0)
            self._rejected.setdefault(key, 0)

    def _get_sem(self, key: str) -> threading.BoundedSemaphore:
        with self._lock:
            sem = self._semaphores.get(key)
            if sem is None:
                limit = self._limits.get(key, self.default_max_concurrent)
                sem = threading.BoundedSemaphore(limit)
                self._semaphores[key] = sem
                self._limits[key] = limit
                self._active.setdefault(key, 0)
                self._rejected.setdefault(key, 0)
            return sem

    @contextmanager
    def guard(self, key: str, *, timeout_sec: float | None = None) -> Iterator[None]:
        sem = self._get_sem(key)
        wait = self.acquire_timeout_sec if timeout_sec is None else max(0.0, float(timeout_sec))
        acquired = sem.acquire(timeout=wait)
        if not acquired:
            with self._lock:
                self._rejected[key] = self._rejected.get(key, 0) + 1
            raise BulkheadRejectedError(f"bulkhead_saturated:{key}")
        with self._lock:
            self._active[key] = self._active.get(key, 0) + 1
        try:
            yield
        finally:
            with self._lock:
                self._active[key] = max(0, self._active.get(key, 1) - 1)
            sem.release()

    def status(self) -> dict[str, dict[str, int]]:
        with self._lock:
            return {
                k: {
                    "limit": self._limits.get(k, self.default_max_concurrent),
                    "active": self._active.get(k, 0),
                    "rejected": self._rejected.get(k, 0),
                }
                for k in sorted(set(self._semaphores.keys()) | set(self._rejected.keys()))
            }


class ResilienceCoordinator:
    """Centralized registry of per-target circuit breakers and bulkhead pools."""

    def __init__(
        self,
        *,
        failure_threshold: int = 3,
        recovery_timeout_sec: float = 30.0,
        default_bulkhead_limit: int = 8,
    ) -> None:
        self._lock = threading.Lock()
        self.failure_threshold = max(1, int(failure_threshold))
        self.recovery_timeout_sec = max(0.05, float(recovery_timeout_sec))
        self._breakers: dict[str, TargetCircuitBreaker] = {}
        self.bulkheads = BulkheadPool(default_max_concurrent=default_bulkhead_limit)

    def breaker_for(self, key: str) -> TargetCircuitBreaker:
        with self._lock:
            brk = self._breakers.get(key)
            if brk is None:
                brk = TargetCircuitBreaker(
                    key,
                    failure_threshold=self.failure_threshold,
                    recovery_timeout_sec=self.recovery_timeout_sec,
                )
                self._breakers[key] = brk
            return brk

    def reset_all(self) -> None:
        with self._lock:
            for brk in self._breakers.values():
                brk.reset()

    def status(self) -> dict[str, Any]:
        with self._lock:
            breakers = [b.snapshot() for _, b in sorted(self._breakers.items())]
        return {
            "circuit_breakers": breakers,
            "bulkheads": self.bulkheads.status(),
        }


_DEFAULT_RESILIENCE = ResilienceCoordinator()
