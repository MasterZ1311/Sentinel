"""Erlang OTP MaxR/MaxT anti-masking recurrence latch."""

from __future__ import annotations

import threading
from collections import deque
from datetime import datetime, timedelta, timezone

from sentinel_pcc.contracts import LatchStatus


class ErlangRecurrenceLatch:
    """Prevents infinite symptom-masking restarts on unchanged code defects.

    Counts repeated mutating remediations keyed by (service_id, git_sha, fault_sig)
    over sliding window MaxT. When occurrences reach MaxR, locks mutating restarts
    without killing healthy pods and signals escalation to a root-cause defect PR.
    """

    def __init__(self, max_r: int = 3, window_sec: int = 300) -> None:
        self.max_r = max_r
        self.window_sec = window_sec
        self._lock = threading.RLock()
        self._events: dict[str, deque[datetime]] = {}
        self._tripped: set[str] = set()

    @staticmethod
    def build_key(service_id: str, git_sha: str, fault_sig: str) -> str:
        """Build deterministic recurrence signature key."""
        return f"{service_id}:{git_sha}:{fault_sig}"

    def _prune(self, dq: deque[datetime], cutoff: datetime) -> None:
        while dq and dq[0] < cutoff:
            dq.popleft()

    def check_status(
        self,
        service_id: str,
        git_sha: str,
        fault_sig: str,
        now_ts: datetime | None = None,
    ) -> LatchStatus:
        """Inspect latch state without recording a new execution."""
        now = now_ts or datetime.now(timezone.utc)
        key = self.build_key(service_id, git_sha, fault_sig)
        with self._lock:
            dq = self._events.get(key, deque())
            self._prune(dq, now - timedelta(seconds=self.window_sec))
            tripped = key in self._tripped or len(dq) >= self.max_r
            return LatchStatus(
                tripped=tripped,
                key=key,
                occurrences_in_window=len(dq),
                max_r=self.max_r,
                window_sec=self.window_sec,
                escalate_defect_pr=tripped,
            )

    def record_mutating_attempt(
        self,
        service_id: str,
        git_sha: str,
        fault_sig: str,
        now_ts: datetime | None = None,
    ) -> LatchStatus:
        """Record a mutating remediation attempt and trip latch if MaxR reached."""
        now = now_ts or datetime.now(timezone.utc)
        key = self.build_key(service_id, git_sha, fault_sig)
        with self._lock:
            dq = self._events.setdefault(key, deque())
            self._prune(dq, now - timedelta(seconds=self.window_sec))
            dq.append(now)
            if len(dq) >= self.max_r:
                self._tripped.add(key)
            tripped = key in self._tripped
            return LatchStatus(
                tripped=tripped,
                key=key,
                occurrences_in_window=len(dq),
                max_r=self.max_r,
                window_sec=self.window_sec,
                escalate_defect_pr=tripped,
            )

    def reset(self, service_id: str, git_sha: str, fault_sig: str) -> None:
        """Clear latch after a verified code/SHA fix is deployed."""
        key = self.build_key(service_id, git_sha, fault_sig)
        with self._lock:
            self._events.pop(key, None)
            self._tripped.discard(key)
