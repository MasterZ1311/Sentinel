"""Erlang OTP MaxR/MaxT anti-masking recurrence latch."""

from __future__ import annotations

import sqlite3
import threading
from collections import OrderedDict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sentinel_pcc.contracts import LatchStatus, utc_normalize
from sentinel_pcc.db import acquire_sqlite, release_sqlite


class ErlangRecurrenceLatch:
    """Prevents infinite symptom-masking restarts on unchanged code defects.

    Counts repeated mutating remediations keyed by (service_id, git_sha, fault_sig)
    over sliding window MaxT. When occurrences reach MaxR, locks mutating restarts
    without killing healthy pods and signals escalation to a root-cause defect PR.
    """

    def __init__(
        self,
        max_r: int = 3,
        window_sec: int = 300,
        db_path: str | Path | None = None,
        max_keys: int = 4096,
    ) -> None:
        self.max_r = max_r
        self.window_sec = window_sec
        self._max_keys = max(32, int(max_keys))
        self._events: OrderedDict[str, deque[datetime]] = OrderedDict()
        self._tripped: OrderedDict[str, None] = OrderedDict()
        self._db_path = str(db_path) if db_path is not None else None
        self._conn: sqlite3.Connection | None = None
        if self._db_path is not None and self._db_path != ":memory:":
            self._conn, self._lock = acquire_sqlite(self._db_path)
            with self._lock:
                self._conn.execute("CREATE TABLE IF NOT EXISTS latch_events (key TEXT NOT NULL, ts TEXT NOT NULL)")
                self._conn.execute("CREATE TABLE IF NOT EXISTS latch_tripped (key TEXT PRIMARY KEY)")
                self._conn.commit()
                ev_rows = self._conn.execute("SELECT key, ts FROM latch_events ORDER BY rowid ASC").fetchall()
                tr_rows = self._conn.execute("SELECT key FROM latch_tripped ORDER BY rowid ASC").fetchall()
            for (k, ts_iso) in ev_rows:
                try:
                    ts = utc_normalize(datetime.fromisoformat(ts_iso))
                except (ValueError, TypeError):
                    continue
                dq = self._events.setdefault(k, deque(maxlen=max(16, self.max_r * 4)))
                dq.append(ts)
            for (k,) in tr_rows:
                self._tripped[k] = None
            self._enforce_bounds()
        else:
            self._lock = threading.RLock()

    @staticmethod
    def build_key(service_id: str, git_sha: str, fault_sig: str) -> str:
        """Build deterministic recurrence signature key."""
        return f"{service_id}:{git_sha}:{fault_sig}"

    def _prune(self, dq: deque[datetime], cutoff: datetime) -> None:
        while dq and dq[0] < cutoff:
            dq.popleft()

    def _enforce_bounds(self) -> None:
        while len(self._events) > self._max_keys:
            self._events.popitem(last=False)
        while len(self._tripped) > self._max_keys:
            self._tripped.popitem(last=False)

    def check_status(
        self,
        service_id: str,
        git_sha: str,
        fault_sig: str,
        now_ts: datetime | None = None,
    ) -> LatchStatus:
        """Inspect latch state without recording a new execution."""
        now = utc_normalize(now_ts) if now_ts is not None else datetime.now(timezone.utc)
        key = self.build_key(service_id, git_sha, fault_sig)
        with self._lock:
            dq = self._events.get(key)
            if dq is not None:
                self._prune(dq, now - timedelta(seconds=self.window_sec))
                if not dq and key not in self._tripped:
                    self._events.pop(key, None)
            count = len(dq) if dq is not None else 0
            tripped = key in self._tripped or count >= self.max_r
            return LatchStatus(
                tripped=tripped,
                key=key,
                occurrences_in_window=count,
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
        now = utc_normalize(now_ts) if now_ts is not None else datetime.now(timezone.utc)
        cutoff = now - timedelta(seconds=self.window_sec)
        key = self.build_key(service_id, git_sha, fault_sig)
        with self._lock:
            dq = self._events.get(key)
            if dq is None:
                dq = deque(maxlen=max(16, self.max_r * 4))
                self._events[key] = dq
            else:
                self._events.move_to_end(key)
            self._prune(dq, cutoff)
            dq.append(now)
            if len(dq) >= self.max_r:
                self._tripped[key] = None
                self._tripped.move_to_end(key)
            self._enforce_bounds()
            if self._conn is not None:
                self._conn.execute("DELETE FROM latch_events WHERE key = ? AND ts < ?", (key, cutoff.isoformat()))
                self._conn.execute("INSERT INTO latch_events (key, ts) VALUES (?, ?)", (key, now.isoformat()))
                if key in self._tripped:
                    self._conn.execute("INSERT OR IGNORE INTO latch_tripped (key) VALUES (?)", (key,))
                self._conn.commit()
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
            self._tripped.pop(key, None)
            if self._conn is not None:
                self._conn.execute("DELETE FROM latch_events WHERE key = ?", (key,))
                self._conn.execute("DELETE FROM latch_tripped WHERE key = ?", (key,))
                self._conn.commit()

    def close(self) -> None:
        """Close backing SQLite connection if configured."""
        with self._lock:
            conn = self._conn
            self._conn = None
        if conn is not None:
            release_sqlite(self._db_path, conn)
