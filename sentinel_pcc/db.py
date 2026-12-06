"""Shared SQLite WAL connection coordinator eliminating cross-module lock contention."""

from __future__ import annotations

import sqlite3
import threading
from dataclasses import dataclass
from pathlib import Path

__all__ = ["acquire_sqlite", "release_sqlite"]


@dataclass
class _PoolEntry:
    conn: sqlite3.Connection
    lock: threading.RLock
    refcount: int = 0


_POOL_LOCK = threading.Lock()
_POOL: dict[str, _PoolEntry] = {}


def _configure_connection(conn: sqlite3.Connection) -> None:
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.execute("PRAGMA foreign_keys=ON;")


def acquire_sqlite(db_path: str | Path) -> tuple[sqlite3.Connection, threading.RLock]:
    """Return a coordinated WAL SQLite connection and shared RLock for ``db_path``.

    Isolated ``:memory:`` databases always receive a fresh private connection/lock pair.
    File-backed paths normalized via ``Path.resolve()`` share one ref-counted handle
    so Inventory, Ledger, Latch, and Orchestrator never contend on separate writers.
    """
    db_str = str(db_path)
    if db_str == ":memory:":
        conn = sqlite3.connect(":memory:", timeout=5.0, check_same_thread=False)
        lock = threading.RLock()
        with lock:
            _configure_connection(conn)
        return conn, lock

    resolved_key = str(Path(db_str).resolve())
    with _POOL_LOCK:
        entry = _POOL.get(resolved_key)
        if entry is None:
            Path(resolved_key).parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(resolved_key, timeout=5.0, check_same_thread=False)
            lock = threading.RLock()
            with lock:
                _configure_connection(conn)
            entry = _PoolEntry(conn=conn, lock=lock, refcount=1)
            _POOL[resolved_key] = entry
        else:
            entry.refcount += 1
        return entry.conn, entry.lock


def release_sqlite(db_path: str | Path | None, conn: sqlite3.Connection | None) -> None:
    """Decrement refcount for a file-backed pooled connection or close an isolated connection."""
    if conn is None:
        return
    db_str = str(db_path) if db_path is not None else ":memory:"
    if db_str == ":memory:":
        conn.close()
        return

    resolved_key = str(Path(db_str).resolve())
    to_close: sqlite3.Connection | None = None
    lock_to_use: threading.RLock | None = None
    with _POOL_LOCK:
        entry = _POOL.get(resolved_key)
        if entry is None or entry.conn is not conn:
            to_close = conn
        else:
            entry.refcount -= 1
            if entry.refcount <= 0:
                _POOL.pop(resolved_key, None)
                to_close = entry.conn
                lock_to_use = entry.lock
    if to_close is not None:
        if lock_to_use is not None:
            with lock_to_use:
                to_close.close()
        else:
            to_close.close()
