"""Tamper-evident Proof-of-Execution Memory (PoEM) HMAC-SHA256 ledger."""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

from sentinel_pcc.contracts import PoEMLedgerEntry

GENESIS_HMAC = "0" * 64


class PoEMLedger:
    """Append-only SQLite ledger chaining trusted kernel receipts via HMAC-SHA256.

    Prevents FARMA forged-reasoning attacks (arXiv:2608.16032) by ensuring
    safety steps are verified cryptographically from trusted kernel code rather
    than mutable LLM text memory.
    """

    def __init__(self, db_path: str | Path, hmac_secret: str) -> None:
        self._secret = hmac_secret.encode("utf-8")
        self._lock = threading.RLock()
        db_str = str(db_path)
        self.db_path = db_str
        if db_str != ":memory:":
            Path(db_str).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(db_str, timeout=5.0, check_same_thread=False)
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS poem_ledger (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    incident_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    cpb_hash TEXT NOT NULL,
                    verdict_status TEXT NOT NULL,
                    prev_hmac TEXT NOT NULL,
                    entry_hmac TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS verdict_bindings (
                    verdict_id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    intent_sha256 TEXT NOT NULL,
                    entry_hmac TEXT NOT NULL,
                    consumed INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            self._conn.commit()

    def _compute_hmac(
        self,
        seq: int,
        timestamp_iso: str,
        incident_id: str,
        event_type: str,
        cpb_hash: str,
        verdict_status: str,
        prev_hmac: str,
    ) -> str:
        payload = json.dumps(
            [seq, timestamp_iso, incident_id, event_type, cpb_hash, verdict_status, prev_hmac],
            separators=(",", ":"),
        ).encode("utf-8")
        return hmac.new(self._secret, payload, hashlib.sha256).hexdigest()

    def bind_verdict(
        self,
        verdict_id: str,
        incident_id: str,
        intent_sha256: str,
        entry_hmac: str,
    ) -> None:
        """Bind a TVK verdict_id to its canonical RemediationIntent SHA-256."""
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO verdict_bindings (verdict_id, incident_id, intent_sha256, entry_hmac, consumed) "
                "VALUES (?, ?, ?, ?, 0)",
                (verdict_id, incident_id, intent_sha256, entry_hmac),
            )
            self._conn.commit()

    def verify_and_consume_verdict(
        self,
        verdict_id: str,
        intent_sha256: str,
        entry_hmac: str,
    ) -> tuple[bool, str]:
        """Verify verdict_id matches its signed intent hash and consume single-use token."""
        with self._lock:
            row = self._conn.execute(
                "SELECT intent_sha256, entry_hmac, consumed FROM verdict_bindings WHERE verdict_id = ?",
                (verdict_id,),
            ).fetchone()
            if row is None:
                return (False, "verdict_unregistered")
            bound_hash, bound_hmac, consumed = row
            if not hmac.compare_digest(bound_hash, intent_sha256):
                return (False, "verdict_intent_mismatch")
            if not hmac.compare_digest(bound_hmac, entry_hmac):
                return (False, "verdict_hmac_mismatch")
            if consumed:
                return (False, "verdict_replay_blocked")
            self._conn.execute(
                "UPDATE verdict_bindings SET consumed = 1 WHERE verdict_id = ?",
                (verdict_id,),
            )
            self._conn.commit()
            return (True, "bound_ok")

    def append_step(
        self,
        incident_id: str,
        event_type: str,
        cpb_payload: str,
        verdict_status: str,
    ) -> PoEMLedgerEntry:
        """Append a cryptographically chained execution receipt."""
        for val in (incident_id, event_type, verdict_status):
            if any(ch in val for ch in ("\n", "\r", "\x00")):
                raise ValueError("ledger_field_control_char_forbidden")
        cpb_hash = hashlib.sha256(cpb_payload.encode("utf-8")).hexdigest()
        ts = datetime.now(timezone.utc)
        ts_iso = ts.isoformat()

        with self._lock:
            cur = self._conn.execute(
                "SELECT seq, entry_hmac FROM poem_ledger ORDER BY seq DESC LIMIT 1"
            )
            row = cur.fetchone()
            next_seq = (row[0] + 1) if row else 1
            prev_hmac = row[1] if row else GENESIS_HMAC
            entry_hmac = self._compute_hmac(
                next_seq, ts_iso, incident_id, event_type, cpb_hash, verdict_status, prev_hmac
            )
            self._conn.execute(
                """
                INSERT INTO poem_ledger (
                    seq, timestamp, incident_id, event_type, cpb_hash,
                    verdict_status, prev_hmac, entry_hmac
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (next_seq, ts_iso, incident_id, event_type, cpb_hash, verdict_status, prev_hmac, entry_hmac),
            )
            self._conn.commit()

        return PoEMLedgerEntry(
            seq=next_seq,
            timestamp=ts,
            incident_id=incident_id,
            event_type=event_type,
            cpb_hash=cpb_hash,
            verdict_status=verdict_status,
            prev_hmac=prev_hmac,
            entry_hmac=entry_hmac,
        )

    def list_entries(self, incident_id: str | None = None) -> list[PoEMLedgerEntry]:
        """Retrieve ledger entries chronologically, optionally filtered by incident."""
        with self._lock:
            if incident_id:
                cur = self._conn.execute(
                    "SELECT seq, timestamp, incident_id, event_type, cpb_hash, verdict_status, prev_hmac, entry_hmac "
                    "FROM poem_ledger WHERE incident_id = ? ORDER BY seq ASC",
                    (incident_id,),
                )
            else:
                cur = self._conn.execute(
                    "SELECT seq, timestamp, incident_id, event_type, cpb_hash, verdict_status, prev_hmac, entry_hmac "
                    "FROM poem_ledger ORDER BY seq ASC"
                )
            rows = cur.fetchall()

        return [
            PoEMLedgerEntry(
                seq=r[0],
                timestamp=datetime.fromisoformat(r[1]),
                incident_id=r[2],
                event_type=r[3],
                cpb_hash=r[4],
                verdict_status=r[5],
                prev_hmac=r[6],
                entry_hmac=r[7],
            )
            for r in rows
        ]

    def verify_chain(self) -> tuple[bool, list[str]]:
        """Recompute and verify every HMAC link from genesis to head."""
        errors: list[str] = []
        with self._lock:
            cur = self._conn.execute(
                "SELECT seq, timestamp, incident_id, event_type, cpb_hash, verdict_status, prev_hmac, entry_hmac "
                "FROM poem_ledger ORDER BY seq ASC"
            )
            rows = cur.fetchall()

        expected_prev = GENESIS_HMAC
        for seq, ts_iso, inc_id, ev_type, cpb_hash, v_stat, prev_hmac, entry_hmac in rows:
            if prev_hmac != expected_prev:
                errors.append(f"seq_{seq}:prev_hmac_mismatch")
            expected_hmac = self._compute_hmac(
                seq, ts_iso, inc_id, ev_type, cpb_hash, v_stat, prev_hmac
            )
            if not hmac.compare_digest(entry_hmac, expected_hmac):
                errors.append(f"seq_{seq}:entry_hmac_tampered")
            expected_prev = entry_hmac

        return (len(errors) == 0, errors)

    def close(self) -> None:
        """Close underlying SQLite connection."""
        with self._lock:
            self._conn.close()
