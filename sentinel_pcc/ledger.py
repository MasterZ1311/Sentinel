"""Tamper-evident Proof-of-Execution Memory (PoEM) HMAC-SHA256 ledger."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import sqlite3
import threading
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sentinel_pcc.contracts import PoEMLedgerEntry
from sentinel_pcc.db import acquire_sqlite, release_sqlite

GENESIS_HMAC = "0" * 64
_logger = logging.getLogger(__name__)


class PoEMLedger:
    """Append-only SQLite ledger chaining trusted kernel receipts via HMAC-SHA256.

    Prevents FARMA forged-reasoning attacks (arXiv:2608.16032) by ensuring
    safety steps are verified cryptographically from trusted kernel code rather
    than mutable LLM text memory.
    """

    def __init__(
        self,
        db_path: str | Path,
        hmac_secret: str,
        *,
        checkpoint_dir: str | Path | None = None,
        checkpoint_signer: Callable[[bytes], str] | None = None,
        checkpoint_verifier: Callable[[bytes, str], bool] | None = None,
        checkpoint_exporter: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self._secret = hmac_secret.encode("utf-8")
        db_str = str(db_path)
        self.db_path = db_str
        self._conn, self._lock = acquire_sqlite(db_str)
        env_ckpt_dir = os.getenv("SENTINEL_CHECKPOINT_DIR", "").strip()
        resolved_ckpt_dir = checkpoint_dir if checkpoint_dir is not None else (env_ckpt_dir or None)
        self._checkpoint_dir = Path(resolved_ckpt_dir) if resolved_ckpt_dir else None
        self._checkpoint_signer = checkpoint_signer
        self._checkpoint_verifier = checkpoint_verifier
        self._checkpoint_exporter = checkpoint_exporter
        self._kms_key_id = os.getenv("SENTINEL_KMS_KEY_ID", "").strip() or None
        self._s3_bucket = os.getenv("SENTINEL_CHECKPOINT_S3_BUCKET", "").strip() or None
        self._verified_up_to_seq: int = 0
        self._verified_up_to_hmac: str = GENESIS_HMAC
        self._verified_total_changes: int = -1
        self._verified_data_version: int = -1
        self._checkpoint_lock = threading.Lock()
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
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS tvk_idempotency (
                    idempotency_key TEXT PRIMARY KEY,
                    req_hash TEXT NOT NULL,
                    verdict_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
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

    def get_idempotency(self, key: str) -> tuple[str, str] | None:
        """Fetch persisted (req_hash, verdict_json) for an idempotency key."""
        with self._lock:
            row = self._conn.execute(
                "SELECT req_hash, verdict_json FROM tvk_idempotency WHERE idempotency_key = ?",
                (key,),
            ).fetchone()
            if row is None:
                return None
            return (str(row[0]), str(row[1]))

    def put_idempotency(self, key: str, req_hash: str, verdict_json: str) -> None:
        """Persist idempotency response in SQLite across restarts."""
        with self._lock:
            cache_clean = (
                self._verified_up_to_seq > 0
                and self._conn.total_changes == self._verified_total_changes
            )
            self._conn.execute(
                "INSERT OR IGNORE INTO tvk_idempotency "
                "(idempotency_key, req_hash, verdict_json, created_at) VALUES (?, ?, ?, ?)",
                (key, req_hash, verdict_json, datetime.now(timezone.utc).isoformat()),
            )
            self._conn.commit()
            if cache_clean:
                self._verified_total_changes = self._conn.total_changes

    def bind_verdict(
        self,
        verdict_id: str,
        incident_id: str,
        intent_sha256: str,
        entry_hmac: str,
    ) -> None:
        """Bind a TVK verdict_id to its canonical RemediationIntent SHA-256."""
        with self._lock:
            cache_clean = (
                self._verified_up_to_seq > 0
                and self._conn.total_changes == self._verified_total_changes
            )
            self._conn.execute(
                "INSERT OR REPLACE INTO verdict_bindings (verdict_id, incident_id, intent_sha256, entry_hmac, consumed) "
                "VALUES (?, ?, ?, ?, 0)",
                (verdict_id, incident_id, intent_sha256, entry_hmac),
            )
            self._conn.commit()
            if cache_clean:
                self._verified_total_changes = self._conn.total_changes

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
            cache_clean = (
                self._verified_up_to_seq > 0
                and self._conn.total_changes == self._verified_total_changes
            )
            self._conn.execute(
                "UPDATE verdict_bindings SET consumed = 1 WHERE verdict_id = ?",
                (verdict_id,),
            )
            self._conn.commit()
            if cache_clean:
                self._verified_total_changes = self._conn.total_changes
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
            cache_clean = (
                self._verified_up_to_seq > 0
                and self._conn.total_changes == self._verified_total_changes
            )
            in_tx = self._conn.in_transaction
            if self.db_path != ":memory:" and not in_tx:
                self._conn.execute("BEGIN IMMEDIATE")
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
            if cache_clean:
                self._verified_total_changes = self._conn.total_changes

        # Run checkpoint anchoring outside the SQLite lock so S3/KMS network I/O never stalls readers/writers.
        self._anchor_checkpoint_if_configured(
            seq=next_seq,
            timestamp_iso=ts_iso,
            incident_id=incident_id,
            entry_hmac=entry_hmac,
        )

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

    def _anchor_checkpoint_if_configured(
        self,
        *,
        seq: int,
        timestamp_iso: str,
        incident_id: str,
        entry_hmac: str,
    ) -> None:
        if not (self._checkpoint_dir or self._checkpoint_exporter or self._kms_key_id or self._s3_bucket):
            return
        canonical_body = json.dumps(
            {
                "seq": seq,
                "timestamp": timestamp_iso,
                "incident_id": incident_id,
                "entry_hmac": entry_hmac,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        sig = self._sign_checkpoint_bytes(canonical_body)
        record = {
            "seq": seq,
            "timestamp": timestamp_iso,
            "incident_id": incident_id,
            "entry_hmac": entry_hmac,
            "checkpoint_digest_sha256": hashlib.sha256(canonical_body).hexdigest(),
            "asymmetric_sig": sig,
        }
        with self._checkpoint_lock:
            if self._checkpoint_dir is not None:
                self._checkpoint_dir.mkdir(parents=True, exist_ok=True)
                ckpt_file = self._checkpoint_dir / "poem_checkpoints.jsonl"
                with ckpt_file.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")
            if self._checkpoint_exporter is not None:
                self._checkpoint_exporter(record)
            if self._s3_bucket is not None:
                self._upload_s3_worm_checkpoint(seq, record)

    def _sign_checkpoint_bytes(self, canonical_body: bytes) -> str:
        if self._checkpoint_signer is not None:
            return self._checkpoint_signer(canonical_body)
        if self._kms_key_id is not None:
            try:
                import boto3  # type: ignore[import-not-found]
                import base64

                kms = boto3.client("kms")
                resp = kms.sign(
                    KeyId=self._kms_key_id,
                    Message=hashlib.sha256(canonical_body).digest(),
                    MessageType="DIGEST",
                    SigningAlgorithm="ECDSA_SHA_256",
                )
                return "kms:" + base64.b64encode(resp["Signature"]).decode("ascii")
            except Exception as exc:
                raise RuntimeError(f"kms_checkpoint_sign_failed:{type(exc).__name__}:{exc}") from exc
        return "sha256:" + hashlib.sha256(canonical_body).hexdigest()

    def _verify_checkpoint_signature(self, canonical_body: bytes, sig: str) -> bool:
        if self._checkpoint_verifier is not None:
            return self._checkpoint_verifier(canonical_body, sig)
        if sig.startswith("kms:") and self._kms_key_id is not None:
            try:
                import boto3  # type: ignore[import-not-found]
                import base64

                kms = boto3.client("kms")
                resp = kms.verify(
                    KeyId=self._kms_key_id,
                    Message=hashlib.sha256(canonical_body).digest(),
                    MessageType="DIGEST",
                    Signature=base64.b64decode(sig[4:].encode("ascii")),
                    SigningAlgorithm="ECDSA_SHA_256",
                )
                return bool(resp.get("SignatureValid"))
            except Exception:
                return False
        expected = "sha256:" + hashlib.sha256(canonical_body).hexdigest()
        return hmac.compare_digest(sig, expected)

    def _upload_s3_worm_checkpoint(self, seq: int, record: dict[str, Any]) -> None:
        if not self._s3_bucket:
            return
        try:
            import boto3  # type: ignore[import-not-found]
            from datetime import timedelta

            s3 = boto3.client("s3")
            retain_until = datetime.now(timezone.utc) + timedelta(days=365 * 5)
            s3.put_object(
                Bucket=self._s3_bucket,
                Key=f"checkpoints/seq_{seq:012d}.json",
                Body=json.dumps(record, sort_keys=True).encode("utf-8"),
                ContentType="application/json",
                ObjectLockMode="GOVERNANCE",
                ObjectLockRetainUntilDate=retain_until,
            )
        except Exception as exc:
            raise RuntimeError(f"s3_worm_checkpoint_failed:{type(exc).__name__}:{exc}") from exc

    def _verify_external_checkpoints(self) -> list[str]:
        if self._checkpoint_dir is None:
            return []
        ckpt_file = self._checkpoint_dir / "poem_checkpoints.jsonl"
        with self._checkpoint_lock:
            if not ckpt_file.is_file():
                return []
            lines = ckpt_file.read_text(encoding="utf-8").splitlines()
        ckpt_errors: list[str] = []
        max_row = self._conn.execute("SELECT COALESCE(MAX(seq), 0) FROM poem_ledger").fetchone()
        ledger_max_seq = int(max_row[0]) if max_row else 0
        for line_no, raw in enumerate(lines, 1):
            if not raw.strip():
                continue
            try:
                rec = json.loads(raw)
                seq = int(rec["seq"])
                ts_iso = str(rec["timestamp"])
                inc_id = str(rec["incident_id"])
                entry_hmac = str(rec["entry_hmac"])
                sig = str(rec.get("asymmetric_sig", ""))
            except (KeyError, TypeError, ValueError, json.JSONDecodeError):
                ckpt_errors.append(f"checkpoint_line_{line_no}:malformed")
                continue

            canonical_body = json.dumps(
                {
                    "seq": seq,
                    "timestamp": ts_iso,
                    "incident_id": inc_id,
                    "entry_hmac": entry_hmac,
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            if not self._verify_checkpoint_signature(canonical_body, sig):
                ckpt_errors.append(f"seq_{seq}:checkpoint_signature_invalid")
                continue

            if seq > ledger_max_seq:
                ckpt_errors.append(f"seq_{seq}:checkpoint_rollback_or_truncation")
                continue

            row = self._conn.execute(
                "SELECT entry_hmac FROM poem_ledger WHERE seq = ?",
                (seq,),
            ).fetchone()
            if row is None or not hmac.compare_digest(str(row[0]), entry_hmac):
                ckpt_errors.append(f"seq_{seq}:checkpoint_anchor_mismatch")
        return ckpt_errors

    def list_entries(
        self,
        incident_id: str | None = None,
        limit: int | None = None,
        offset: int = 0,
    ) -> list[PoEMLedgerEntry]:
        """Retrieve ledger entries chronologically, optionally filtered and paginated."""
        with self._lock:
            params: list[object] = []
            sql = (
                "SELECT seq, timestamp, incident_id, event_type, cpb_hash, verdict_status, prev_hmac, entry_hmac "
                "FROM poem_ledger"
            )
            if incident_id:
                sql += " WHERE incident_id = ?"
                params.append(incident_id)
            sql += " ORDER BY seq ASC"
            if limit is not None:
                sql += " LIMIT ? OFFSET ?"
                params.extend([min(1000, max(1, int(limit))), max(0, int(offset))])
            cur = self._conn.execute(sql, tuple(params))
            rows = cur.fetchall()

        entries: list[PoEMLedgerEntry] = []
        for r in rows:
            try:
                ts = datetime.fromisoformat(r[1])
            except (ValueError, TypeError):
                continue
            entries.append(
                PoEMLedgerEntry(
                    seq=r[0],
                    timestamp=ts,
                    incident_id=r[2],
                    event_type=r[3],
                    cpb_hash=r[4],
                    verdict_status=r[5],
                    prev_hmac=r[6],
                    entry_hmac=r[7],
                )
            )
        return entries

    def verify_chain(self, since_seq: int | None = None) -> tuple[bool, list[str]]:
        """Recompute and verify HMAC links chronologically (optionally from since_seq)."""
        errors: list[str] = []
        with self._lock:
            if since_seq is not None and since_seq > 1:
                prev_row = self._conn.execute(
                    "SELECT entry_hmac FROM poem_ledger WHERE seq = ?",
                    (since_seq - 1,),
                ).fetchone()
                if prev_row is None:
                    return (False, [f"seq_{since_seq - 1}:missing_checkpoint_anchor"])
                expected_prev = str(prev_row[0])
                cur = self._conn.execute(
                    "SELECT seq, timestamp, incident_id, event_type, cpb_hash, verdict_status, prev_hmac, entry_hmac "
                    "FROM poem_ledger WHERE seq >= ? ORDER BY seq ASC",
                    (since_seq,),
                )
            elif since_seq is None and self._verified_up_to_seq > 0:
                cur_data_version = self._conn.execute("PRAGMA data_version").fetchone()[0]
                anchor = (
                    self._conn.execute(
                        "SELECT entry_hmac FROM poem_ledger WHERE seq = ?",
                        (self._verified_up_to_seq,),
                    ).fetchone()
                    if (
                        self._conn.total_changes == self._verified_total_changes
                        and cur_data_version == self._verified_data_version
                    )
                    else None
                )
                if anchor is not None and hmac.compare_digest(str(anchor[0]), self._verified_up_to_hmac):
                    expected_prev = self._verified_up_to_hmac
                    cur = self._conn.execute(
                        "SELECT seq, timestamp, incident_id, event_type, cpb_hash, verdict_status, prev_hmac, entry_hmac "
                        "FROM poem_ledger WHERE seq > ? ORDER BY seq ASC",
                        (self._verified_up_to_seq,),
                    )
                else:
                    self._verified_up_to_seq = 0
                    self._verified_up_to_hmac = GENESIS_HMAC
                    self._verified_total_changes = -1
                    self._verified_data_version = -1
                    expected_prev = GENESIS_HMAC
                    cur = self._conn.execute(
                        "SELECT seq, timestamp, incident_id, event_type, cpb_hash, verdict_status, prev_hmac, entry_hmac "
                        "FROM poem_ledger ORDER BY seq ASC"
                    )
            else:
                expected_prev = GENESIS_HMAC
                cur = self._conn.execute(
                    "SELECT seq, timestamp, incident_id, event_type, cpb_hash, verdict_status, prev_hmac, entry_hmac "
                    "FROM poem_ledger ORDER BY seq ASC"
                )
            rows = cur.fetchall()

            for seq, ts_iso, inc_id, ev_type, cpb_hash, v_stat, prev_hmac, entry_hmac in rows:
                if prev_hmac != expected_prev:
                    errors.append(f"seq_{seq}:prev_hmac_mismatch")
                expected_hmac = self._compute_hmac(
                    seq, ts_iso, inc_id, ev_type, cpb_hash, v_stat, prev_hmac
                )
                if not hmac.compare_digest(entry_hmac, expected_hmac):
                    errors.append(f"seq_{seq}:entry_hmac_tampered")
                expected_prev = entry_hmac

            if since_seq is None:
                errors.extend(self._verify_external_checkpoints())
                if errors:
                    self._verified_up_to_seq = 0
                    self._verified_up_to_hmac = GENESIS_HMAC
                    self._verified_total_changes = -1
                    self._verified_data_version = -1
                else:
                    if rows:
                        self._verified_up_to_seq = rows[-1][0]
                        self._verified_up_to_hmac = rows[-1][7]
                    self._verified_total_changes = self._conn.total_changes
                    self._verified_data_version = self._conn.execute("PRAGMA data_version").fetchone()[0]

        return (len(errors) == 0, errors)

    def close(self) -> None:
        """Close underlying SQLite connection."""
        with self._lock:
            conn = self._conn
            self._conn = None  # type: ignore[assignment]
        if conn is not None:
            release_sqlite(self.db_path, conn)
