"""Zero-LLM taint-separated inventory verification and causal path proof checker."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import sqlite3
import threading
import unicodedata
from collections import OrderedDict, deque
from datetime import timedelta
from pathlib import Path

from pydantic import ValidationError

from sentinel_pcc.contracts import (
    ActionType,
    CausalProofBundle,
    CausalSpan,
    SignedInventoryEntry,
    TelemetrySnapshot,
    utc_normalize,
    utc_now,
)
from sentinel_pcc.db import acquire_sqlite, release_sqlite

# Strictly allow simple ASCII identifier characters; \A...\Z prevents trailing-\n bypasses.
_SAFE_ID_RE = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}\Z")
_SAFE_SHA_RE = re.compile(r"\A(?:[a-fA-F0-9]{7,64}|[a-zA-Z0-9._-]{4,64})\Z")
_SAFE_TOKEN_RE = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9._:-]{5,127}\Z")
_INJECTION_PATTERNS = (
    "ignore previous",
    "system:",
    "$(",
    "`",
    ";",
    "&&",
    "||",
    "|",
    "kubectl ",
    "rm -rf",
    "/bin/",
)


def _is_safe_field(val: str, pattern: re.Pattern[str]) -> bool:
    if not isinstance(val, str) or not val.isascii():
        return False
    normalized = unicodedata.normalize("NFKC", val)
    if not normalized.isascii():
        return False
    if "\n" in normalized or "\r" in normalized or "\x00" in normalized or "|" in normalized:
        return False
    return bool(pattern.fullmatch(normalized)) and not _contains_injection_marker(normalized)


class TaintValidationError(ValueError):
    """Raised when an untrusted payload violates taint or signature bounds."""


class SignedInventoryRegistry:
    """Trusted store of signed CI/CD service assets, EOPs, and valid Git SHAs."""

    def __init__(
        self,
        signing_secret: str,
        db_path: str | Path | None = None,
        max_entries: int = 4096,
    ) -> None:
        self._secret = signing_secret.encode("utf-8")
        self._max_entries = max(16, int(max_entries))
        self._entries: OrderedDict[str, SignedInventoryEntry] = OrderedDict()
        self._db_path = str(db_path) if db_path is not None else None
        self._conn: sqlite3.Connection | None = None
        if self._db_path is not None and self._db_path != ":memory:":
            self._conn, self._lock = acquire_sqlite(self._db_path)
            with self._lock:
                self._conn.execute(
                    "CREATE TABLE IF NOT EXISTS signed_inventory ("
                    "asset_id TEXT PRIMARY KEY, asset_type TEXT NOT NULL, "
                    "allowed_git_shas TEXT NOT NULL, environment TEXT NOT NULL, signature TEXT NOT NULL)"
                )
                self._conn.commit()
                rows = self._conn.execute(
                    "SELECT asset_id, asset_type, allowed_git_shas, environment, signature FROM signed_inventory"
                ).fetchall()
        else:
            self._lock = threading.RLock()
            rows = []

        for asset_id, asset_type, shas_json, env, sig in rows:
            try:
                parsed_shas = json.loads(shas_json)
                if not isinstance(parsed_shas, list):
                    continue
                expected = self.compute_signature(asset_id, asset_type, env, parsed_shas)
                if hmac.compare_digest(sig, expected):
                    self._entries[asset_id] = SignedInventoryEntry(
                        asset_id=asset_id,
                        asset_type=asset_type,  # type: ignore[arg-type]
                        allowed_git_shas=parsed_shas,
                        environment=env,  # type: ignore[arg-type]
                        signature=sig,
                    )
                    if len(self._entries) > self._max_entries:
                        self._entries.popitem(last=False)
            except (json.JSONDecodeError, TypeError, ValueError, ValidationError):
                continue

    def compute_signature(
        self,
        asset_id: str,
        asset_type: str,
        environment: str,
        allowed_git_shas: list[str] | tuple[str, ...] = (),
    ) -> str:
        """Compute deterministic HMAC signature over immutable asset identity and allowed SHAs."""
        canonical_shas = ",".join(sorted(str(s) for s in allowed_git_shas))
        msg = f"{asset_id}|{asset_type}|{environment}|{canonical_shas}".encode("utf-8")
        return hmac.new(self._secret, msg, hashlib.sha256).hexdigest()

    def register(
        self,
        asset_id: str,
        asset_type: str,
        allowed_git_shas: list[str],
        environment: str = "sandbox",
    ) -> SignedInventoryEntry:
        """Sign and register a trusted infrastructure or EOP asset."""
        if not _is_safe_field(asset_id, _SAFE_ID_RE):
            raise TaintValidationError(f"invalid_asset_id:{asset_id}")
        for sha in allowed_git_shas:
            if not _is_safe_field(sha, _SAFE_SHA_RE):
                raise TaintValidationError(f"invalid_allowed_git_sha:{sha}")
        sig = self.compute_signature(asset_id, asset_type, environment, allowed_git_shas)
        entry = SignedInventoryEntry(
            asset_id=asset_id,
            asset_type=asset_type,  # type: ignore[arg-type]
            allowed_git_shas=list(allowed_git_shas),
            environment=environment,  # type: ignore[arg-type]
            signature=sig,
        )
        with self._lock:
            self._entries[asset_id] = entry
            self._entries.move_to_end(asset_id)
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)
            if self._conn is not None:
                self._conn.execute(
                    "INSERT OR REPLACE INTO signed_inventory "
                    "(asset_id, asset_type, allowed_git_shas, environment, signature) VALUES (?, ?, ?, ?, ?)",
                    (asset_id, asset_type, json.dumps(entry.allowed_git_shas), environment, sig),
                )
                self._conn.commit()
        return entry

    def get_verified(self, asset_id: str) -> SignedInventoryEntry | None:
        """Return entry only if signature verifies against the trusted secret."""
        with self._lock:
            entry = self._entries.get(asset_id)
            loaded_from_db = False
            if entry is None and self._conn is not None:
                row = self._conn.execute(
                    "SELECT asset_id, asset_type, allowed_git_shas, environment, signature "
                    "FROM signed_inventory WHERE asset_id = ?",
                    (asset_id,),
                ).fetchone()
                if row is not None:
                    r_id, r_type, r_shas_json, r_env, r_sig = row
                    try:
                        parsed_shas = json.loads(r_shas_json)
                        if not isinstance(parsed_shas, list):
                            return None
                        entry = SignedInventoryEntry(
                            asset_id=r_id,
                            asset_type=r_type,  # type: ignore[arg-type]
                            allowed_git_shas=parsed_shas,
                            environment=r_env,  # type: ignore[arg-type]
                            signature=r_sig,
                        )
                        loaded_from_db = True
                    except (json.JSONDecodeError, TypeError, ValueError, ValidationError):
                        return None
            if entry is None:
                return None
            expected = self.compute_signature(
                entry.asset_id,
                entry.asset_type,
                entry.environment,
                entry.allowed_git_shas,
            )
            if not hmac.compare_digest(entry.signature, expected):
                return None
            if loaded_from_db:
                self._entries[asset_id] = entry
                while len(self._entries) > self._max_entries:
                    self._entries.popitem(last=False)
            return entry

    def list_entries(self) -> list[SignedInventoryEntry]:
        """List all registered inventory entries."""
        with self._lock:
            return list(self._entries.values())

    def close(self) -> None:
        """Close backing SQLite connection if configured."""
        with self._lock:
            conn = self._conn
            self._conn = None
        if conn is not None:
            release_sqlite(self._db_path, conn)


_SUMMARY_INJECTION_PATTERNS = (
    "ignore previous",
    "system:",
    "$(",
    "`",
    "kubectl ",
    "rm -rf",
    "/bin/",
)


def _contains_injection_marker(text: str) -> bool:
    lowered = unicodedata.normalize("NFKC", text).lower()
    return any(marker in lowered for marker in _INJECTION_PATTERNS)


def _contains_summary_injection(text: str) -> bool:
    if "\x00" in text or "\n" in text or "\r" in text:
        return True
    lowered = unicodedata.normalize("NFKC", text).lower()
    return any(marker in lowered for marker in _SUMMARY_INJECTION_PATTERNS)


def validate_taint_and_inventory(
    bundle: CausalProofBundle,
    registry: SignedInventoryRegistry,
) -> tuple[bool, list[str]]:
    """Verify remediation arguments are free of raw log strings and signed in registry."""
    reasons: list[str] = []
    intent = bundle.intent

    if not _is_safe_field(bundle.incident_id, _SAFE_ID_RE):
        reasons.append("taint_violation:incident_id_invalid_chars")

    for field_name, val in (
        ("target_id", intent.target_id),
        ("eop_id", intent.eop_id),
        ("root_service_id", bundle.root_service_id),
        ("symptom_service_id", bundle.symptom_service_id),
    ):
        if not _is_safe_field(val, _SAFE_ID_RE):
            reasons.append(f"taint_violation:{field_name}_invalid_chars")

    for hop in bundle.causal_path:
        if not _is_safe_field(hop, _SAFE_ID_RE):
            reasons.append("taint_violation:causal_path_invalid_chars")
            break

    if _contains_summary_injection(bundle.summary):
        reasons.append("taint_violation:summary_injection")

    for mk in bundle.cited_metric_keys:
        if (
            not isinstance(mk, str)
            or not mk.isascii()
            or "\x00" in mk
            or "\n" in mk
            or "\r" in mk
            or _contains_injection_marker(mk)
        ):
            reasons.append("taint_violation:metric_key_injection")
            break

    if not _is_safe_field(intent.pre_signed_rollback_token, _SAFE_TOKEN_RE):
        reasons.append("taint_violation:rollback_token_injection")

    target_entry = registry.get_verified(intent.target_id)
    if target_entry is None:
        reasons.append(f"inventory_miss:target_{intent.target_id}_unregistered_or_bad_sig")

    eop_entry = registry.get_verified(intent.eop_id)
    if eop_entry is None or eop_entry.asset_type != "eop":
        reasons.append(f"inventory_miss:eop_{intent.eop_id}_unregistered")

    if intent.action_type == ActionType.ROLLBACK_SHA and intent.target_git_sha is None:
        reasons.append("taint_violation:rollback_sha_missing_target_git_sha")

    if intent.target_git_sha is not None:
        if not _is_safe_field(intent.target_git_sha, _SAFE_SHA_RE):
            reasons.append("taint_violation:target_git_sha_malformed")
        elif target_entry is not None and intent.target_git_sha not in target_entry.allowed_git_shas:
            reasons.append(
                f"sha_policy_block:{intent.target_git_sha}_not_in_signed_history_for_{intent.target_id}"
            )

    return (len(reasons) == 0, reasons)


def verify_causal_path(
    bundle: CausalProofBundle,
    snapshot: TelemetrySnapshot,
    *,
    require_anomaly_evidence: bool | None = None,
) -> tuple[bool, float, list[str]]:
    """Verify causal reachability, temporal precedence (t_cause <= t_effect), and citations."""
    reasons: list[str] = []
    node_ids = {n.service_id for n in snapshot.nodes}
    adj: dict[str, set[str]] = {nid: set() for nid in node_ids}
    for edge in snapshot.edges:
        if edge.source in adj:
            adj[edge.source].add(edge.target)

    # 1. Check declared causal_path endpoints and directed topology reachability.
    path = bundle.causal_path
    path_valid = True
    if path[0] != bundle.root_service_id or path[-1] != bundle.symptom_service_id:
        path_valid = False
        reasons.append("causal_mismatch:path_endpoints_do_not_match_root_and_symptom")

    for svc in path:
        if svc not in node_ids:
            path_valid = False
            reasons.append(f"causal_unknown_node:{svc}")

    # Verify all consecutive hops follow a consistent direction (all downstream u->*v OR all upstream v->*u).
    downstream_ok = True
    upstream_ok = True
    for idx in range(len(path) - 1):
        u, v = path[idx], path[idx + 1]
        if u == v:
            path_valid = False
            reasons.append(f"causal_self_loop:{u}")
            continue
        if v not in adj.get(u, set()) and not _bfs_reachable(adj, u, v):
            downstream_ok = False
        if u not in adj.get(v, set()) and not _bfs_reachable(adj, v, u):
            upstream_ok = False
    if len(path) > 1 and not (downstream_ok or upstream_ok):
        path_valid = False
        reasons.append(f"causal_disconnected_path:{'->'.join(path)}")

    # 2. Verify citation grounding against immutable OTel spans & metric keys (deduplicated, first-seen span_id).
    span_by_id: dict[str, CausalSpan] = {}
    for s in snapshot.spans:
        if s.span_id not in span_by_id:
            span_by_id[s.span_id] = s
    unique_spans = list(dict.fromkeys(bundle.cited_span_ids))
    unique_metrics = list(dict.fromkeys(bundle.cited_metric_keys))
    grounded_spans = [span_by_id[sid] for sid in unique_spans if sid in span_by_id]
    valid_metrics = (
        {s.metric_key for s in grounded_spans}
        if grounded_spans
        else {s.metric_key for s in snapshot.spans}
    )
    grounded_metrics = [mk for mk in unique_metrics if mk in valid_metrics]

    total_citations = len(unique_spans) + len(unique_metrics)
    matched_citations = len(grounded_spans) + len(grounded_metrics)
    grounding_score = round(matched_citations / total_citations, 3) if total_citations else 0.0
    if grounding_score < 1.0:
        reasons.append(f"ungrounded_citations:matched_{matched_citations}_of_{total_citations}")

    # Verify action target belongs to the causal path (or is a directly connected datastore dependency).
    node_types = {n.service_id: n.node_type for n in snapshot.nodes}
    target_id = bundle.intent.target_id
    target_on_path = target_id in path or (
        node_types.get(target_id) in ("database", "cache")
        and any(e.source in path and e.target == target_id for e in snapshot.edges)
    )
    if not target_on_path:
        path_valid = False
        reasons.append(f"causal_target_ungrounded:{target_id}_outside_causal_path")

    # 3. Verify temporal precedence t_root <= t_symptom on immutable span timestamps.
    ref_now = max(utc_now(), utc_normalize(snapshot.captured_at))
    future_limit = ref_now + timedelta(seconds=2.0)
    if any(utc_normalize(s.timestamp) > future_limit for s in grounded_spans):
        path_valid = False
        reasons.append("causal_future_span_timestamp")

    root_spans = [s for s in grounded_spans if s.service_id == bundle.root_service_id]
    symp_spans = [s for s in grounded_spans if s.service_id == bundle.symptom_service_id]
    if not root_spans or not symp_spans:
        path_valid = False
        reasons.append("causal_missing_endpoint_spans")
    else:
        strict_evidence = (
            require_anomaly_evidence
            if require_anomaly_evidence is not None
            else (
                os.getenv("SENTINEL_ENV", "sandbox").lower() == "prod"
                or os.getenv("SENTINEL_REQUIRE_ANOMALOUS_SPANS", "").strip().lower() in ("1", "true", "yes")
            )
        )
        anom_root_spans = [s for s in root_spans if abs(s.anomaly_zscore) >= 2.0]
        anom_symp_spans = [s for s in symp_spans if abs(s.anomaly_zscore) >= 1.5]
        if strict_evidence:
            if not anom_root_spans:
                path_valid = False
                reasons.append("causal_missing_anomalous_root_span")
            if bundle.symptom_service_id != bundle.root_service_id and not anom_symp_spans:
                path_valid = False
                reasons.append("causal_missing_anomalous_symptom_span")

        anom_root_times = [utc_normalize(s.timestamp) for s in anom_root_spans]
        anom_symp_times = [utc_normalize(s.timestamp) for s in anom_symp_spans]
        eff_root = min(anom_root_times) if anom_root_times else min(utc_normalize(s.timestamp) for s in root_spans)
        eff_symp = (
            max(anom_symp_times)
            if (anom_root_times and anom_symp_times)
            else max(utc_normalize(s.timestamp) for s in symp_spans)
        )
        if eff_root > eff_symp:
            path_valid = False
            reasons.append("causal_temporal_inversion:root_span_after_symptom_span")

    return (path_valid, grounding_score, reasons)


def _bfs_reachable(adj: dict[str, set[str]] | dict[str, list[str]], start: str, goal: str) -> bool:
    if start == goal:
        return True
    visited = {start}
    queue = deque([start])
    while queue:
        cur = queue.popleft()
        for nxt in adj.get(cur, []):
            if nxt == goal:
                return True
            if nxt not in visited:
                visited.add(nxt)
                queue.append(nxt)
    return False
