"""Zero-LLM taint-separated inventory verification and causal path proof checker."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import sqlite3
import threading
from collections import OrderedDict, deque
from pathlib import Path

from sentinel_pcc.contracts import (
    ActionType,
    CausalProofBundle,
    SignedInventoryEntry,
    TelemetrySnapshot,
)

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
    if "\n" in val or "\r" in val or "\x00" in val or "|" in val:
        return False
    return bool(pattern.fullmatch(val)) and not _contains_injection_marker(val)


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
        self._lock = threading.RLock()
        self._max_entries = max(16, int(max_entries))
        self._entries: OrderedDict[str, SignedInventoryEntry] = OrderedDict()
        self._conn: sqlite3.Connection | None = None
        if db_path is not None and str(db_path) != ":memory:":
            Path(str(db_path)).parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(str(db_path), timeout=5.0, check_same_thread=False)
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS signed_inventory ("
                "asset_id TEXT PRIMARY KEY, asset_type TEXT NOT NULL, "
                "allowed_git_shas TEXT NOT NULL, environment TEXT NOT NULL, signature TEXT NOT NULL)"
            )
            self._conn.commit()
            rows = self._conn.execute(
                "SELECT asset_id, asset_type, allowed_git_shas, environment, signature FROM signed_inventory"
            ).fetchall()
            for asset_id, asset_type, shas_json, env, sig in rows:
                expected = self.compute_signature(asset_id, asset_type, env)
                if hmac.compare_digest(sig, expected):
                    self._entries[asset_id] = SignedInventoryEntry(
                        asset_id=asset_id,
                        asset_type=asset_type,  # type: ignore[arg-type]
                        allowed_git_shas=json.loads(shas_json),
                        environment=env,  # type: ignore[arg-type]
                        signature=sig,
                    )
                    if len(self._entries) > self._max_entries:
                        self._entries.popitem(last=False)

    def compute_signature(self, asset_id: str, asset_type: str, environment: str) -> str:
        """Compute deterministic HMAC signature over immutable asset identity."""
        msg = f"{asset_id}|{asset_type}|{environment}".encode("utf-8")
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
        sig = self.compute_signature(asset_id, asset_type, environment)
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
            if entry is None:
                return None
            expected = self.compute_signature(entry.asset_id, entry.asset_type, entry.environment)
            if not hmac.compare_digest(entry.signature, expected):
                return None
            return entry

    def list_entries(self) -> list[SignedInventoryEntry]:
        """List all registered inventory entries."""
        with self._lock:
            return list(self._entries.values())

    def close(self) -> None:
        """Close backing SQLite connection if configured."""
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None


def _contains_injection_marker(text: str) -> bool:
    lowered = text.lower()
    return any(marker in lowered for marker in _INJECTION_PATTERNS)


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
) -> tuple[bool, float, list[str]]:
    """Verify causal reachability, temporal precedence (t_cause <= t_effect), and citations."""
    reasons: list[str] = []
    node_ids = {n.service_id for n in snapshot.nodes}
    adj: dict[str, list[str]] = {nid: [] for nid in node_ids}
    for edge in snapshot.edges:
        if edge.source in adj:
            adj[edge.source].append(edge.target)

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

    # Verify each consecutive hop (u -> v) or indirect BFS reachability if edge direction flows root->symptom or reverse dependency.
    for idx in range(len(path) - 1):
        u, v = path[idx], path[idx + 1]
        if v not in adj.get(u, []) and u not in adj.get(v, []):
            # Fallback BFS in dependency graph before failing.
            if not _bfs_reachable(adj, u, v) and not _bfs_reachable(adj, v, u):
                path_valid = False
                reasons.append(f"causal_disconnected_hop:{u}->{v}")

    # 2. Verify citation grounding against immutable OTel spans & metric keys (deduplicated).
    span_by_id = {s.span_id: s for s in snapshot.spans}
    valid_metrics = {s.metric_key for s in snapshot.spans}
    unique_spans = list(dict.fromkeys(bundle.cited_span_ids))
    unique_metrics = list(dict.fromkeys(bundle.cited_metric_keys))
    grounded_spans = [span_by_id[sid] for sid in unique_spans if sid in span_by_id]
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
    root_spans = [s for s in grounded_spans if s.service_id == bundle.root_service_id]
    symp_spans = [s for s in grounded_spans if s.service_id == bundle.symptom_service_id]
    if not root_spans or not symp_spans:
        path_valid = False
        reasons.append("causal_missing_endpoint_spans")
    else:
        anom_root_times = [s.timestamp for s in root_spans if abs(s.anomaly_zscore) >= 2.0]
        anom_symp_times = [s.timestamp for s in symp_spans if abs(s.anomaly_zscore) >= 2.0]
        eff_root = min(anom_root_times) if anom_root_times else min(s.timestamp for s in root_spans)
        eff_symp = (
            max(anom_symp_times)
            if (anom_root_times and anom_symp_times)
            else max(s.timestamp for s in symp_spans)
        )
        if eff_root > eff_symp:
            path_valid = False
            reasons.append("causal_temporal_inversion:root_span_after_symptom_span")

    return (path_valid, grounding_score, reasons)


def _bfs_reachable(adj: dict[str, list[str]], start: str, goal: str) -> bool:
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
