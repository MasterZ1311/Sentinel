"""Zero-LLM taint-separated inventory verification and causal path proof checker."""

from __future__ import annotations

import hmac
import hashlib
import re
from collections import deque

from sentinel_pcc.contracts import (
    CausalProofBundle,
    SignedInventoryEntry,
    TelemetrySnapshot,
)

# Strictly allow simple identifier characters; blocks shell metacharacters, paths, spaces.
_SAFE_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$")
_SAFE_SHA_RE = re.compile(r"^[a-fA-F0-9]{7,64}$|^[a-zA-Z0-9._-]{4,64}$")
_INJECTION_PATTERNS = (
    "ignore previous",
    "system:",
    "$(",
    "`",
    ";",
    "&&",
    "||",
    "kubectl ",
    "rm -rf",
    "/bin/",
)


class TaintValidationError(ValueError):
    """Raised when an untrusted payload violates taint or signature bounds."""


class SignedInventoryRegistry:
    """Trusted store of signed CI/CD service assets, EOPs, and valid Git SHAs."""

    def __init__(self, signing_secret: str) -> None:
        self._secret = signing_secret.encode("utf-8")
        self._entries: dict[str, SignedInventoryEntry] = {}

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
        sig = self.compute_signature(asset_id, asset_type, environment)
        entry = SignedInventoryEntry(
            asset_id=asset_id,
            asset_type=asset_type,  # type: ignore[arg-type]
            allowed_git_shas=list(allowed_git_shas),
            environment=environment,  # type: ignore[arg-type]
            signature=sig,
        )
        self._entries[asset_id] = entry
        return entry

    def get_verified(self, asset_id: str) -> SignedInventoryEntry | None:
        """Return entry only if signature verifies against the trusted secret."""
        entry = self._entries.get(asset_id)
        if entry is None:
            return None
        expected = self.compute_signature(entry.asset_id, entry.asset_type, entry.environment)
        if not hmac.compare_digest(entry.signature, expected):
            return None
        return entry

    def list_entries(self) -> list[SignedInventoryEntry]:
        """List all registered inventory entries."""
        return list(self._entries.values())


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

    for field_name, val in (
        ("target_id", intent.target_id),
        ("eop_id", intent.eop_id),
        ("root_service_id", bundle.root_service_id),
        ("symptom_service_id", bundle.symptom_service_id),
    ):
        if not _SAFE_ID_RE.match(val) or _contains_injection_marker(val):
            reasons.append(f"taint_violation:{field_name}_invalid_chars")

    if _contains_injection_marker(intent.pre_signed_rollback_token):
        reasons.append("taint_violation:rollback_token_injection")

    target_entry = registry.get_verified(intent.target_id)
    if target_entry is None:
        reasons.append(f"inventory_miss:target_{intent.target_id}_unregistered_or_bad_sig")

    eop_entry = registry.get_verified(intent.eop_id)
    if eop_entry is None or eop_entry.asset_type != "eop":
        reasons.append(f"inventory_miss:eop_{intent.eop_id}_unregistered")

    if intent.target_git_sha is not None:
        if not _SAFE_SHA_RE.match(intent.target_git_sha) or _contains_injection_marker(
            intent.target_git_sha
        ):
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

    # 2. Verify citation grounding against immutable OTel spans & metric keys.
    span_by_id = {s.span_id: s for s in snapshot.spans}
    valid_metrics = {s.metric_key for s in snapshot.spans}
    grounded_spans = [span_by_id[sid] for sid in bundle.cited_span_ids if sid in span_by_id]
    grounded_metrics = [mk for mk in bundle.cited_metric_keys if mk in valid_metrics]

    total_citations = len(bundle.cited_span_ids) + len(bundle.cited_metric_keys)
    matched_citations = len(grounded_spans) + len(grounded_metrics)
    grounding_score = round(matched_citations / total_citations, 3) if total_citations else 0.0
    if grounding_score < 1.0:
        reasons.append(f"ungrounded_citations:matched_{matched_citations}_of_{total_citations}")

    # 3. Verify temporal precedence t_root <= t_symptom on immutable span timestamps.
    root_times = [s.timestamp for s in grounded_spans if s.service_id == bundle.root_service_id]
    symp_times = [s.timestamp for s in grounded_spans if s.service_id == bundle.symptom_service_id]
    if not root_times or not symp_times:
        path_valid = False
        reasons.append("causal_missing_endpoint_spans")
    elif min(root_times) > max(symp_times):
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
