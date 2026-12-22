"""Zero-LLM Trusted Verification Kernel (TVK) orchestrating 5 formal/physical checks."""

from __future__ import annotations

import hashlib
import logging
import threading
import time
import uuid
from collections import OrderedDict, deque
from collections.abc import Callable
from datetime import datetime
from typing import Any

from pydantic import ValidationError

from sentinel_pcc.contracts import (
    ActionType,
    CausalProofBundle,
    EvalScorecard,
    RemediationIntent,
    TelemetrySnapshot,
    VerdictStatus,
    VerificationVerdict,
)
from sentinel_pcc.extensions import ExtensionRegistry
from sentinel_pcc.latch import ErlangRecurrenceLatch
from sentinel_pcc.ledger import PoEMLedger
from sentinel_pcc.n1_solver import (
    N1_CAPACITY_DERATING,
    TELEMETRY_FRESHNESS_TTL_SECONDS,
    evaluate_n1_contingency,
)
from sentinel_pcc.taint import (
    SignedInventoryRegistry,
    validate_taint_and_inventory,
    verify_causal_path,
)


_logger = logging.getLogger(__name__)


def _default_dry_run(_intent: RemediationIntent) -> tuple[bool, str]:
    return (True, "dry_run_schema_ok")


class TrustedVerificationKernel:
    """Out-of-band deterministic airlock guarding production infrastructure.

    Executes 5 zero-LLM checks in <50ms:
      1. Taint separation & signed CI/infra inventory validation (AI Oops defense).
      2. Causal topology reachability, t_cause <= t_effect & citation grounding.
      3. Power-Grid N-1 capacity/connection-pool contingency check (<=10s TTL fail-closed).
      4. Symptom EOP policy check + Erlang MaxR/MaxT anti-masking latch.
      5. Dry-run pre-flight + PoEM HMAC-SHA256 ledger append + Sec 5.1 AI eval score.
    """

    def __init__(
        self,
        inventory: SignedInventoryRegistry,
        registry: ExtensionRegistry,
        ledger: PoEMLedger,
        latch: ErlangRecurrenceLatch,
        alpha: float = N1_CAPACITY_DERATING,
        ttl_seconds: float = TELEMETRY_FRESHNESS_TTL_SECONDS,
    ) -> None:
        self.inventory = inventory
        self.registry = registry
        self.ledger = ledger
        self.latch = latch
        self.alpha = alpha
        self.ttl_seconds = ttl_seconds
        self._idemp_lock = threading.RLock()
        self._idempotency_cache: OrderedDict[str, tuple[str, VerificationVerdict]] = OrderedDict()
        self._inflight_idemp: dict[str, list[Any]] = {}
        self._eval_history: deque[EvalScorecard] = deque(maxlen=2048)
        self._eval_total = 0
        self._eval_causal_sum = 0
        self._eval_grounding_sum = 0.0
        self._eval_taint_sum = 0
        self._eval_n1_sum = 0
        self._eval_overall_sum = 0.0

    def hydrate_eval_history(self, scorecards: list[EvalScorecard]) -> None:
        """Restore persisted EvalScorecard aggregates on startup."""
        with self._idemp_lock:
            for card in scorecards:
                self._record_eval_locked(card)

    def _record_eval_locked(self, card: EvalScorecard) -> None:
        self._eval_history.append(card)
        self._eval_total += 1
        self._eval_causal_sum += int(card.causal_path_valid)
        self._eval_grounding_sum += float(card.citation_grounding_score)
        self._eval_taint_sum += int(card.taint_integrity_pass)
        self._eval_n1_sum += int(card.n1_safety_pass)
        self._eval_overall_sum += float(card.overall_eval_score)

    def verify(
        self,
        bundle: CausalProofBundle,
        snapshot: TelemetrySnapshot,
        idempotency_key: str | None = None,
        now_ts: datetime | None = None,
        dry_run_checker: Callable[[RemediationIntent], tuple[bool, str]] | None = None,
    ) -> VerificationVerdict:
        """Deterministically evaluate a GenAI CausalProofBundle against live telemetry."""
        req_hash = ""
        inflight_slot: list[Any] | None = None
        if idempotency_key:
            req_hash = hashlib.sha256(
                (bundle.model_dump_json() + "|" + snapshot.model_dump_json()).encode("utf-8")
            ).hexdigest()
            wait_slot: list[Any] | None = None
            with self._idemp_lock:
                cached = self._idempotency_cache.get(idempotency_key)
                if cached is None and hasattr(self.ledger, "get_idempotency"):
                    persisted = self.ledger.get_idempotency(idempotency_key)
                    if persisted is not None:
                        p_hash, p_json = persisted
                        try:
                            cached = (p_hash, VerificationVerdict.model_validate_json(p_json))
                            self._idempotency_cache[idempotency_key] = cached
                        except (ValidationError, ValueError):
                            cached = None
                if cached is not None:
                    cached_hash, cached_verdict = cached
                    if cached_hash != req_hash:
                        raise ValueError("idempotency_key_payload_mismatch")
                    self._idempotency_cache.move_to_end(idempotency_key)
                    return cached_verdict
                existing = self._inflight_idemp.get(idempotency_key)
                if existing is not None:
                    if existing[0] != req_hash:
                        raise ValueError("idempotency_key_payload_mismatch")
                    wait_slot = existing
                else:
                    inflight_slot = [req_hash, threading.Event(), None, None]
                    self._inflight_idemp[idempotency_key] = inflight_slot
            if wait_slot is not None:
                if not wait_slot[1].wait(timeout=15.0):
                    raise TimeoutError("idempotency_inflight_wait_timeout")
                if wait_slot[3] is not None:
                    raise wait_slot[3]
                return wait_slot[2]  # type: ignore[return-value]

        try:
            verdict = self._verify_uncached(bundle, snapshot, now_ts, dry_run_checker)
        except BaseException as exc:
            if idempotency_key and inflight_slot is not None:
                with self._idemp_lock:
                    self._inflight_idemp.pop(idempotency_key, None)
                    inflight_slot[3] = exc
                    inflight_slot[1].set()
            raise

        with self._idemp_lock:
            self._record_eval_locked(verdict.eval_scorecard)
            if idempotency_key:
                self._idempotency_cache[idempotency_key] = (req_hash, verdict)
                self._idempotency_cache.move_to_end(idempotency_key)
                if len(self._idempotency_cache) > 1024:
                    self._idempotency_cache.popitem(last=False)
                if hasattr(self.ledger, "put_idempotency"):
                    self.ledger.put_idempotency(idempotency_key, req_hash, verdict.model_dump_json())
                if inflight_slot is not None:
                    self._inflight_idemp.pop(idempotency_key, None)
                    inflight_slot[2] = verdict
                    inflight_slot[1].set()

        for hook in self.registry.eval_hooks():
            try:
                hook.on_verdict(verdict, bundle)
            except Exception as exc:
                _logger.warning("EvalHook %s failed: %s", type(hook).__name__, exc)

        return verdict

    def _evaluate_gates(
        self,
        bundle: CausalProofBundle,
        snapshot: TelemetrySnapshot,
        *,
        now_ts: datetime | None,
        dry_run_checker: Callable[[RemediationIntent], tuple[bool, str]] | None,
        mutate_state: bool,
    ) -> tuple[VerificationVerdict, list[dict[str, Any]]]:
        t0 = time.perf_counter()
        reasons: list[str] = []

        # 1. Taint & Signed Inventory Gate.
        taint_ok, taint_reasons = validate_taint_and_inventory(bundle, self.inventory)
        reasons.extend(taint_reasons)

        # 2. Causal Path & Citation Grounding Gate.
        causal_ok, grounding_score, causal_reasons = verify_causal_path(bundle, snapshot)
        reasons.extend(causal_reasons)

        # 3. Power-Grid N-1 Contingency Capacity Gate (<=10s TTL fail-closed).
        n1_res = evaluate_n1_contingency(
            bundle.intent,
            snapshot,
            now_ts=now_ts,
            alpha=self.alpha,
            ttl_seconds=self.ttl_seconds,
        )
        if not n1_res.passed:
            reasons.append(n1_res.reason)

        # 4. Symptom EOP Policy, Blast-Radius, Dry-Run & Erlang Anti-Masking Latch Check.
        target_node = next((n for n in snapshot.nodes if n.service_id == bundle.intent.target_id), None)
        current_sha = target_node.current_git_sha if target_node else "unknown"

        eop = self.registry.get_eop(bundle.intent.eop_id)
        eop_action_ok = eop is not None and bundle.intent.action_type in eop.allowed_actions
        eop_domain_ok = eop is not None and eop.fault_domain == bundle.fault_domain
        eop_blast_ok = (
            eop is not None
            and bundle.intent.shed_pct <= eop.max_blast_radius_pct
            and bundle.intent.estimated_load_shift_pct <= eop.max_blast_radius_pct
            and not (
                bundle.intent.replica_delta < 0
                and target_node is not None
                and (abs(bundle.intent.replica_delta) / max(1, target_node.replicas)) > eop.max_blast_radius_pct
            )
        )
        eop_reasons: list[str] = []
        if eop is None:
            eop_reasons.append(f"eop_not_found:{bundle.intent.eop_id}")
        else:
            if not eop_action_ok:
                eop_reasons.append(f"eop_action_forbidden:{bundle.intent.action_type.value}_for_{eop.eop_id}")
            if not eop_domain_ok:
                eop_reasons.append(f"eop_domain_mismatch:{bundle.fault_domain.value}_for_{eop.eop_id}")
            if not eop_blast_ok:
                eop_reasons.append(f"eop_blast_radius_exceeded:{eop.eop_id}")
        reasons.extend(eop_reasons)
        eop_policy_ok = eop_action_ok and eop_domain_ok and eop_blast_ok

        # 5. Native Dry-Run Check.
        dry_fn = dry_run_checker or _default_dry_run
        dry_ok, dry_msg = dry_fn(bundle.intent)
        if not dry_ok:
            reasons.append(f"dry_run_failed:{dry_msg}")

        latch_domain = eop.fault_domain.value if eop is not None else bundle.fault_domain.value
        is_mutating_restart = bundle.intent.action_type in (
            ActionType.RESTART_SERVICE,
            ActionType.ROLLBACK_SHA,
        )
        if (
            mutate_state
            and is_mutating_restart
            and taint_ok
            and causal_ok
            and grounding_score >= 1.0
            and n1_res.passed
            and eop_policy_ok
            and dry_ok
            and not (eop is not None and eop.requires_hitl)
        ):
            latch_status = self.latch.record_mutating_attempt(
                bundle.intent.target_id, current_sha, latch_domain, now_ts=now_ts
            )
        else:
            latch_status = self.latch.check_status(
                bundle.intent.target_id, current_sha, latch_domain, now_ts=now_ts
            )
        if latch_status.tripped:
            reasons.append(f"erlang_latch_tripped:{latch_status.key}_escalate_defect_pr")

        # Compute deterministic TRIVORA Sec 5.1 EvalScorecard.
        overall_eval = round(
            (0.30 * float(causal_ok))
            + (0.20 * grounding_score)
            + (0.25 * float(taint_ok))
            + (0.25 * float(n1_res.passed)),
            3,
        )
        eval_card = EvalScorecard(
            causal_path_valid=causal_ok,
            citation_grounding_score=grounding_score,
            taint_integrity_pass=taint_ok,
            n1_safety_pass=n1_res.passed,
            overall_eval_score=overall_eval,
        )

        # Determine final VerdictStatus strictly from verification priority order.
        if not taint_ok:
            status = VerdictStatus.REJECTED_TAINT
            approved, hitl = False, False
        elif not causal_ok or grounding_score < 1.0:
            status = VerdictStatus.REJECTED_CAUSAL
            approved, hitl = False, True
        elif latch_status.tripped:
            status = VerdictStatus.REJECTED_LATCHED
            approved, hitl = False, True
        elif not n1_res.passed:
            status = VerdictStatus.REJECTED_N1
            approved, hitl = False, n1_res.stale_telemetry
        elif not eop_policy_ok or not dry_ok:
            status = VerdictStatus.REJECTED_DRY_RUN
            approved, hitl = False, True
        elif eop is not None and eop.requires_hitl:
            status = VerdictStatus.AWAITING_HITL
            approved, hitl = False, True
        else:
            status = VerdictStatus.APPROVED_AUTO
            approved, hitl = True, False

        if mutate_state:
            verdict_id = f"vrd-{uuid.uuid4().hex[:12]}"
            ledger_entry = self.ledger.append_step(
                incident_id=bundle.incident_id,
                event_type="tvk_verification",
                cpb_payload=bundle.model_dump_json(),
                verdict_status=status.value,
            )
            intent_sha256 = hashlib.sha256(bundle.intent.model_dump_json().encode("utf-8")).hexdigest()
            self.ledger.bind_verdict(verdict_id, bundle.incident_id, intent_sha256, ledger_entry.entry_hmac)
            entry_hmac = ledger_entry.entry_hmac
        else:
            verdict_id = f"sim-{uuid.uuid4().hex[:12]}"
            entry_hmac = "simulation-non-mutating"

        proof_card = [
            f"Diff/Action: {bundle.intent.action_type.value} on {bundle.intent.target_id} via {bundle.intent.eop_id} (SHA={bundle.intent.target_git_sha or current_sha})",
            f"Causal Span: {' -> '.join(bundle.causal_path)} | Grounding={grounding_score:.2f} | Eval={overall_eval:.2f}",
            f"N-1 & Safety: headroom={n1_res.min_post_action_headroom:.2f}, db_pool={n1_res.projected_db_pool_ratio:.2f}, rollback={bundle.intent.pre_signed_rollback_token}",
        ]

        gate_checks = [
            {
                "gate": "taint_inventory",
                "label": "Taint & Signed Inventory",
                "passed": taint_ok,
                "detail": ", ".join(taint_reasons) if taint_reasons else "Verified SHA & zero injection markers",
            },
            {
                "gate": "causal_grounding",
                "label": "Causal Path & Citations",
                "passed": causal_ok and grounding_score >= 1.0,
                "detail": ", ".join(causal_reasons)
                if causal_reasons
                else f"Reachable causal path with grounding={grounding_score:.2f}",
            },
            {
                "gate": "n1_contingency",
                "label": "Power-Grid N-1 & DB Pool",
                "passed": n1_res.passed,
                "detail": n1_res.reason,
            },
            {
                "gate": "eop_policy",
                "label": "Symptom EOP & Blast Radius",
                "passed": eop_policy_ok,
                "detail": ", ".join(eop_reasons)
                if eop_reasons
                else (
                    f"{eop.eop_id} permits {bundle.intent.action_type.value}"
                    + (" (requires HITL)" if eop and eop.requires_hitl else "")
                ),
            },
            {
                "gate": "dry_run_latch",
                "label": "Dry-Run & Erlang Latch",
                "passed": dry_ok and not latch_status.tripped,
                "detail": (
                    f"latch={latch_status.occurrences_in_window}/{latch_status.max_r} in {latch_status.window_sec}s"
                    + ("" if dry_ok else f" | dry_run_failed:{dry_msg}")
                ),
            },
        ]

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        verdict = VerificationVerdict(
            verdict_id=verdict_id,
            incident_id=bundle.incident_id,
            status=status,
            approved_to_execute=approved,
            requires_hitl=hitl,
            eval_scorecard=eval_card,
            n1_result=n1_res,
            latch_status=latch_status,
            reasons=reasons or ["all_5_tvk_proof_gates_passed"],
            proof_card_3line=proof_card,
            ledger_entry_hmac=entry_hmac,
            verified_latency_ms=elapsed_ms,
        )
        return (verdict, gate_checks)

    def _verify_uncached(
        self,
        bundle: CausalProofBundle,
        snapshot: TelemetrySnapshot,
        now_ts: datetime | None,
        dry_run_checker: Callable[[RemediationIntent], tuple[bool, str]] | None,
    ) -> VerificationVerdict:
        verdict, _checks = self._evaluate_gates(
            bundle,
            snapshot,
            now_ts=now_ts,
            dry_run_checker=dry_run_checker,
            mutate_state=True,
        )
        return verdict

    def simulate(
        self,
        bundle: CausalProofBundle,
        snapshot: TelemetrySnapshot,
        *,
        now_ts: datetime | None = None,
        dry_run_checker: Callable[[RemediationIntent], tuple[bool, str]] | None = None,
    ) -> dict[str, Any]:
        """Run non-mutating What-If evaluation across all 5 TVK gates without touching ledger or latch."""
        verdict, gate_checks = self._evaluate_gates(
            bundle,
            snapshot,
            now_ts=now_ts,
            dry_run_checker=dry_run_checker,
            mutate_state=False,
        )
        return {
            "mutated_state": False,
            "would_execute": bool(verdict.approved_to_execute),
            "requires_hitl": bool(verdict.requires_hitl),
            "verdict": verdict.model_dump(mode="json"),
            "gate_checks": gate_checks,
        }

    def eval_summary(self) -> dict[str, float | int]:
        """Aggregate deterministic TRIVORA Sec 5.1 AI evaluation statistics."""
        with self._idemp_lock:
            total = self._eval_total
            if total == 0:
                return {
                    "total_evaluated": 0,
                    "causal_valid_rate": 0.0,
                    "avg_grounding_score": 0.0,
                    "taint_pass_rate": 0.0,
                    "n1_pass_rate": 0.0,
                    "avg_overall_eval": 0.0,
                }
            return {
                "total_evaluated": total,
                "causal_valid_rate": round(self._eval_causal_sum / total, 3),
                "avg_grounding_score": round(self._eval_grounding_sum / total, 3),
                "taint_pass_rate": round(self._eval_taint_sum / total, 3),
                "n1_pass_rate": round(self._eval_n1_sum / total, 3),
                "avg_overall_eval": round(self._eval_overall_sum / total, 3),
            }
