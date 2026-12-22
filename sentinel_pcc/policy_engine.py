"""Declarative Formal Policy Engine for Sentinel-PCC.

Provides deterministic, fail-closed policy evaluation with:
- Priority-ordered rules supporting allow / deny / require_hitl effects
- Environment, fault domain, action type, and blast-radius scoping
- Segregation-of-Duties (SoD) enforcement (requestor != approver)
- Static conflict detection for overlapping contradictory rules at equal priority
"""

from __future__ import annotations

from typing import Literal, Sequence

from pydantic import BaseModel, ConfigDict, Field

PolicyEffect = Literal["allow", "deny", "require_hitl"]

# Higher rank wins when rules share the same priority (fail-closed precedence).
_EFFECT_PRECEDENCE: dict[PolicyEffect, int] = {
    "deny": 3,
    "require_hitl": 2,
    "allow": 1,
}


class PolicyRule(BaseModel):
    """A single declarative policy rule."""

    model_config = ConfigDict(frozen=True)

    rule_id: str = Field(min_length=1)
    effect: PolicyEffect
    environments: tuple[str, ...] = ()
    fault_domains: tuple[str, ...] = ()
    action_types: tuple[str, ...] = ()
    max_blast_radius_pct: float | None = Field(default=None, ge=0.0, le=100.0)
    require_sod: bool = False
    priority: int = 0
    description: str = ""

    def matches(self, context: PolicyContext) -> bool:
        """Return True when this rule applies to ``context``."""
        if self.environments and context.environment not in self.environments:
            return False
        if self.fault_domains and context.fault_domain not in self.fault_domains:
            return False
        if self.action_types and context.action_type not in self.action_types:
            return False
        if self.max_blast_radius_pct is not None and context.blast_radius_pct > self.max_blast_radius_pct:
            return False
        return True


class PolicyContext(BaseModel):
    """Runtime action context evaluated against a PolicyEngine."""

    model_config = ConfigDict(frozen=True)

    environment: str = Field(min_length=1)
    fault_domain: str = Field(min_length=1)
    action_type: str = Field(min_length=1)
    blast_radius_pct: float = Field(default=0.0, ge=0.0, le=100.0)
    requestor: str = ""
    approver: str | None = None


class PolicyDecision(BaseModel):
    """Deterministic outcome of evaluating a PolicyContext."""

    model_config = ConfigDict(frozen=True)

    effect: PolicyEffect
    matched_rule_id: str | None
    reasons: tuple[str, ...]
    require_hitl: bool


class PolicyConflict(BaseModel):
    """Static conflict between two overlapping rules at the same priority."""

    model_config = ConfigDict(frozen=True)

    rule_a_id: str
    rule_b_id: str
    priority: int
    reason: str


def check_sod(requestor: str, approver: str | None) -> tuple[bool, str]:
    """Verify Segregation of Duties: requestor and approver must both exist and differ."""
    req = requestor.strip().lower()
    app = (approver or "").strip().lower()
    if not req:
        return False, "SoD check failed: requestor identity is missing"
    if not app:
        return False, "SoD check failed: approver identity is missing"
    if req == app:
        return False, f"SoD violation: requestor '{requestor}' cannot approve their own action"
    return True, f"SoD satisfied: requestor '{requestor}' != approver '{approver}'"


def _scopes_overlap(scope_a: tuple[str, ...], scope_b: tuple[str, ...]) -> bool:
    """Empty tuple acts as a wildcard matching all values."""
    if not scope_a or not scope_b:
        return True
    return bool(set(scope_a) & set(scope_b))


def _is_contradictory_effect(effect_a: PolicyEffect, effect_b: PolicyEffect) -> bool:
    """Return True if one rule allows while the other denies or requires HITL."""
    return (effect_a == "allow" and effect_b in ("deny", "require_hitl")) or (
        effect_b == "allow" and effect_a in ("deny", "require_hitl")
    )


def detect_policy_conflicts(rules: Sequence[PolicyRule]) -> list[PolicyConflict]:
    """Detect overlapping rules with contradictory allow vs deny/require_hitl effects at equal priority."""
    conflicts: list[PolicyConflict] = []
    ordered = sorted(rules, key=lambda r: (r.priority, r.rule_id))
    for i in range(len(ordered)):
        a = ordered[i]
        for j in range(i + 1, len(ordered)):
            b = ordered[j]
            if a.priority != b.priority:
                continue
            if not _is_contradictory_effect(a.effect, b.effect):
                continue
            if not _scopes_overlap(a.environments, b.environments):
                continue
            if not _scopes_overlap(a.fault_domains, b.fault_domains):
                continue
            if not _scopes_overlap(a.action_types, b.action_types):
                continue
            # Both blast-radius intervals cover [0, cap] (or [0, 100] when None), so they always intersect.
            conflicts.append(
                PolicyConflict(
                    rule_a_id=a.rule_id,
                    rule_b_id=b.rule_id,
                    priority=a.priority,
                    reason=(
                        f"Overlapping rules '{a.rule_id}' ({a.effect}) and '{b.rule_id}' ({b.effect}) "
                        f"have contradictory effects at priority {a.priority}"
                    ),
                )
            )
    return conflicts


class PolicyEngine:
    """Deterministic, fail-closed policy evaluator."""

    def __init__(
        self,
        rules: Sequence[PolicyRule],
        default_effect: PolicyEffect = "deny",
    ) -> None:
        self._rules = tuple(rules)
        self._default_effect: PolicyEffect = default_effect

    @property
    def rules(self) -> tuple[PolicyRule, ...]:
        return self._rules

    def detect_conflicts(self) -> list[PolicyConflict]:
        return detect_policy_conflicts(self._rules)

    def evaluate(self, context: PolicyContext) -> PolicyDecision:
        """Evaluate ``context`` against rules and return a deterministic PolicyDecision.

        Precedence:
        1. Highest ``priority`` among matching rules wins.
        2. Within the same priority tier, fail-closed order applies:
           ``deny`` > ``require_hitl`` > ``allow``.
        3. Deterministic tie-breaker: lexicographically smallest ``rule_id``.
        4. If the winning rule has ``require_sod=True``, requestor != approver is enforced.
        """
        matching = [rule for rule in self._rules if rule.matches(context)]
        if not matching:
            return PolicyDecision(
                effect=self._default_effect,
                matched_rule_id=None,
                reasons=(f"No matching rule; applied default effect '{self._default_effect}'",),
                require_hitl=(self._default_effect == "require_hitl"),
            )

        highest_priority = max(rule.priority for rule in matching)
        tier = [rule for rule in matching if rule.priority == highest_priority]
        tier.sort(key=lambda r: (-_EFFECT_PRECEDENCE[r.effect], r.rule_id))
        winner = tier[0]

        reasons: list[str] = [
            f"Matched rule '{winner.rule_id}' (priority={winner.priority}, effect={winner.effect})"
        ]
        if len(tier) > 1:
            others = ", ".join(f"{r.rule_id}({r.effect})" for r in tier[1:])
            reasons.append(f"Resolved {len(tier)} rules at priority {highest_priority} over: {others}")

        effect: PolicyEffect = winner.effect
        require_hitl = effect == "require_hitl"

        if winner.require_sod:
            sod_ok, sod_reason = check_sod(context.requestor, context.approver)
            reasons.append(sod_reason)
            if not sod_ok:
                if effect == "allow":
                    effect = "deny"
                    require_hitl = False
                elif effect == "require_hitl":
                    # If the requestor tried to self-approve, explicitly deny.
                    req = context.requestor.strip().lower()
                    app = (context.approver or "").strip().lower()
                    if req and app and req == app:
                        effect = "deny"
                        require_hitl = False

        return PolicyDecision(
            effect=effect,
            matched_rule_id=winner.rule_id,
            reasons=tuple(reasons),
            require_hitl=require_hitl,
        )
