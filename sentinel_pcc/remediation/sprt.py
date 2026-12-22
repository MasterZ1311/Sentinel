"""Sequential Probability Ratio Test (SPRT) dynamic hold-window evaluator."""

from __future__ import annotations

import math
from collections.abc import Sequence
from typing import Literal

from pydantic import BaseModel

SPRTDecision = Literal["accept_recovered", "reject_rollback", "continue"]
SPRTMode = Literal["bernoulli", "normal"]


class SPRTResult(BaseModel):
    """Snapshot of a Wald SPRT decision state."""

    decision: SPRTDecision
    llr: float
    sample_count: int
    upper_bound: float
    lower_bound: float


class SPRTEvaluator:
    """Log-likelihood ratio accumulator using Wald SPRT stopping boundaries.

    Boundaries:
        A = ln((1 - beta) / alpha)   -> LLR >= A => "accept_recovered" (H1)
        B = ln(beta / (1 - alpha))   -> LLR <= B => "reject_rollback"  (H0)
        otherwise                    -> "continue"

    Modes:
    - ``bernoulli``: observations are healthy indicators (True/1 = healthy, False/0 = unhealthy).
      H0 has healthy probability ``p0`` (degraded); H1 has healthy probability ``p1`` (recovered),
      with ``0 < p0 < p1 < 1``.
    - ``normal``: observations are continuous metrics (e.g., error rate or latency).
      H0 has mean ``mu0`` (degraded); H1 has mean ``mu1`` (recovered); common std ``sigma > 0``.
    """

    def __init__(
        self,
        alpha: float = 0.05,
        beta: float = 0.05,
        mode: SPRTMode = "bernoulli",
        p0: float = 0.50,
        p1: float = 0.95,
        mu0: float = 0.08,
        mu1: float = 0.01,
        sigma: float = 0.03,
    ) -> None:
        if not (0.0 < alpha < 1.0):
            raise ValueError(f"alpha must be in (0.0, 1.0), got {alpha}")
        if not (0.0 < beta < 1.0):
            raise ValueError(f"beta must be in (0.0, 1.0), got {beta}")
        if mode not in ("bernoulli", "normal"):
            raise ValueError(f"Unsupported SPRT mode: {mode!r}")

        if mode == "bernoulli":
            if not (0.0 < p0 < p1 < 1.0):
                raise ValueError(
                    f"Bernoulli SPRT requires 0 < p0 < p1 < 1, got p0={p0}, p1={p1}"
                )
        else:
            if not math.isfinite(sigma) or sigma <= 0.0:
                raise ValueError(f"Normal SPRT requires finite sigma > 0, got {sigma}")
            if not (math.isfinite(mu0) and math.isfinite(mu1)) or mu0 == mu1:
                raise ValueError(
                    f"Normal SPRT requires distinct finite mu0 and mu1, got mu0={mu0}, mu1={mu1}"
                )

        self.alpha = alpha
        self.beta = beta
        self.mode: SPRTMode = mode
        self.p0 = p0
        self.p1 = p1
        self.mu0 = mu0
        self.mu1 = mu1
        self.sigma = sigma

        self.upper_bound = math.log((1.0 - beta) / alpha)
        self.lower_bound = math.log(beta / (1.0 - alpha))

        self.llr = 0.0
        self.sample_count = 0

    def reset(self) -> None:
        """Reset accumulator state for a new hold window."""
        self.llr = 0.0
        self.sample_count = 0

    def _decision(self) -> SPRTDecision:
        if self.llr >= self.upper_bound:
            return "accept_recovered"
        if self.llr <= self.lower_bound:
            return "reject_rollback"
        return "continue"

    def state(self) -> SPRTResult:
        """Return the current SPRT state without consuming an observation."""
        return SPRTResult(
            decision=self._decision(),
            llr=round(self.llr, 6),
            sample_count=self.sample_count,
            upper_bound=round(self.upper_bound, 6),
            lower_bound=round(self.lower_bound, 6),
        )

    def _increment(self, observation: float | bool) -> float:
        value = float(observation)
        if not math.isfinite(value):
            raise ValueError(f"observation must be finite, got {observation!r}")

        if self.mode == "bernoulli":
            if value not in (0.0, 1.0):
                raise ValueError(
                    f"Bernoulli SPRT observation must be 0, 1, or bool, got {observation!r}"
                )
            if value == 1.0:
                return math.log(self.p1 / self.p0)
            return math.log((1.0 - self.p1) / (1.0 - self.p0))

        # Normal LLR: ln(p(x | H1) / p(x | H0))
        midpoint = 0.5 * (self.mu0 + self.mu1)
        return ((self.mu1 - self.mu0) / (self.sigma * self.sigma)) * (value - midpoint)

    def update(self, observation: float | bool) -> SPRTResult:
        """Accumulate one observation and return the updated SPRT decision."""
        self.llr += self._increment(observation)
        self.sample_count += 1
        return self.state()

    def evaluate_batch(self, observations: Sequence[float | bool]) -> SPRTResult:
        """Feed observations sequentially and stop early on a terminal decision."""
        for obs in observations:
            res = self.update(obs)
            if res.decision != "continue":
                return res
        return self.state()
