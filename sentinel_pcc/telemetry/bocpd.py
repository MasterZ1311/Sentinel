"""Bayesian Online Changepoint Detection (BOCPD) with log-sum-exp stabilized NIG updates.

Implements constant-hazard Adams & MacKay (2007) run-length posterior inference using a
Normal-Inverse-Gamma (NIG) conjugate prior and its Student-t predictive likelihood.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

from pydantic import BaseModel, Field

from sentinel_pcc.contracts import FiniteFloat


class ChangepointResult(BaseModel):
    """Typed changepoint evaluation emitted for a single metric observation."""

    changepoint_prob: FiniteFloat = Field(..., ge=0.0, le=1.0)
    map_run_length: int = Field(..., ge=0)
    is_changepoint: bool
    z_shift: FiniteFloat = 0.0


def log_student_t_pdf(x: float, df: float, loc: float, scale: float) -> float:
    """Compute log pdf of a Student-t distribution safely in log-space."""
    if not (math.isfinite(x) and math.isfinite(df) and math.isfinite(loc) and math.isfinite(scale)):
        return -1e12
    df_safe = max(df, 1e-6)
    scale_safe = max(scale, 1e-9)
    z = (x - loc) / scale_safe
    return (
        math.lgamma(0.5 * (df_safe + 1.0))
        - math.lgamma(0.5 * df_safe)
        - 0.5 * math.log(df_safe * math.pi)
        - math.log(scale_safe)
        - 0.5 * (df_safe + 1.0) * math.log1p((z * z) / df_safe)
    )


def _logsumexp(values: list[float]) -> float:
    if not values:
        return -math.inf
    m = max(values)
    if not math.isfinite(m):
        return m
    return m + math.log(sum(math.exp(v - m) for v in values))


@dataclass
class _NIGParams:
    mu: float
    kappa: float
    alpha: float
    beta: float

    def predictive_params(self) -> tuple[float, float, float]:
        """Return (df, loc, scale) for the Student-t predictive distribution."""
        df = 2.0 * self.alpha
        loc = self.mu
        var = self.beta * (self.kappa + 1.0) / max(self.alpha * self.kappa, 1e-12)
        scale = math.sqrt(max(var, 1e-12))
        return df, loc, scale

    def update(self, x: float) -> _NIGParams:
        kappa_new = self.kappa + 1.0
        mu_new = (self.kappa * self.mu + x) / kappa_new
        alpha_new = self.alpha + 0.5
        diff = x - self.mu
        beta_new = self.beta + 0.5 * self.kappa * diff * diff / kappa_new
        return _NIGParams(mu=mu_new, kappa=kappa_new, alpha=alpha_new, beta=beta_new)


@dataclass
class _SeriesState:
    log_r: list[float]
    params: list[_NIGParams]
    prior: _NIGParams
    observations: int = 0


class BOCPDDetector:
    """Multi-key Bayesian Online Changepoint Detector.

    Maintains an independent run-length posterior and Normal-Inverse-Gamma
    sufficient statistics per metric key. All probability updates operate in
    log-space with log-sum-exp stabilization to prevent underflow.
    """

    def __init__(
        self,
        *,
        hazard_rate: float = 0.05,
        mu0: float | None = None,
        kappa0: float = 0.05,
        alpha0: float = 1.0,
        beta0: float = 1.0,
        threshold: float = 0.5,
        max_run_length: int = 256,
    ) -> None:
        if not (0.0 < hazard_rate < 1.0):
            raise ValueError("hazard_rate must be strictly between 0 and 1")
        if kappa0 <= 0.0 or alpha0 <= 0.0 or beta0 <= 0.0:
            raise ValueError("kappa0, alpha0, and beta0 must be positive")
        if not (0.0 < threshold <= 1.0):
            raise ValueError("threshold must be in (0, 1]")
        if max_run_length < 4:
            raise ValueError("max_run_length must be >= 4")

        self.hazard_rate = float(hazard_rate)
        self._log_h = math.log(self.hazard_rate)
        self._log_1_minus_h = math.log1p(-self.hazard_rate)
        self.mu0 = float(mu0) if mu0 is not None else None
        self.kappa0 = float(kappa0)
        self.alpha0 = float(alpha0)
        self.beta0 = float(beta0)
        self.threshold = float(threshold)
        self.max_run_length = int(max_run_length)
        self._states: dict[str, _SeriesState] = {}

    def _init_state(self, first_value: float) -> _SeriesState:
        prior_mu = self.mu0 if self.mu0 is not None else first_value
        prior = _NIGParams(
            mu=prior_mu,
            kappa=self.kappa0,
            alpha=self.alpha0,
            beta=self.beta0,
        )
        return _SeriesState(
            log_r=[0.0],
            params=[prior],
            prior=prior,
            observations=0,
        )

    def reset(self, key: str | None = None) -> None:
        """Reset run-length state for a single key, or all keys when key is None."""
        if key is None:
            self._states.clear()
        else:
            self._states.pop(key, None)

    def update(self, key: str, value: float) -> ChangepointResult:
        """Ingest one observation for ``key`` and return the updated changepoint posterior."""
        if not math.isfinite(value):
            return ChangepointResult(
                changepoint_prob=0.0,
                map_run_length=0,
                is_changepoint=False,
                z_shift=0.0,
            )

        state = self._states.get(key)
        if state is None:
            state = self._init_state(value)
            self._states[key] = state

        # Compute z-shift against the previous MAP run-length predictive distribution.
        prev_map_idx = max(range(len(state.log_r)), key=lambda i: state.log_r[i])
        prev_df, prev_loc, prev_scale = state.params[prev_map_idx].predictive_params()
        # Predictive std for Student-t (fallback to scale when df <= 2).
        if prev_df > 2.0:
            pred_std = prev_scale * math.sqrt(prev_df / (prev_df - 2.0))
        else:
            pred_std = prev_scale
        z_shift = (value - prev_loc) / max(pred_std, 1e-6) if state.observations > 0 else 0.0

        # Predictive log-likelihoods for existing run lengths (growth hypotheses).
        growth_log_probs: list[float] = []
        for lr, param in zip(state.log_r, state.params):
            df, loc, scale = param.predictive_params()
            ll = log_student_t_pdf(value, df, loc, scale)
            growth_log_probs.append(lr + self._log_1_minus_h + ll)

        # Prior predictive log-likelihood for the changepoint hypothesis (r_t = 0).
        p_df, p_loc, p_scale = state.prior.predictive_params()
        ll_prior = log_student_t_pdf(value, p_df, p_loc, p_scale)
        cp_log_prob = _logsumexp([lr + self._log_h + ll_prior for lr in state.log_r])

        new_log_r = [cp_log_prob] + growth_log_probs
        log_norm = _logsumexp(new_log_r)
        new_log_r = [lr - log_norm for lr in new_log_r]

        # Update NIG sufficient statistics for each run length.
        new_params = [state.prior.update(value)] + [p.update(value) for p in state.params]

        # Truncate to max_run_length and renormalize in log-space.
        if len(new_log_r) > self.max_run_length:
            new_log_r = new_log_r[: self.max_run_length]
            new_params = new_params[: self.max_run_length]
            trunc_norm = _logsumexp(new_log_r)
            new_log_r = [lr - trunc_norm for lr in new_log_r]

        state.log_r = new_log_r
        state.params = new_params
        state.observations += 1

        cp_prob = min(1.0, max(0.0, math.exp(new_log_r[0])))
        map_run_length = max(range(len(new_log_r)), key=lambda i: new_log_r[i])
        is_cp = state.observations > 1 and cp_prob >= self.threshold

        # Clamp z_shift to finite bounds and keep clean precision.
        z_shift_clean = round(max(-1e6, min(1e6, z_shift)), 6)

        return ChangepointResult(
            changepoint_prob=round(cp_prob, 6),
            map_run_length=map_run_length,
            is_changepoint=is_cp,
            z_shift=z_shift_clean,
        )
