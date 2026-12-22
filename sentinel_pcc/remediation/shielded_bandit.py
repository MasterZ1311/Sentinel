"""Phase 4 shielded contextual bandit, PID controller, and SimHash fault signatures.

All primitives are pure Python 3.11+ stdlib and deterministic when seeded.
"""

from __future__ import annotations

import hashlib
import random
import re
from typing import Callable, Sequence


class ShieldedBandit:
    """Beta-posterior Thompson sampling bandit gated by a hard safety shield.

    Every call to :meth:`select_action` filters candidate actions through
    ``shield_fn`` *before* sampling. A shielded action is never returned,
    regardless of its historical reward posterior.
    """

    def __init__(
        self,
        seed: int = 42,
        alpha0: float = 1.0,
        beta0: float = 1.0,
        latency_weight: float = 0.25,
    ) -> None:
        if alpha0 <= 0.0 or beta0 <= 0.0:
            raise ValueError("alpha0 and beta0 must be > 0")
        if not (0.0 <= latency_weight <= 1.0):
            raise ValueError("latency_weight must be within [0.0, 1.0]")
        self._rng = random.Random(seed)
        self.alpha0 = float(alpha0)
        self.beta0 = float(beta0)
        self.latency_weight = float(latency_weight)
        self._posteriors: dict[tuple[str, str], tuple[float, float]] = {}

    def _get_params(self, domain: str, action_id: str) -> tuple[float, float]:
        return self._posteriors.get((domain, action_id), (self.alpha0, self.beta0))

    def posterior_mean(self, domain: str, action_id: str) -> float:
        """Return the expected Beta posterior reward for ``(domain, action_id)``."""
        alpha, beta = self._get_params(domain, action_id)
        return alpha / (alpha + beta)

    def select_action(
        self,
        domain: str,
        candidates: Sequence[str],
        shield_fn: Callable[[str], bool],
    ) -> str | None:
        """Select a safe action via Thompson sampling, or None if all are shielded."""
        # Deduplicate while maintaining deterministic sorted order.
        safe_candidates = sorted({action for action in candidates if shield_fn(action)})
        if not safe_candidates:
            return None

        best_action: str | None = None
        best_sample = -1.0
        for action_id in safe_candidates:
            alpha, beta = self._get_params(domain, action_id)
            sample = self._rng.betavariate(alpha, beta)
            if best_action is None or sample > best_sample:
                best_action = action_id
                best_sample = sample
        return best_action

    def update(
        self,
        domain: str,
        action_id: str,
        success: bool,
        latency_norm: float = 0.0,
    ) -> None:
        """Update the Beta posterior from an observed remediation outcome."""
        clamped_latency = max(0.0, min(1.0, float(latency_norm)))
        if success:
            reward = max(0.0, min(1.0, 1.0 - self.latency_weight * clamped_latency))
        else:
            reward = 0.0

        alpha, beta = self._get_params(domain, action_id)
        self._posteriors[(domain, action_id)] = (alpha + reward, beta + (1.0 - reward))


class PIDController:
    """Discrete PID controller with output clamping and conditional anti-windup."""

    def __init__(
        self,
        kp: float = 0.5,
        ki: float = 0.1,
        kd: float = 0.05,
        output_min: float = -1.0,
        output_max: float = 1.0,
        integral_min: float = -5.0,
        integral_max: float = 5.0,
    ) -> None:
        if output_min > output_max:
            raise ValueError("output_min must be <= output_max")
        if integral_min > integral_max:
            raise ValueError("integral_min must be <= integral_max")
        self.kp = float(kp)
        self.ki = float(ki)
        self.kd = float(kd)
        self.output_min = float(output_min)
        self.output_max = float(output_max)
        self.integral_min = float(integral_min)
        self.integral_max = float(integral_max)
        self._integral = 0.0
        self._prev_error = 0.0
        self._initialized = False

    @property
    def integral(self) -> float:
        """Current accumulated integral state (exposed for diagnostics/tests)."""
        return self._integral

    def reset(self) -> None:
        """Reset accumulated integral and derivative state."""
        self._integral = 0.0
        self._prev_error = 0.0
        self._initialized = False

    def update(self, setpoint: float, measured: float, dt: float = 1.0) -> float:
        """Compute a clamped, anti-windup-damped control delta."""
        if dt <= 0.0:
            raise ValueError("dt must be > 0")

        error = float(setpoint) - float(measured)
        p_term = self.kp * error
        d_term = self.kd * ((error - self._prev_error) / dt) if self._initialized else 0.0

        candidate_integral = max(
            self.integral_min,
            min(self.integral_max, self._integral + error * dt),
        )
        raw_output = p_term + self.ki * candidate_integral + d_term
        clamped_output = max(self.output_min, min(self.output_max, raw_output))

        # Conditional integration anti-windup: freeze integral when saturated
        # and the error would push further into saturation.
        saturated_high = raw_output > self.output_max and error > 0.0
        saturated_low = raw_output < self.output_min and error < 0.0
        if not (saturated_high or saturated_low):
            self._integral = candidate_integral

        self._prev_error = error
        self._initialized = True
        return clamped_output


_TOKEN_RE = re.compile(r"[a-z0-9]+")


def _token_hash(token: str, bits: int) -> int:
    """Hash a token deterministically to an integer with at least ``bits`` bits."""
    digest_bytes = max(8, (bits + 7) // 8)
    raw = hashlib.blake2b(token.encode("utf-8"), digest_size=min(digest_bytes, 64)).digest()
    if digest_bytes > 64:
        chunks = [raw]
        counter = 1
        while len(b"".join(chunks)) < digest_bytes:
            chunks.append(
                hashlib.blake2b(
                    f"{counter}:{token}".encode("utf-8"),
                    digest_size=64,
                ).digest()
            )
            counter += 1
        raw = b"".join(chunks)[:digest_bytes]
    return int.from_bytes(raw, byteorder="big", signed=False)


def compute_fault_simhash(text: str, bits: int = 64) -> int:
    """Compute a deterministic SimHash fingerprint for semantic fault clustering."""
    if bits < 1:
        raise ValueError("bits must be >= 1")
    tokens = _TOKEN_RE.findall(text.lower())
    if not tokens:
        return 0

    weights = [0] * bits
    for token in tokens:
        h = _token_hash(token, bits)
        for i in range(bits):
            if (h >> i) & 1:
                weights[i] += 1
            else:
                weights[i] -= 1

    fingerprint = 0
    for i, w in enumerate(weights):
        if w > 0:
            fingerprint |= 1 << i
    return fingerprint


def hamming_distance(a: int, b: int) -> int:
    """Return the bitwise Hamming distance between two non-negative integers."""
    if a < 0 or b < 0:
        raise ValueError("SimHash values must be non-negative integers")
    return (a ^ b).bit_count()
