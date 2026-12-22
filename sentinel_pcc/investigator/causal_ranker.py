"""Phase 4 causal discovery and graph-based root-cause ranking for Sentinel-PCC.

Provides pure-Python lagged Pearson cross-correlation causal edge discovery
and weighted Personalized PageRank propagation over the reversed dependency DAG
to deterministically surface upstream root-cause services.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Mapping, Sequence, Union


@dataclass(frozen=True)
class DirectedCausalEdge:
    """A directed causal edge inferred from lagged time-series correlation."""

    source: str
    target: str
    best_lag: int
    correlation: float


@dataclass(frozen=True)
class RootCauseScore:
    """A ranked root-cause candidate produced by graph propagation."""

    service: str
    score: float
    rank: int
    seed_zscore: float


EdgeLike = Union[DirectedCausalEdge, tuple[str, str], tuple[str, str, float]]


def _pearson_corr(xs: Sequence[float], ys: Sequence[float]) -> float | None:
    """Compute Pearson correlation coefficient, or None if degenerate."""
    n = min(len(xs), len(ys))
    if n < 3:
        return None
    x_slice = xs[:n]
    y_slice = ys[:n]
    mean_x = sum(x_slice) / n
    mean_y = sum(y_slice) / n
    num = 0.0
    var_x = 0.0
    var_y = 0.0
    for x, y in zip(x_slice, y_slice):
        dx = x - mean_x
        dy = y - mean_y
        num += dx * dy
        var_x += dx * dx
        var_y += dy * dy
    denom = math.sqrt(var_x * var_y)
    if denom == 0.0:
        return None
    return max(-1.0, min(1.0, num / denom))


def _best_positive_lag(
    source_series: Sequence[float],
    target_series: Sequence[float],
    max_lag: int,
) -> tuple[int, float] | None:
    """Find the positive lag where source best leads target."""
    best_lag: int | None = None
    best_corr: float = 0.0
    upper = min(max_lag, len(source_series) - 3, len(target_series) - 3)
    for lag in range(1, upper + 1):
        xs = source_series[:-lag]
        ys = target_series[lag:]
        corr = _pearson_corr(xs, ys)
        if corr is None:
            continue
        if best_lag is None or abs(corr) > abs(best_corr) + 1e-12:
            best_lag = lag
            best_corr = corr
    if best_lag is None:
        return None
    return best_lag, best_corr


def discover_lagged_causal_edges(
    series_by_service: Mapping[str, Sequence[float]],
    max_lag: int = 5,
    min_corr: float = 0.6,
) -> list[DirectedCausalEdge]:
    """Discover directed lagged causal edges via Pearson cross-correlation.

    For each pair of services ``(source, target)``, evaluates positive lags
    ``1..max_lag`` where ``source[t]`` leads ``target[t + lag]``. When both
    directions exceed ``min_corr``, only the stronger direction is retained
    (ties broken deterministically by smaller lag, then lexicographically).
    """
    if max_lag < 1:
        raise ValueError("max_lag must be >= 1")
    if not (0.0 <= min_corr <= 1.0):
        raise ValueError("min_corr must be within [0.0, 1.0]")

    services = sorted(series_by_service.keys())
    best_pair: dict[tuple[str, str], tuple[int, float]] = {}

    for i, svc_a in enumerate(services):
        series_a = series_by_service[svc_a]
        for svc_b in services[i + 1 :]:
            series_b = series_by_service[svc_b]
            fwd = _best_positive_lag(series_a, series_b, max_lag)
            rev = _best_positive_lag(series_b, series_a, max_lag)

            fwd_ok = fwd is not None and abs(fwd[1]) >= min_corr
            rev_ok = rev is not None and abs(rev[1]) >= min_corr

            if fwd_ok and not rev_ok:
                assert fwd is not None
                best_pair[(svc_a, svc_b)] = fwd
            elif rev_ok and not fwd_ok:
                assert rev is not None
                best_pair[(svc_b, svc_a)] = rev
            elif fwd_ok and rev_ok:
                assert fwd is not None and rev is not None
                fwd_strength = (abs(fwd[1]), -fwd[0])
                rev_strength = (abs(rev[1]), -rev[0])
                if rev_strength > fwd_strength:
                    best_pair[(svc_b, svc_a)] = rev
                else:
                    best_pair[(svc_a, svc_b)] = fwd

    edges = [
        DirectedCausalEdge(
            source=src,
            target=dst,
            best_lag=lag,
            correlation=round(corr, 6),
        )
        for (src, dst), (lag, corr) in best_pair.items()
    ]
    edges.sort(key=lambda e: (-abs(e.correlation), e.best_lag, e.source, e.target))
    return edges


def _extract_edge(edge: EdgeLike) -> tuple[str, str, float]:
    """Normalize an edge representation to ``(source, target, weight)``."""
    if isinstance(edge, DirectedCausalEdge):
        return edge.source, edge.target, max(abs(edge.correlation), 1e-6)
    if len(edge) == 2:
        return edge[0], edge[1], 1.0
    if len(edge) == 3:
        return edge[0], edge[1], max(abs(float(edge[2])), 1e-6)
    raise ValueError(f"Unsupported edge format: {edge!r}")


def rank_root_causes(
    nodes: Sequence[str],
    edges: Sequence[EdgeLike],
    span_zscores: Mapping[str, float],
    damping: float = 0.85,
    iterations: int = 30,
    top_k: int = 5,
) -> list[RootCauseScore]:
    """Rank probable root-cause services via weighted Personalized PageRank.

    Propagates anomaly mass over the **reversed** directed causal graph
    (so if ``source`` causes ``target``, mass flows ``target -> source``
    toward upstream roots). Dangling nodes in the reversed graph (true roots
    with no upstream causes) retain their mass so probability concentrates at
    the root cause rather than leaking back to downstream symptoms.
    """
    if not (0.0 < damping < 1.0):
        raise ValueError("damping must be strictly between 0 and 1")
    if iterations < 1:
        raise ValueError("iterations must be >= 1")
    if top_k < 1:
        return []

    unique_nodes = sorted(set(nodes))
    if not unique_nodes:
        return []
    node_set = set(unique_nodes)

    # Reversed adjacency: if causal edge is source -> target, flow goes target -> source.
    rev_adj: dict[str, list[tuple[str, float]]] = {n: [] for n in unique_nodes}
    out_weight: dict[str, float] = {n: 0.0 for n in unique_nodes}
    for raw_edge in edges:
        src, dst, weight = _extract_edge(raw_edge)
        if src == dst or src not in node_set or dst not in node_set:
            continue
        rev_adj[dst].append((src, weight))
        out_weight[dst] += weight

    # Deterministic seed vector from positive anomaly z-scores.
    seed_raw = {n: max(0.0, float(span_zscores.get(n, 0.0))) for n in unique_nodes}
    seed_sum = sum(seed_raw.values())
    if seed_sum > 0.0:
        personalization = {n: seed_raw[n] / seed_sum for n in unique_nodes}
    else:
        uniform = 1.0 / len(unique_nodes)
        personalization = {n: uniform for n in unique_nodes}

    scores = dict(personalization)
    for _ in range(iterations):
        next_scores = {n: (1.0 - damping) * personalization[n] for n in unique_nodes}
        for node in unique_nodes:
            w_total = out_weight[node]
            if w_total > 0.0:
                share = damping * scores[node]
                for upstream, w in rev_adj[node]:
                    next_scores[upstream] += share * (w / w_total)
            else:
                # Dangling node in reversed graph (root): retain mass on self.
                next_scores[node] += damping * scores[node]
        scores = next_scores

    total = sum(scores.values())
    if total > 0.0:
        scores = {n: scores[n] / total for n in unique_nodes}

    ordered = sorted(
        unique_nodes,
        key=lambda n: (-scores[n], -seed_raw[n], n),
    )[:top_k]
    return [
        RootCauseScore(
            service=svc,
            score=round(scores[svc], 6),
            rank=idx + 1,
            seed_zscore=round(float(span_zscores.get(svc, 0.0)), 6),
        )
        for idx, svc in enumerate(ordered)
    ]
