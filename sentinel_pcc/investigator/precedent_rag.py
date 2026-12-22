"""Hybrid in-memory precedent retriever combining BM25, char n-gram cosine, and metadata boost."""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Sequence

from pydantic import BaseModel, Field

from sentinel_pcc.contracts import FiniteFloat

_TOKEN_RE = re.compile(r"[a-z0-9_]+")


def _tokenize(text: str) -> list[str]:
    return _TOKEN_RE.findall(text.lower())


def _char_ngrams(text: str, n_min: int = 3, n_max: int = 5) -> Counter[str]:
    cleaned = re.sub(r"\s+", " ", text.lower()).strip()
    if not cleaned:
        return Counter()
    counts: Counter[str] = Counter()
    padded = f" {cleaned} "
    length = len(padded)
    for n in range(n_min, n_max + 1):
        if length < n:
            continue
        for i in range(length - n + 1):
            counts[padded[i : i + n]] += 1
    return counts


def _cosine_similarity(a: Counter[str], b: Counter[str]) -> float:
    if not a or not b:
        return 0.0
    if len(a) > len(b):
        a, b = b, a
    dot = sum(val * b.get(key, 0) for key, val in a.items())
    if dot == 0:
        return 0.0
    norm_a = math.sqrt(sum(v * v for v in a.values()))
    norm_b = math.sqrt(sum(v * v for v in b.values()))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return dot / (norm_a * norm_b)


class IncidentPrecedent(BaseModel):
    """Verified historical incident record indexed for precedent-guided investigation."""

    incident_id: str = Field(..., min_length=1)
    fault_domain: str = Field(..., min_length=1)
    target_id: str = Field(..., min_length=1)
    eop_id: str = Field(..., min_length=1)
    action_type: str = Field(..., min_length=1)
    summary: str = Field(..., min_length=1)
    execution_status: str = "completed"
    recovered_ok: bool = True


class RankedPrecedent(BaseModel):
    """Scored precedent match returned by ``HybridPrecedentRetriever.retrieve``."""

    precedent: IncidentPrecedent
    score: FiniteFloat
    bm25_score: FiniteFloat = 0.0
    ngram_cosine: FiniteFloat = 0.0
    metadata_boost: FiniteFloat = 0.0
    matched_terms: list[str] = Field(default_factory=list)


class _IndexedDoc:
    __slots__ = ("precedent", "tokens", "tf", "length", "ngrams")

    def __init__(self, precedent: IncidentPrecedent, n_min: int, n_max: int) -> None:
        self.precedent = precedent
        full_text = " ".join(
            (
                precedent.fault_domain,
                precedent.target_id,
                precedent.eop_id,
                precedent.action_type,
                precedent.summary,
            )
        )
        self.tokens = _tokenize(full_text)
        self.tf = Counter(self.tokens)
        self.length = len(self.tokens)
        self.ngrams = _char_ngrams(full_text, n_min=n_min, n_max=n_max)


class HybridPrecedentRetriever:
    """In-memory hybrid retriever combining BM25, character n-gram cosine, and metadata boosts."""

    def __init__(
        self,
        precedents: Sequence[IncidentPrecedent] | None = None,
        *,
        k1: float = 1.5,
        b: float = 0.75,
        ngram_range: tuple[int, int] = (3, 5),
        bm25_weight: float = 0.45,
        ngram_weight: float = 0.35,
        metadata_weight: float = 0.20,
        recovered_bonus: float = 0.15,
    ) -> None:
        self.k1 = float(k1)
        self.b = float(b)
        self.ngram_min, self.ngram_max = int(ngram_range[0]), int(ngram_range[1])
        self.bm25_weight = float(bm25_weight)
        self.ngram_weight = float(ngram_weight)
        self.metadata_weight = float(metadata_weight)
        self.recovered_bonus = float(recovered_bonus)

        self._docs: list[_IndexedDoc] = []
        self._df: Counter[str] = Counter()
        self._total_length: int = 0

        if precedents:
            self.add_many(precedents)

    def __len__(self) -> int:
        return len(self._docs)

    def add(self, precedent: IncidentPrecedent) -> None:
        """Index a single verified incident precedent."""
        doc = _IndexedDoc(precedent, self.ngram_min, self.ngram_max)
        self._docs.append(doc)
        self._total_length += doc.length
        for term in doc.tf:
            self._df[term] += 1

    def add_many(self, precedents: Sequence[IncidentPrecedent]) -> None:
        """Index multiple verified incident precedents."""
        for p in precedents:
            self.add(p)

    def _idf(self, term: str) -> float:
        n_docs = len(self._docs)
        df = self._df.get(term, 0)
        return math.log(1.0 + (n_docs - df + 0.5) / (df + 0.5))

    def _bm25_raw(self, query_tokens: list[str], doc: _IndexedDoc, avgdl: float) -> float:
        if not query_tokens or doc.length == 0:
            return 0.0
        score = 0.0
        denom_norm = self.k1 * (1.0 - self.b + self.b * (doc.length / max(avgdl, 1e-9)))
        for term in query_tokens:
            freq = doc.tf.get(term, 0)
            if freq == 0:
                continue
            idf = self._idf(term)
            score += idf * (freq * (self.k1 + 1.0)) / (freq + denom_norm)
        return score

    def retrieve(
        self,
        query: str,
        *,
        fault_domain: str | None = None,
        target_id: str | None = None,
        top_k: int = 5,
    ) -> list[RankedPrecedent]:
        """Return top-k precedents ranked by hybrid lexical, n-gram, and metadata score."""
        if not self._docs or top_k <= 0:
            return []

        query_tokens = _tokenize(query)
        unique_query_terms = set(query_tokens)
        query_ngrams = _char_ngrams(query, n_min=self.ngram_min, n_max=self.ngram_max)
        avgdl = self._total_length / max(len(self._docs), 1)

        norm_domain = fault_domain.lower().strip() if fault_domain else None
        norm_target = target_id.lower().strip() if target_id else None

        raw_bm25_scores = [self._bm25_raw(query_tokens, doc, avgdl) for doc in self._docs]
        max_bm25 = max(raw_bm25_scores, default=0.0)

        ranked: list[RankedPrecedent] = []
        for doc, raw_bm25 in zip(self._docs, raw_bm25_scores):
            bm25_norm = (raw_bm25 / max_bm25) if max_bm25 > 0.0 else 0.0
            ngram_cos = _cosine_similarity(query_ngrams, doc.ngrams)

            boost = 0.0
            if norm_domain and doc.precedent.fault_domain.lower().strip() == norm_domain:
                boost += 0.55
            if norm_target and doc.precedent.target_id.lower().strip() == norm_target:
                boost += 0.45
            meta_component = self.metadata_weight * boost
            if doc.precedent.recovered_ok:
                meta_component += self.recovered_bonus

            combined = (
                self.bm25_weight * bm25_norm
                + self.ngram_weight * ngram_cos
                + meta_component
            )
            matched_terms = sorted(t for t in unique_query_terms if t in doc.tf)

            ranked.append(
                RankedPrecedent(
                    precedent=doc.precedent,
                    score=round(combined, 6),
                    bm25_score=round(bm25_norm, 6),
                    ngram_cosine=round(ngram_cos, 6),
                    metadata_boost=round(meta_component, 6),
                    matched_terms=matched_terms,
                )
            )

        ranked.sort(
            key=lambda item: (
                -item.score,
                -int(item.precedent.recovered_ok),
                item.precedent.incident_id,
            )
        )
        return ranked[:top_k]
