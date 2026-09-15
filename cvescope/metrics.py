"""Ranking metrics.

Every function takes a *relevance vector*: the ranked result list already reduced
to booleans, position 0 being rank 1. Keeping the metrics ignorant of CVEs, CWEs
and retrievers is what makes them checkable by hand against toy inputs.
"""
from __future__ import annotations

from statistics import mean
from typing import Sequence


def precision_at_k(relevance: Sequence[bool], k: int) -> float:
    """Fraction of the top k that is relevant.

    The denominator is always k, never len(relevance). If a retriever returns
    fewer than k results, the missing slots count against it -- they are failures
    to fill the list, not absent from the question.
    """
    if k <= 0:
        raise ValueError("k must be positive")
    return sum(bool(r) for r in relevance[:k]) / k


def recall_at_k(relevance: Sequence[bool], k: int, total_relevant: int) -> float:
    """Fraction of all relevant documents that appear in the top k.

    `total_relevant` is the count in the whole corpus, not in the result list, so
    recall@10 is bounded by 10/total_relevant. For a CWE with 1300 members that
    ceiling is under 1% -- low absolute recall is a property of the task, not a
    failure of the retriever, and the three retrievers share the ceiling.
    """
    if k <= 0:
        raise ValueError("k must be positive")
    if total_relevant <= 0:
        return 0.0
    return sum(bool(r) for r in relevance[:k]) / total_relevant


def reciprocal_rank(relevance: Sequence[bool], k: int | None = None) -> float:
    """1 / rank of the first relevant result; 0 if there is none within k."""
    considered = relevance if k is None else relevance[:k]
    for index, is_relevant in enumerate(considered, start=1):
        if is_relevant:
            return 1.0 / index
    return 0.0


def evaluate_run(
    relevance_vectors: Sequence[Sequence[bool]],
    total_relevant: Sequence[int],
    k_values: Sequence[int],
) -> dict[str, float]:
    """Mean metrics over a set of queries (macro-average: every query counts once).

    Returns {"precision@1": ..., "recall@1": ..., "mrr@1": ..., ...} plus
    "n_queries". An empty query set yields an empty dict rather than a fake zero,
    so a slice with no queries cannot be mistaken for a slice that scored zero.
    """
    scores = per_query_scores(relevance_vectors, total_relevant, k_values)
    if not relevance_vectors:
        return {"n_queries": 0}
    out: dict[str, float] = {"n_queries": len(relevance_vectors)}
    for metric, values in scores.items():
        out[metric] = mean(values)
    return out


def per_query_scores(
    relevance_vectors: Sequence[Sequence[bool]],
    total_relevant: Sequence[int],
    k_values: Sequence[int],
) -> dict[str, list[float]]:
    """The same metrics, but one value per query instead of one mean.

    `evaluate_run` is the mean of exactly these lists, so macro values are
    unchanged by construction. The per-query vectors are what the paired
    bootstrap resamples: significance testing needs to know which *queries*
    a retriever won, not just the average margin.

    Returns {"precision@1": [q0, q1, ...], ...}; every list has one entry per
    query, in the order the queries were supplied, so two retrievers scored over
    the same slice are positionally aligned and can be paired.
    """
    if len(relevance_vectors) != len(total_relevant):
        raise ValueError("relevance_vectors and total_relevant must be the same length")

    scores: dict[str, list[float]] = {}
    for k in k_values:
        scores[f"precision@{k}"] = [precision_at_k(r, k) for r in relevance_vectors]
        scores[f"recall@{k}"] = [
            recall_at_k(r, k, n) for r, n in zip(relevance_vectors, total_relevant)
        ]
        scores[f"mrr@{k}"] = [reciprocal_rank(r, k) for r in relevance_vectors]
    return scores
