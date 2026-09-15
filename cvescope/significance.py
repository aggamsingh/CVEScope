"""Paired bootstrap significance testing over per-query metric scores.

The deltas between retrievers in this experiment are small. A macro average alone
cannot say whether a gap of a few thousandths reflects a real difference or the
particular 500 queries that happened to be sampled. This module answers that by
resampling the query set.
"""
from __future__ import annotations

import logging
from typing import Any, Mapping, Sequence

import numpy as np

log = logging.getLogger(__name__)


def paired_bootstrap(
    scores_a: Sequence[float],
    scores_b: Sequence[float],
    n_bootstrap: int,
    ci_level: float,
    seed: int,
    indices: np.ndarray | None = None,
) -> dict[str, Any]:
    """Confidence interval and p-value for mean(a) - mean(b), pairing on queries.

    Resampling is **paired**: one set of query indices is drawn per bootstrap
    replicate and used for both retrievers. That is the whole point. The two
    systems answered the same queries, so their scores are correlated -- an
    unpaired test would attribute that shared query-difficulty variance to noise
    and produce intervals far too wide.

    The p-value is a two-sided bootstrap test: the replicate distribution is
    recentred on zero (the null of no difference) and the p-value is the share of
    recentred replicates at least as extreme as the observed delta. The `+1` in
    numerator and denominator is the standard finite-sample correction, so a
    p-value can never be reported as exactly 0 -- with 10000 replicates the
    smallest attainable value is about 1e-4, which is an honest floor rather than
    a claim of impossibility.

    `indices` lets a caller supply pre-drawn resamples so that every metric in a
    slice is evaluated on the same replicates.
    """
    a = np.asarray(scores_a, dtype=float)
    b = np.asarray(scores_b, dtype=float)
    if a.shape != b.shape:
        raise ValueError(
            f"paired bootstrap needs aligned score vectors; got {a.shape} and {b.shape}"
        )
    n = a.size
    if n == 0:
        return {"n_queries": 0}

    observed = float(a.mean() - b.mean())
    if indices is None:
        indices = draw_indices(n, n_bootstrap, seed)

    deltas = a[indices].mean(axis=1) - b[indices].mean(axis=1)

    alpha = 1.0 - ci_level
    low, high = np.percentile(deltas, [100 * alpha / 2, 100 * (1 - alpha / 2)])

    centred = deltas - observed
    extreme = int(np.sum(np.abs(centred) >= abs(observed)))
    p_value = (extreme + 1) / (deltas.size + 1)

    return {
        "n_queries": int(n),
        "mean_a": float(a.mean()),
        "mean_b": float(b.mean()),
        "delta": observed,
        "ci_low": float(low),
        "ci_high": float(high),
        "ci_level": ci_level,
        "p_value": float(p_value),
        "n_bootstrap": int(deltas.size),
        # "distinguishable" requires the interval to exclude zero *and* the
        # p-value to clear the same alpha. The percentile CI and the recentred
        # p-value are computed differently and can disagree marginally right at
        # the boundary; demanding both agree avoids printing a verdict like
        # "favours B" next to a p-value of 0.056.
        "distinguishable": bool((low > 0 or high < 0) and p_value < alpha),
    }


def draw_indices(n: int, n_bootstrap: int, seed: int) -> np.ndarray:
    """Bootstrap resample indices, shape (n_bootstrap, n), drawn with replacement."""
    rng = np.random.default_rng(seed)
    return rng.integers(0, n, size=(n_bootstrap, n))


def compare_retrievers(
    per_query_a: Mapping[str, Sequence[float]],
    per_query_b: Mapping[str, Sequence[float]],
    n_bootstrap: int,
    ci_level: float,
    seed: int,
) -> dict[str, dict[str, Any]]:
    """Bootstrap every metric for one retriever pair over one slice.

    Indices are drawn once and shared across metrics, so Precision@10 and MRR@10
    are judged on the same replicates. That keeps the comparisons within a slice
    mutually coherent and costs one allocation instead of one per metric.
    """
    metrics = [m for m in per_query_a if m in per_query_b]
    if not metrics:
        return {}
    n = len(per_query_a[metrics[0]])
    if n == 0:
        return {}

    indices = draw_indices(n, n_bootstrap, seed)
    return {
        metric: paired_bootstrap(
            per_query_a[metric], per_query_b[metric],
            n_bootstrap, ci_level, seed, indices=indices,
        )
        for metric in metrics
    }
