"""Held-out query selection.

Stratified by primary CWE using proportional allocation with the largest-remainder
method, so the query set mirrors the corpus's CWE distribution instead of being a
lumpy iid draw, and the head/tail split stays meaningful.
"""
from __future__ import annotations

import logging
from typing import Any

import numpy as np
import pandas as pd

log = logging.getLogger(__name__)


def allocate_quotas(class_sizes: dict[str, int], sample_size: int) -> dict[str, int]:
    """Largest-remainder proportional allocation, capped by class size.

    Deterministic: remainders are ranked by (-remainder, class name), so ties
    resolve by name rather than by dict ordering.
    """
    total = sum(class_sizes.values())
    if total == 0 or sample_size <= 0:
        return {}
    sample_size = min(sample_size, total)

    exact = {c: sample_size * n / total for c, n in class_sizes.items()}
    quotas = {c: min(int(v), class_sizes[c]) for c, v in exact.items()}

    # hand out the remaining seats by largest fractional part, skipping classes
    # that are already exhausted
    while sum(quotas.values()) < sample_size:
        candidates = [c for c in class_sizes if quotas[c] < class_sizes[c]]
        if not candidates:
            break
        candidates.sort(key=lambda c: (-(exact[c] - int(exact[c])), c))
        remaining = sample_size - sum(quotas.values())
        for c in candidates[:remaining]:
            quotas[c] += 1
    return {c: q for c, q in quotas.items() if q > 0}


def stratified_query_sample(
    df: pd.DataFrame, sample_size: int, min_cwe_support: int, seed: int
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Pick `sample_size` query CVEs, stratified across primary CWE.

    A CWE needs `min_cwe_support` records to be eligible. With support 2, a
    singleton CWE is excluded because its only member is the query itself -- such
    a query has no reachable relevant document and would score a guaranteed zero
    for every retriever, adding noise without discriminating between them.
    """
    counts = df["primary_cwe"].value_counts()
    eligible = counts[counts >= min_cwe_support]
    pool = df[df["primary_cwe"].isin(eligible.index)]

    quotas = allocate_quotas(eligible.to_dict(), sample_size)
    rng = np.random.default_rng(seed)

    picks: list[pd.DataFrame] = []
    # sort by CWE name so the sequence of rng draws does not depend on dict order
    for cwe in sorted(quotas):
        members = pool[pool["primary_cwe"] == cwe].sort_values("cve_id")
        chosen = rng.choice(len(members), size=quotas[cwe], replace=False)
        picks.append(members.iloc[np.sort(chosen)])

    queries = pd.concat(picks).sort_values("cve_id").reset_index(drop=True)

    stats = {
        "requested": sample_size,
        "selected": int(len(queries)),
        "min_cwe_support": min_cwe_support,
        "eligible_cwes": int(len(eligible)),
        "excluded_cwes_below_support": int(len(counts) - len(eligible)),
        "excluded_records_below_support": int(len(df) - len(pool)),
        "cwes_represented_in_query_set": int(queries["primary_cwe"].nunique()),
        "largest_stratum": int(max(quotas.values())) if quotas else 0,
    }
    log.info(
        "query set: %d queries across %d CWEs (from %d eligible)",
        stats["selected"], stats["cwes_represented_in_query_set"], stats["eligible_cwes"],
    )
    return queries, stats
