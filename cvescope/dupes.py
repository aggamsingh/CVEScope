"""Tokenisation and near-duplicate detection.

The same tokeniser feeds BM25 and the Jaccard overlap measure, so "lexical
overlap" means exactly the same thing to the retriever being tested and to the
slice that tests it.
"""
from __future__ import annotations

import re
from functools import lru_cache
from typing import Iterable, Sequence

_TOKEN_RE = re.compile(r"[a-z0-9]+")


def tokenize(text: str) -> list[str]:
    """Lowercase alphanumeric runs, order and repeats preserved (BM25 needs both)."""
    return _TOKEN_RE.findall(text.lower())


def token_set(text: str) -> frozenset[str]:
    return frozenset(tokenize(text))


def jaccard(a: Iterable[str], b: Iterable[str]) -> float:
    """|A n B| / |A u B| over token *sets*. Two empty texts are defined as 0.0."""
    set_a, set_b = frozenset(a), frozenset(b)
    if not set_a and not set_b:
        return 0.0
    union = len(set_a | set_b)
    if union == 0:
        return 0.0
    return len(set_a & set_b) / union


def is_near_duplicate(a: Iterable[str], b: Iterable[str], threshold: float) -> bool:
    """Strictly greater than the threshold, matching the config wording 'Jaccard > 0.8'."""
    return jaccard(a, b) > threshold
