"""The three retrievers under comparison.

All expose the same contract:

    retrieve(query_ids, query_texts, n) -> list[list[str]]

a ranked list of `n` candidate CVE ids per query, with the query's own id already
removed. Identical contract, identical query set, identical exclusion rule -- so
the only thing that differs between runs is the ranking function itself.
"""
from __future__ import annotations

import logging
from typing import Any, Sequence

import numpy as np

from cvescope.dupes import tokenize
from cvescope.index import embed

log = logging.getLogger(__name__)


def _strip_self_and_truncate(ids: Sequence[str], query_id: str, n: int) -> list[str]:
    """Drop the query's own record, then cut to n.

    A CVE is always its own nearest neighbour, so leaving it in would hand every
    retriever a free relevant hit at rank 1 and make Precision@1 meaningless.
    """
    return [cid for cid in ids if cid != query_id][:n]


class DenseRetriever:
    """MiniLM embeddings over ChromaDB (cosine)."""

    def __init__(self, collection, model, batch_size: int = 64,
                 where: dict[str, Any] | None = None, name: str = "dense"):
        self.collection = collection
        self.model = model
        self.batch_size = batch_size
        self.where = where
        self.name = name

    def retrieve(self, query_ids: Sequence[str], query_texts: Sequence[str], n: int) -> list[list[str]]:
        results: list[list[str]] = []
        for start in range(0, len(query_texts), self.batch_size):
            batch_ids = query_ids[start : start + self.batch_size]
            batch_texts = query_texts[start : start + self.batch_size]
            embeddings = embed(self.model, batch_texts, batch_size=self.batch_size)
            # n + 1 because the query's own record will occupy one slot
            res = self.collection.query(
                query_embeddings=embeddings.tolist(),
                n_results=n + 1,
                where=self.where,
                include=[],
            )
            for query_id, ids in zip(batch_ids, res["ids"]):
                results.append(_strip_self_and_truncate(ids, query_id, n))
        return results


class BM25Retriever:
    """Lexical baseline: Okapi BM25 over the same tokenisation used everywhere."""

    name = "bm25"

    def __init__(self, corpus_ids: Sequence[str], corpus_texts: Sequence[str]):
        from rank_bm25 import BM25Okapi

        self.corpus_ids = np.asarray(corpus_ids)
        log.info("tokenising %d documents for BM25", len(corpus_texts))
        self.bm25 = BM25Okapi([tokenize(t) for t in corpus_texts])

    def retrieve(self, query_ids: Sequence[str], query_texts: Sequence[str], n: int) -> list[list[str]]:
        results: list[list[str]] = []
        take = min(n + 1, len(self.corpus_ids))
        for query_id, text in zip(query_ids, query_texts):
            scores = self.bm25.get_scores(tokenize(text))
            # argpartition finds the top `take` without sorting all 17k scores
            top = np.argpartition(-scores, take - 1)[:take]
            top = top[np.argsort(-scores[top], kind="stable")]
            results.append(_strip_self_and_truncate(self.corpus_ids[top].tolist(), query_id, n))
        return results


class RandomRetriever:
    """Chance floor.

    Not a strawman: because CWE frequency is skewed, picking uniformly at random
    still scores above zero -- CWE-79 alone is 7.6% of the corpus. Without this
    baseline there is no way to tell whether a Precision@10 of, say, 0.08 is a
    result or just the shape of the label distribution.
    """

    name = "random"

    def __init__(self, corpus_ids: Sequence[str], seed: int):
        self.corpus_ids = np.asarray(corpus_ids)
        self.rng = np.random.default_rng(seed)

    def retrieve(self, query_ids: Sequence[str], query_texts: Sequence[str], n: int) -> list[list[str]]:
        results: list[list[str]] = []
        take = min(n + 1, len(self.corpus_ids))
        for query_id in query_ids:
            picked = self.rng.choice(len(self.corpus_ids), size=take, replace=False)
            results.append(_strip_self_and_truncate(self.corpus_ids[picked].tolist(), query_id, n))
        return results
