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


class ExactDenseRetriever:
    """Dense retrieval by exact cosine over the vectors Chroma stores.

    Why not just call `collection.query`? Chroma's HNSW search is approximate and
    is *not* reproducible across processes: repeated runs return the same results
    within one process, but a fresh interpreter can return a slightly different
    neighbour set for a small fraction of queries. That is fine for interactive
    search -- and `search.py` uses it -- but it breaks the requirement that two
    evaluation runs on the same cache produce identical metrics.

    So the experiment reads the stored embeddings once and ranks them by exact
    cosine similarity. Consequences worth stating plainly:

    * The measurement becomes a property of the embedding model rather than of
      HNSW's approximation error, which is what the hypothesis is actually about.
    * Ties are broken by CVE id ascending, so ordering is total and stable.
    * Metadata filtering still goes through Chroma (`collection.get(where=...)`),
      a deterministic metadata scan, so filter semantics stay identical to the CLI.
    """

    def __init__(self, collection, model, batch_size: int = 64,
                 where: dict[str, Any] | None = None, name: str = "dense"):
        self.model = model
        self.batch_size = batch_size
        self.name = name

        stored = collection.get(include=["embeddings"])
        self.ids = np.asarray(stored["ids"])
        self.matrix = np.asarray(stored["embeddings"], dtype=np.float32)
        # vectors were normalised at index time; renormalise defensively so that a
        # dot product is exactly cosine similarity
        norms = np.linalg.norm(self.matrix, axis=1, keepdims=True)
        self.matrix = self.matrix / np.where(norms == 0, 1.0, norms)

        if where is None:
            self.allowed = np.ones(len(self.ids), dtype=bool)
        else:
            allowed_ids = set(collection.get(where=where, include=[])["ids"])
            self.allowed = np.array([cid in allowed_ids for cid in self.ids], dtype=bool)
        log.info("%s: %d of %d vectors pass the metadata filter",
                 name, int(self.allowed.sum()), len(self.ids))

        # lexsort tie-break key: equal scores resolve by CVE id ascending
        self._id_order = np.argsort(self.ids, kind="stable")

    def retrieve(self, query_ids: Sequence[str], query_texts: Sequence[str], n: int) -> list[list[str]]:
        candidate_positions = np.flatnonzero(self.allowed)
        candidate_ids = self.ids[candidate_positions]
        candidate_matrix = self.matrix[candidate_positions]

        results: list[list[str]] = []
        for start in range(0, len(query_texts), self.batch_size):
            batch_ids = query_ids[start : start + self.batch_size]
            batch_texts = query_texts[start : start + self.batch_size]
            embeddings = embed(self.model, batch_texts, batch_size=self.batch_size)
            scores = np.asarray(embeddings, dtype=np.float32) @ candidate_matrix.T
            for query_id, row in zip(batch_ids, scores):
                # primary key: score descending; secondary: id ascending
                order = np.lexsort((candidate_ids, -row))[: n + 1]
                results.append(_strip_self_and_truncate(candidate_ids[order].tolist(), query_id, n))
        return results


def reciprocal_rank_fusion(
    ranked_lists: Sequence[Sequence[str]], k_rrf: int
) -> list[str]:
    """Fuse ranked lists by Reciprocal Rank Fusion.

        score(d) = sum over lists of 1 / (k_rrf + rank(d))

    Rank is 1-based and a document absent from a list simply contributes nothing,
    so no score normalisation is needed. That is the appeal of RRF: dense cosine
    similarities and BM25 scores are on incomparable scales, and fusing on *rank*
    sidesteps the calibration problem entirely rather than papering over it with a
    min-max normalisation that would be sensitive to outliers.

    `k_rrf` damps the contribution of top ranks; the conventional default of 60
    comes from the original RRF paper and is used untuned here.

    Ties are broken by document id ascending, so the output is a total order and
    two runs agree.
    """
    scores: dict[str, float] = {}
    for ranked in ranked_lists:
        for rank, doc_id in enumerate(ranked, start=1):
            scores[doc_id] = scores.get(doc_id, 0.0) + 1.0 / (k_rrf + rank)
    return sorted(scores, key=lambda doc_id: (-scores[doc_id], doc_id))


class RRFRetriever:
    """Rank fusion over the dense and lexical retrievers.

    Takes the component retrievers and calls them, rather than being handed their
    output, so it genuinely satisfies the same contract and cannot silently drift
    from what those retrievers actually returned. The components have already
    removed each query's own id, so the fused list inherits that exclusion.

    No tuning and no learned weights: `k_rrf` is the conventional 60 and both
    components are weighted equally. A tuned hybrid would need its own held-out
    split to avoid fitting the evaluation set, which is a different experiment.
    """

    name = "rrf"

    def __init__(self, components: Sequence[Any], k_rrf: int = 60, name: str = "rrf"):
        self.components = list(components)
        self.k_rrf = k_rrf
        self.name = name

    def retrieve(self, query_ids: Sequence[str], query_texts: Sequence[str], n: int) -> list[list[str]]:
        per_component = [c.retrieve(query_ids, query_texts, n) for c in self.components]
        fused: list[list[str]] = []
        for i in range(len(query_ids)):
            lists = [component[i] for component in per_component]
            fused.append(reciprocal_rank_fusion(lists, self.k_rrf)[:n])
        return fused
