"""ChromaDB index construction and query helpers.

Shared by build_index.py, search.py and evaluate.py so that all three use the
identical embedding model, collection settings and filter semantics.
"""
from __future__ import annotations

import logging
import os
from typing import Any, Iterable, Sequence

import chromadb
import pandas as pd
from chromadb.api.models.Collection import Collection

log = logging.getLogger(__name__)

# Ordered low -> high. `--min-severity HIGH` means "HIGH or CRITICAL".
SEVERITY_LADDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
UNKNOWN_SEVERITY = "UNKNOWN"


def quiet_logs() -> None:
    """Silence HF/transformers/httpx chatter so CLI output stays readable."""
    os.environ.setdefault("HF_HUB_DISABLE_PROGRESS_BARS", "1")
    os.environ.setdefault("TRANSFORMERS_VERBOSITY", "error")
    os.environ.setdefault("TOKENIZERS_PARALLELISM", "false")
    for name in ("httpx", "httpcore", "urllib3", "transformers", "sentence_transformers"):
        logging.getLogger(name).setLevel(logging.WARNING)


def load_model(cfg: dict[str, Any]):
    """Lazy import: sentence-transformers pulls in torch, which is slow to load."""
    from sentence_transformers import SentenceTransformer

    return SentenceTransformer(cfg["index"]["model_name"])


def get_client(cfg: dict[str, Any]) -> chromadb.ClientAPI:
    chroma_dir = cfg["paths"]["chroma_dir"]
    chroma_dir.mkdir(parents=True, exist_ok=True)
    return chromadb.PersistentClient(path=str(chroma_dir))


def get_collection(cfg: dict[str, Any], client=None) -> Collection:
    """Collection configured for cosine distance (MiniLM is trained for cosine)."""
    client = client or get_client(cfg)
    return client.get_or_create_collection(
        name=cfg["index"]["collection_name"],
        metadata={"hnsw:space": cfg["index"]["distance"]},
    )


def row_metadata(row: pd.Series) -> dict[str, Any]:
    """Chroma metadata cannot hold nulls.

    Severity falls back to the explicit string UNKNOWN so it is filterable rather
    than invisible. The numeric score key is simply omitted when absent (10% of
    the corpus has no CVSS v3.1 vector), which makes range filters on it exclude
    those records — the correct behaviour, since their severity is unknown.
    """
    meta: dict[str, Any] = {
        "primary_cwe": row["primary_cwe"],
        "cvss_v31_severity": row["cvss_v31_severity"]
        if pd.notna(row["cvss_v31_severity"])
        else UNKNOWN_SEVERITY,
        "published_date": str(row["published_date"]),
    }
    if pd.notna(row["cvss_v31_score"]):
        meta["cvss_v31_score"] = float(row["cvss_v31_score"])
    return meta


def build_where(
    cwe: str | None = None, min_severity: str | None = None
) -> dict[str, Any] | None:
    """Translate CLI filters into a Chroma `where` clause.

    Everything here is pushed into Chroma's query, never applied to the result
    list afterwards. Post-hoc filtering would silently shrink k: asking for 10
    results and then discarding some leaves fewer than 10, which would corrupt
    any Precision@k measured on top of it.
    """
    clauses: list[dict[str, Any]] = []
    if cwe:
        clauses.append({"primary_cwe": {"$eq": cwe}})
    if min_severity:
        min_severity = min_severity.upper()
        if min_severity not in SEVERITY_LADDER:
            raise ValueError(
                f"min_severity must be one of {SEVERITY_LADDER}; got {min_severity!r}"
            )
        allowed = SEVERITY_LADDER[SEVERITY_LADDER.index(min_severity):]
        clauses.append({"cvss_v31_severity": {"$in": allowed}})

    if not clauses:
        return None
    if len(clauses) == 1:
        return clauses[0]
    return {"$and": clauses}


def embed(model, texts: Sequence[str], batch_size: int, progress: bool = False):
    """Normalised embeddings, so cosine distance is a plain dot product."""
    return model.encode(
        list(texts),
        batch_size=batch_size,
        normalize_embeddings=True,
        show_progress_bar=progress,
        convert_to_numpy=True,
    )


def existing_ids(collection: Collection, ids: Iterable[str]) -> set[str]:
    """Which of these ids are already indexed (for resumable builds)."""
    ids = list(ids)
    if not ids:
        return set()
    got = collection.get(ids=ids, include=[])
    return set(got["ids"])


def query(
    collection: Collection,
    model,
    query_texts: Sequence[str],
    n_results: int,
    where: dict[str, Any] | None = None,
    batch_size: int = 32,
) -> dict[str, Any]:
    """Dense search. Returns Chroma's native result dict.

    Distances are cosine, so similarity = 1 - distance.
    """
    embeddings = embed(model, query_texts, batch_size=batch_size)
    return collection.query(
        query_embeddings=embeddings.tolist(),
        n_results=n_results,
        where=where,
        include=["metadatas", "documents", "distances"],
    )
