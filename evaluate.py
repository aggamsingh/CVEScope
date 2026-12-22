"""Stage 3: the experiment.

    python evaluate.py [--config config.yaml]

Compares dense (MiniLM+Chroma), lexical (BM25) and a seeded random baseline on an
identical held-out query set, and writes results/metrics.json + results/results.md.

Every number in both files is computed here at runtime. Nothing is hardcoded.
"""
from __future__ import annotations

import argparse
import json
import logging
import platform
import sys
from datetime import datetime, timezone
from typing import Any, Sequence

import numpy as np
import pandas as pd
from tqdm import tqdm

from cvescope.config import load_config
from cvescope.dupes import jaccard, token_set
from cvescope.index import SEVERITY_LADDER, build_where, get_collection, load_model, quiet_logs
from cvescope.metrics import evaluate_run, per_query_scores
from cvescope.retrievers import (
    BM25Retriever,
    ExactDenseRetriever,
    RandomRetriever,
    RRFRetriever,
)
from cvescope.sampling import stratified_query_sample
from cvescope.significance import compare_retrievers

log = logging.getLogger("evaluate")

NEWLINE = chr(10)

RELEVANCE_SAME_CWE = "same_cwe"
RELEVANCE_LOW_OVERLAP = "same_cwe_low_overlap"

# Which retriever pairs get a significance test, per slice. The pair-level strict
# mismatch slice is deliberately absent: it does not rank retrievers, so attaching
# a p-value to it would imply a comparison it cannot support.
RETRIEVER_PAIRS = [("dense", "bm25"), ("rrf", "dense"), ("rrf", "bm25")]
SIGNIFICANCE_PAIRS: dict[str, list[tuple[str, str]]] = {
    "overall": RETRIEVER_PAIRS,
    "lexical_mismatch_queries": RETRIEVER_PAIRS,
    "head_cwes": RETRIEVER_PAIRS,
    "tail_cwes": RETRIEVER_PAIRS,
    # the ablation isolates the severity filter on the dense retriever; rrf is not
    # part of that question
    "ablation_severity_filter": [("dense", "dense_severity_filtered")],
}


# --------------------------------------------------------------------------
# overlap bookkeeping
# --------------------------------------------------------------------------

def query_overlap_profiles(
    queries: pd.DataFrame,
    df: pd.DataFrame,
    doc_tokens: list[frozenset],
    id_to_pos: dict[str, int],
) -> dict[str, np.ndarray]:
    """For each query, token overlap against every other record sharing its CWE.

    This is the ground truth the slices are cut from: it defines how many relevant
    documents exist, how many of them are near-duplicates, and how many are
    genuine lexical mismatches.
    """
    positions_by_cwe: dict[str, np.ndarray] = {
        cwe: np.asarray(group.index) for cwe, group in df.groupby("primary_cwe")
    }
    profiles: dict[str, np.ndarray] = {}
    for _, q in tqdm(queries.iterrows(), total=len(queries), desc="overlap profiles"):
        q_pos = id_to_pos[q["cve_id"]]
        q_tokens = doc_tokens[q_pos]
        same = positions_by_cwe[q["primary_cwe"]]
        same = same[same != q_pos]
        profiles[q["cve_id"]] = np.array(
            [jaccard(q_tokens, doc_tokens[p]) for p in same], dtype=float
        )
    return profiles


def candidate_facts(
    queries: pd.DataFrame,
    ranked: list[list[str]],
    df: pd.DataFrame,
    doc_tokens: list[frozenset],
    id_to_pos: dict[str, int],
) -> tuple[list[np.ndarray], list[np.ndarray]]:
    """Per query, per retrieved candidate: (same CWE?, token overlap)."""
    primary_cwe = df["primary_cwe"].to_numpy()
    same_flags: list[np.ndarray] = []
    overlaps: list[np.ndarray] = []
    for (_, q), candidates in zip(queries.iterrows(), ranked):
        q_tokens = doc_tokens[id_to_pos[q["cve_id"]]]
        positions = [id_to_pos[c] for c in candidates]
        same_flags.append(
            np.array([primary_cwe[p] == q["primary_cwe"] for p in positions], dtype=bool)
        )
        overlaps.append(
            np.array([jaccard(q_tokens, doc_tokens[p]) for p in positions], dtype=float)
        )
    return same_flags, overlaps


# --------------------------------------------------------------------------
# slicing
# --------------------------------------------------------------------------

def relevance_for_query(
    same_flags: np.ndarray,
    overlaps: np.ndarray,
    profile: np.ndarray,
    relevance_mode: str,
    exclude_duplicates: bool,
    dup_threshold: float,
    low_overlap_threshold: float,
) -> tuple[list[bool], int]:
    """Turn one query's candidate list into (relevance vector, total relevant).

    `exclude_duplicates` removes near-duplicate candidates from the ranked list
    entirely -- they neither help nor occupy a slot -- and correspondingly removes
    them from the denominator, so precision and recall stay consistent.
    """
    if exclude_duplicates:
        keep = overlaps <= dup_threshold
    else:
        keep = np.ones(overlaps.shape, dtype=bool)

    if relevance_mode == RELEVANCE_SAME_CWE:
        relevant = same_flags
        if exclude_duplicates:
            total = int((profile <= dup_threshold).sum())
        else:
            total = int(profile.size)
    elif relevance_mode == RELEVANCE_LOW_OVERLAP:
        # only same-CWE targets phrased differently from the query count
        relevant = same_flags & (overlaps <= low_overlap_threshold)
        total = int((profile <= low_overlap_threshold).sum())
    else:
        raise ValueError("unknown relevance mode: " + repr(relevance_mode))

    return relevant[keep].tolist(), total


def score_slice(
    query_positions: Sequence[int],
    same_flags: list[np.ndarray],
    overlaps: list[np.ndarray],
    profiles_ordered: list[np.ndarray],
    k_values: Sequence[int],
    relevance_mode: str,
    exclude_duplicates: bool,
    dup_threshold: float,
    low_overlap_threshold: float,
) -> dict[str, float]:
    """Metrics for one retriever over one subset of queries.

    Returns (macro metrics, per-query scores, query positions actually scored).
    The third element matters for the paired bootstrap: whether a query is scored
    depends only on its relevant-target count, which is a property of the query
    and the slice definition rather than of the retriever, so two retrievers over
    the same slice return the same positions in the same order and their
    per-query vectors line up elementwise. The bootstrap asserts that rather than
    trusting it.
    """
    vectors: list[list[bool]] = []
    totals: list[int] = []
    included: list[int] = []
    for i in query_positions:
        vector, total = relevance_for_query(
            same_flags[i], overlaps[i], profiles_ordered[i],
            relevance_mode, exclude_duplicates, dup_threshold, low_overlap_threshold,
        )
        # a query with no reachable relevant document cannot discriminate between
        # retrievers; it would contribute a forced zero to all of them
        if total == 0:
            continue
        vectors.append(vector)
        totals.append(total)
        included.append(i)
    return (
        evaluate_run(vectors, totals, k_values),
        per_query_scores(vectors, totals, k_values),
        included,
    )


# --------------------------------------------------------------------------
# reporting
# --------------------------------------------------------------------------


def cwe_support_buckets(counts) -> dict[str, dict[str, int]]:
    """Summarise the CWE frequency distribution by support band.

    The head/tail metric split is a two-way cut of this distribution; printing the
    bands makes it visible how long the tail actually is.
    """
    bands = [
        ("500+", 500, None),
        ("100-499", 100, 499),
        ("10-99", 10, 99),
        ("2-9", 2, 9),
        ("1 (singleton)", 1, 1),
    ]
    out: dict[str, dict[str, int]] = {}
    for label, low, high in bands:
        selected = counts[counts >= low] if high is None else counts[
            (counts >= low) & (counts <= high)
        ]
        out[label] = {"cwe_classes": int(len(selected)), "records": int(selected.sum())}
    return out


def metric_table(block: dict[str, dict[str, float]], k_values: Sequence[int]) -> str:
    """Markdown table: one row per retriever, one column per metric."""
    columns = [m + "@" + str(k) for k in k_values for m in ("precision", "recall", "mrr")]
    header = "| retriever | queries | " + " | ".join(columns) + " |"
    sep = "|" + "---|" * (len(columns) + 2)
    lines = [header, sep]
    for name, metrics in block.items():
        if not metrics or metrics.get("n_queries", 0) == 0:
            lines.append("| " + name + " | 0 | " + " | ".join("-" for _ in columns) + " |")
            continue
        cells = " | ".join(format(metrics[c], ".4f") for c in columns)
        lines.append("| " + name + " | " + str(metrics["n_queries"]) + " | " + cells + " |")
    return "\n".join(lines)



def significance_table(comparisons: dict[str, dict], k_values: Sequence[int]) -> str:
    """Delta, confidence interval and p-value for each retriever pair in a slice."""
    metrics = [m + "@" + str(k) for k in k_values for m in ("precision", "recall", "mrr")]
    lines = [
        "| comparison | metric | delta | CI | p | verdict |",
        "|---|---|---|---|---|---|",
    ]
    for pair_name, per_metric in comparisons.items():
        label = pair_name.replace("_vs_", " vs ")
        for metric in metrics:
            r = per_metric.get(metric)
            if not r or r.get("n_queries", 0) == 0:
                continue
            verdict = "**{}**".format(
                "favours " + (label.split(" vs ")[0] if r["delta"] > 0 else label.split(" vs ")[1])
            ) if r["distinguishable"] else "not distinguishable"
            lines.append(
                "| {} | {} | {:+.5f} | [{:+.5f}, {:+.5f}] | {:.4f} | {} |".format(
                    label, metric, r["delta"], r["ci_low"], r["ci_high"],
                    r["p_value"], verdict,
                )
            )
    if len(lines) == 2:
        return ""
    return NEWLINE.join(lines)


def render_markdown(payload: dict[str, Any], k_values: Sequence[int]) -> str:
    """All figures come from `payload`; this function contains no literal results."""
    c = payload["corpus"]
    q = payload["query_set"]
    d = payload["near_duplicates"]
    r = payload["results"]
    cfg = payload["config"]
    lines: list[str] = []
    add = lines.append

    add("# CVEScope evaluation results")
    add("")
    add("Generated {} | seed {} | model `{}`".format(
        payload["generated_at"], cfg["seed"], cfg["model_name"]))
    add("")
    add("> Regenerate with `python evaluate.py`. Every number below is computed at runtime.")
    add("")

    add("## Corpus")
    add("")
    add("| property | value |")
    add("|---|---|")
    add("| records | {} |".format(c["records"]))
    add("| distinct primary CWEs | {} |".format(c["distinct_primary_cwes"]))
    add("| head-{} CWE share | {:.1%} |".format(cfg["head_cwe_count"], c["head_cwe_share"]))
    add("| published range | {} to {} |".format(
        c["published_range"][0][:10], c["published_range"][1][:10]))
    if "ingest" in c:
        add("| records fetched | {} |".format(c["ingest"]["records_seen"]))
        add("| records kept | {} |".format(c["ingest"]["records_kept"]))
    add("")
    if "ingest" in c and c["ingest"].get("drops"):
        add("Dropped during ingest:")
        add("")
        add("| reason | count |")
        add("|---|---|")
        for reason, count in sorted(c["ingest"]["drops"].items(), key=lambda kv: -kv[1]):
            add("| `{}` | {} |".format(reason, count))
        add("")
    add("Most frequent primary CWEs:")
    add("")
    add("| CWE | records |")
    add("|---|---|")
    for cwe, count in c["head_cwes"].items():
        add("| {} | {} |".format(cwe, count))
    add("")
    if c.get("cwe_support_buckets"):
        add("CWE frequency distribution (the skew the metrics sit on top of):")
        add("")
        add("| records per CWE | CWE classes | records |")
        add("|---|---|---|")
        for label, band in c["cwe_support_buckets"].items():
            add("| {} | {} | {} |".format(label, band["cwe_classes"], band["records"]))
        add("")
        add("The full per-CWE distribution is in `metrics.json` under "
            "`corpus.primary_cwe_distribution`.")
        add("")

    add("## Query set")
    add("")
    add("| property | value |")
    add("|---|---|")
    for key in ("requested", "selected", "cwes_represented_in_query_set", "eligible_cwes",
                "excluded_cwes_below_support", "excluded_records_below_support",
                "min_cwe_support", "largest_stratum"):
        add("| {} | {} |".format(key.replace("_", " "), q[key]))
    add("")

    add("## Near-duplicate control")
    add("")
    add("A candidate counts as a near-duplicate of its query when Jaccard token overlap "
        "exceeds **{}**.".format(d["jaccard_threshold"]))
    add("")
    add("| property | value |")
    add("|---|---|")
    add("| query/relevant-target pairs | {} |".format(d["query_relevant_target_pairs"]))
    add("| near-duplicate pairs | {} |".format(d["near_duplicate_pairs"]))
    add("| near-duplicate rate | {:.4f} |".format(d["near_duplicate_rate"]))
    add("| bottom-tercile overlap threshold | {:.4f} |".format(d["low_overlap_tercile_threshold"]))
    add("")
    if d.get("overlap_percentiles"):
        add("Overlap distribution over query/relevant-target pairs:")
        add("")
        add("| percentile | Jaccard |")
        add("|---|---|")
        for p, v in d["overlap_percentiles"].items():
            add("| p{} | {:.4f} |".format(p, v))
        add("")
    add("Near-duplicates appearing in retrieved results:")
    add("")
    add("| retriever | near-duplicates retrieved |")
    add("|---|---|")
    for name, count in d["retrieved_near_duplicates_by_retriever"].items():
        add("| {} | {} |".format(name, count))
    add("")

    sig = payload["significance"]
    add("## Significance testing")
    add("")
    add("Each slice table is followed by a comparison table giving the observed delta "
        "between two retrievers, a {:.0%} confidence interval on that delta, and a "
        "two-sided p-value.".format(sig["ci_level"]))
    add("")
    add("Method: **{}**, {} replicates, seed {}. Queries are resampled with "
        "replacement and the same resampled query indices are used for both "
        "retrievers, so the comparison is paired. An interval that straddles zero is "
        "marked *not distinguishable* -- the sign of the delta is unresolved at this "
        "sample size.".format(sig["method"], sig["n_bootstrap"], sig["seed"]))
    add("")
    add("**Multiple-comparison correction: {}.** Many comparisons are reported "
        "(each slice x each metric x each k), and they are different views of one "
        "experiment rather than independent hypotheses. Read any single p-value near "
        "the threshold as suggestive rather than conclusive. `DECISIONS.md` records "
        "the reasoning."
        .format(sig["multiple_comparison_correction"]))
    add("")
    add("The pair-level strict mismatch slice has no comparison table: it does not "
        "rank retrievers, so a p-value there would imply a comparison it cannot "
        "support.")
    add("")

    sections = [
        ("Overall", "overall",
         "All queries. A retrieved CVE is relevant iff its primary CWE equals the query's."),
        ("Lexical-mismatch slice, query-level (headline)", "lexical_mismatch_queries",
         "The bottom tercile of queries by mean token overlap with their own relevant targets "
         "(mean Jaccard <= {:.4f}). These are the queries whose same-CWE counterparts are worded "
         "least like them, so a purely lexical retriever has least to work with. Relevance is "
         "ordinary CWE equality. **This is the headline experiment.**".format(
             r["lexical_mismatch_queries"]["mean_overlap_threshold"])),
        ("Lexical-mismatch slice, pair-level (strict)", "lexical_mismatch_pairs",
         "A stricter variant: relevance is restricted to same-CWE targets whose overlap with the "
         "query is itself in the bottom tercile (Jaccard <= {:.4f}). Read this one with care. "
         "Ranking lexically similar matches first is correct behaviour, but under this definition "
         "it is punished, so a good retriever can score near zero while `random` scores above it. "
         "It is reported because it bounds how much of the result rests on shared wording, not "
         "because it ranks the retrievers.".format(
             r["lexical_mismatch_pairs"]["overlap_threshold"])),
        ("Head CWEs (top {})".format(cfg["head_cwe_count"]), "head_cwes",
         "Queries whose primary CWE is among the most frequent classes in the corpus."),
        ("Tail CWEs", "tail_cwes",
         "All other queries. Fewer relevant targets exist per query, so recall ceilings are higher."),
    ]
    for title, key, blurb in sections:
        add("## " + title)
        add("")
        add(blurb)
        add("")
        for variant, label in (("duplicates_included", "Near-duplicates included"),
                               ("duplicates_excluded", "Near-duplicates excluded")):
            add("### " + label)
            add("")
            add(metric_table(r[key][variant], k_values))
            add("")
            table = significance_table(
                payload["significance"]["comparisons"].get(key, {}).get(variant, {}),
                k_values,
            )
            if table:
                add(table)
                add("")

    ab = r["ablation_severity_filter"]
    add("## Ablation: dense retrieval with and without severity metadata filtering")
    add("")
    add("Subset: the {} queries whose own severity is at least **{}**. "
        "`dense_severity_filtered` pushes `cvss_v31_severity >= {}` into the Chroma query. "
        "Relevance is still CWE equality, which severity does not determine, so the filter can "
        "only shrink the reachable pool.".format(
            ab["queries_in_subset"], ab["min_severity"], ab["min_severity"]))
    add("")
    add("Mean fraction of each query's relevant targets that survive the filter: **{:.4f}** "
        "-- this is the ceiling the filtered retriever is working against.".format(
            ab["mean_reachable_relevant_fraction"]))
    add("")
    for variant, label in (("duplicates_included", "Near-duplicates included"),
                           ("duplicates_excluded", "Near-duplicates excluded")):
        add("### " + label)
        add("")
        add(metric_table(ab[variant], k_values))
        add("")
        table = significance_table(
            payload["significance"]["comparisons"]
            .get("ablation_severity_filter", {}).get(variant, {}),
            k_values,
        )
        if table:
            add(table)
            add("")

    add("## How to read these tables")
    add("")
    add("- `random` is the chance floor given the corpus's CWE skew, not a strawman: the top {} "
        "CWEs are {:.1%} of the corpus, so guessing scores above zero. Any retriever that does "
        "not clear it has learned nothing.".format(cfg["head_cwe_count"], c["head_cwe_share"]))
    add("- Recall@k is bounded by k divided by the number of relevant records, which for a large "
        "CWE is in the hundreds. Low absolute recall is a property of the task; compare "
        "retrievers to each other, not to 1.0.")
    add("- Queries with no reachable relevant target under a given slice definition are excluded "
        "from that slice, so `queries` varies between tables.")
    add("")
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default=None)
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)-7s %(message)s")
    quiet_logs()
    cfg = load_config(args.config)
    ev = cfg["eval"]
    k_values = ev["k_values"]
    seed = cfg["seed"]

    df = pd.read_parquet(cfg["paths"]["parquet"]).reset_index(drop=True)
    id_to_pos = {cid: i for i, cid in enumerate(df["cve_id"])}
    log.info("corpus: %d records, %d distinct primary CWEs", len(df), df["primary_cwe"].nunique())

    log.info("tokenising corpus")
    doc_tokens = [token_set(t) for t in df["description"]]

    queries, query_stats = stratified_query_sample(
        df, ev["sample_size"], ev["min_cwe_support"], seed
    )
    query_ids = queries["cve_id"].tolist()
    query_texts = queries["description"].tolist()

    profiles = query_overlap_profiles(queries, df, doc_tokens, id_to_pos)
    profiles_ordered = [profiles[cid] for cid in query_ids]

    non_empty = [p for p in profiles_ordered if p.size]
    pooled = np.concatenate(non_empty) if non_empty else np.array([])
    low_overlap_threshold = float(np.quantile(pooled, 1.0 / 3.0)) if pooled.size else 0.0
    dup_threshold = ev["duplicate_jaccard_threshold"]
    log.info(
        "query/relevant-target pairs: %d | bottom-tercile threshold: %.4f | dup threshold: %.2f",
        pooled.size, low_overlap_threshold, dup_threshold,
    )

    # ---------------- retrievers ----------------
    collection = get_collection(cfg)
    if collection.count() == 0:
        raise SystemExit("index is empty - run `python build_index.py` first")
    model = load_model(cfg)

    dense = ExactDenseRetriever(collection, model, batch_size=cfg["index"]["batch_size"])
    bm25 = BM25Retriever(df["cve_id"].tolist(), df["description"].tolist())
    retrievers: dict[str, Any] = {
        "dense": dense,
        "bm25": bm25,
        # rrf calls its components rather than being handed their output, so it
        # cannot drift from what they actually returned. It costs one extra pass
        # over each component.
        "rrf": RRFRetriever([dense, bm25], k_rrf=ev["k_rrf"]),
        "random": RandomRetriever(df["cve_id"].tolist(), seed=seed),
    }

    ranked: dict[str, list[list[str]]] = {}
    facts: dict[str, tuple[list[np.ndarray], list[np.ndarray]]] = {}
    for name, retriever in retrievers.items():
        log.info("running retriever: %s", name)
        ranked[name] = retriever.retrieve(query_ids, query_texts, ev["retrieve_n"])
        facts[name] = candidate_facts(queries, ranked[name], df, doc_tokens, id_to_pos)

    # ---------------- slices ----------------
    all_positions = list(range(len(queries)))
    head_cwes = df["primary_cwe"].value_counts().head(ev["head_cwe_count"]).index.tolist()
    is_head = queries["primary_cwe"].isin(head_cwes).to_numpy()
    head_positions = [i for i in all_positions if is_head[i]]
    tail_positions = [i for i in all_positions if not is_head[i]]

    # (slice_key, variant) -> {retriever: (per-query scores, scored query positions)}
    per_query_store: dict[tuple[str, str], dict[str, tuple[dict, list[int]]]] = {}

    def block(slice_key, variant, positions, relevance_mode, exclude_duplicates, names=None):
        names = names or list(retrievers)
        macro: dict[str, dict] = {}
        store: dict[str, tuple[dict, list[int]]] = {}
        for name in names:
            metrics, per_query, included = score_slice(
                positions, facts[name][0], facts[name][1], profiles_ordered, k_values,
                relevance_mode, exclude_duplicates, dup_threshold, low_overlap_threshold,
            )
            macro[name] = metrics
            store[name] = (per_query, included)
        per_query_store[(slice_key, variant)] = store
        return macro

    # Queries whose relevant targets are, on average, worded least like them.
    # This is the slice that can actually discriminate between retrievers -- see
    # the note on lexical_mismatch_pairs below.
    mean_overlap = np.array(
        [p.mean() if p.size else np.nan for p in profiles_ordered], dtype=float
    )
    finite = mean_overlap[np.isfinite(mean_overlap)]
    hard_query_threshold = float(np.quantile(finite, 1.0 / 3.0)) if finite.size else 0.0
    hard_query_positions = [
        i for i in all_positions
        if np.isfinite(mean_overlap[i]) and mean_overlap[i] <= hard_query_threshold
    ]
    log.info(
        "lexical-mismatch queries: %d (mean-overlap <= %.4f)",
        len(hard_query_positions), hard_query_threshold,
    )

    results: dict[str, Any] = {
        "overall": {
            "duplicates_included": block("overall", "duplicates_included", all_positions, RELEVANCE_SAME_CWE, False),
            "duplicates_excluded": block("overall", "duplicates_excluded", all_positions, RELEVANCE_SAME_CWE, True),
        },
        "lexical_mismatch_queries": {
            "mean_overlap_threshold": hard_query_threshold,
            "duplicates_included": block("lexical_mismatch_queries", "duplicates_included", hard_query_positions, RELEVANCE_SAME_CWE, False),
            "duplicates_excluded": block("lexical_mismatch_queries", "duplicates_excluded", hard_query_positions, RELEVANCE_SAME_CWE, True),
        },
        "lexical_mismatch_pairs": {
            "overlap_threshold": low_overlap_threshold,
            "duplicates_included": block("lexical_mismatch_pairs", "duplicates_included", all_positions, RELEVANCE_LOW_OVERLAP, False),
            "duplicates_excluded": block("lexical_mismatch_pairs", "duplicates_excluded", all_positions, RELEVANCE_LOW_OVERLAP, True),
        },
        "head_cwes": {
            "duplicates_included": block("head_cwes", "duplicates_included", head_positions, RELEVANCE_SAME_CWE, False),
            "duplicates_excluded": block("head_cwes", "duplicates_excluded", head_positions, RELEVANCE_SAME_CWE, True),
        },
        "tail_cwes": {
            "duplicates_included": block("tail_cwes", "duplicates_included", tail_positions, RELEVANCE_SAME_CWE, False),
            "duplicates_excluded": block("tail_cwes", "duplicates_excluded", tail_positions, RELEVANCE_SAME_CWE, True),
        },
    }

    # ---------------- ablation: dense with vs without severity filter ----------------
    min_sev = ev["severity_filter_ablation"]
    allowed_sev = SEVERITY_LADDER[SEVERITY_LADDER.index(min_sev):]
    ablation_mask = queries["cvss_v31_severity"].isin(allowed_sev).to_numpy()
    ablation_positions = [i for i in all_positions if ablation_mask[i]]
    log.info("ablation subset: %d queries at severity >= %s", len(ablation_positions), min_sev)

    filtered = ExactDenseRetriever(
        collection, model, batch_size=cfg["index"]["batch_size"],
        where=build_where(min_severity=min_sev), name="dense_severity_filtered",
    )
    ab_query_ids = [query_ids[i] for i in ablation_positions]
    ab_query_texts = [query_texts[i] for i in ablation_positions]
    ab_ranked = filtered.retrieve(ab_query_ids, ab_query_texts, ev["retrieve_n"])
    ab_same, ab_overlap = candidate_facts(
        queries.iloc[ablation_positions].reset_index(drop=True),
        ab_ranked, df, doc_tokens, id_to_pos,
    )
    # pad back to full length so score_slice can index by global query position
    full_same: list[np.ndarray] = [np.array([], dtype=bool) for _ in range(len(queries))]
    full_overlap: list[np.ndarray] = [np.array([], dtype=float) for _ in range(len(queries))]
    for local, position in enumerate(ablation_positions):
        full_same[position] = ab_same[local]
        full_overlap[position] = ab_overlap[local]
    facts["dense_severity_filtered"] = (full_same, full_overlap)

    # how much of each query's relevant set the filter can even reach
    severity = df["cvss_v31_severity"].to_numpy()
    positions_by_cwe = {cwe: np.asarray(g.index) for cwe, g in df.groupby("primary_cwe")}
    reachable: list[float] = []
    for i in ablation_positions:
        q = queries.iloc[i]
        same = positions_by_cwe[q["primary_cwe"]]
        same = same[same != id_to_pos[q["cve_id"]]]
        if same.size:
            reachable.append(float(np.isin(severity[same], allowed_sev).mean()))

    results["ablation_severity_filter"] = {
        "min_severity": min_sev,
        "queries_in_subset": len(ablation_positions),
        "mean_reachable_relevant_fraction": float(np.mean(reachable)) if reachable else 0.0,
        "duplicates_included": block(
            "ablation_severity_filter", "duplicates_included",
            ablation_positions, RELEVANCE_SAME_CWE, False, ["dense", "dense_severity_filtered"]
        ),
        "duplicates_excluded": block(
            "ablation_severity_filter", "duplicates_excluded",
            ablation_positions, RELEVANCE_SAME_CWE, True, ["dense", "dense_severity_filtered"]
        ),
    }

    # ---------------- significance ----------------
    log.info("paired bootstrap: %d replicates per comparison", ev["n_bootstrap"])
    significance: dict[str, Any] = {}
    for slice_key, pairs in SIGNIFICANCE_PAIRS.items():
        for variant in ("duplicates_included", "duplicates_excluded"):
            store = per_query_store.get((slice_key, variant))
            if not store:
                continue
            for name_a, name_b in pairs:
                if name_a not in store or name_b not in store:
                    continue
                (scores_a, included_a) = store[name_a]
                (scores_b, included_b) = store[name_b]
                # pairing is only valid if both retrievers were scored on exactly
                # the same queries in the same order; assert rather than assume
                if included_a != included_b:
                    raise RuntimeError(
                        f"cannot pair {name_a} vs {name_b} on {slice_key}/{variant}: "
                        f"scored {len(included_a)} and {len(included_b)} queries"
                    )
                result = compare_retrievers(
                    scores_a, scores_b, ev["n_bootstrap"], ev["ci_level"], seed
                )
                if result:
                    significance.setdefault(slice_key, {}).setdefault(variant, {})[
                        f"{name_a}_vs_{name_b}"
                    ] = result

    # ---------------- duplicate prevalence ----------------
    dup_pairs = int(sum(int((p > dup_threshold).sum()) for p in profiles_ordered))
    dup_stats: dict[str, Any] = {
        "jaccard_threshold": dup_threshold,
        "query_relevant_target_pairs": int(pooled.size),
        "near_duplicate_pairs": dup_pairs,
        "near_duplicate_rate": dup_pairs / pooled.size if pooled.size else 0.0,
        "retrieved_near_duplicates_by_retriever": {
            name: int(sum(int((ov > dup_threshold).sum()) for ov in facts[name][1]))
            for name in retrievers
        },
        "low_overlap_tercile_threshold": low_overlap_threshold,
        "overlap_percentiles": {
            str(p): float(np.percentile(pooled, p)) for p in (10, 25, 33, 50, 75, 90)
        } if pooled.size else {},
    }

    corpus_cwe_counts = df["primary_cwe"].value_counts()
    payload: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
        },
        "config": {
            "seed": seed,
            "model_name": cfg["index"]["model_name"],
            "distance": cfg["index"]["distance"],
            "k_values": k_values,
            "sample_size": ev["sample_size"],
            "retrieve_n": ev["retrieve_n"],
            "duplicate_jaccard_threshold": dup_threshold,
            "min_cwe_support": ev["min_cwe_support"],
            "head_cwe_count": ev["head_cwe_count"],
            "severity_filter_ablation": min_sev,
            "k_rrf": ev["k_rrf"],
            "n_bootstrap": ev["n_bootstrap"],
            "ci_level": ev["ci_level"],
        },
        "corpus": {
            "records": int(len(df)),
            "distinct_primary_cwes": int(df["primary_cwe"].nunique()),
            "head_cwes": {c: int(corpus_cwe_counts[c]) for c in head_cwes},
            "head_cwe_share": float(
                corpus_cwe_counts.head(ev["head_cwe_count"]).sum() / len(df)
            ),
            # full distribution, so the skew the metrics sit on top of is auditable
            "primary_cwe_distribution": {
                str(c): int(n) for c, n in corpus_cwe_counts.items()
            },
            "cwe_support_buckets": cwe_support_buckets(corpus_cwe_counts),
            "severity_distribution": df["cvss_v31_severity"].fillna("UNKNOWN")
            .value_counts().to_dict(),
            "published_range": [str(df["published_date"].min()), str(df["published_date"].max())],
        },
        "query_set": query_stats,
        "near_duplicates": dup_stats,
        "results": results,
        "significance": {
            "method": "paired bootstrap over queries, percentile CI",
            "n_bootstrap": ev["n_bootstrap"],
            "ci_level": ev["ci_level"],
            "seed": seed,
            "multiple_comparison_correction": "none (unadjusted)",
            "comparisons": significance,
        },
    }

    stats_path = cfg["paths"]["parquet"].with_name("corpus_stats.json")
    if stats_path.exists():
        ingest_stats = json.loads(stats_path.read_text(encoding="utf-8"))
        payload["corpus"]["ingest"] = {
            "records_seen": ingest_stats.get("records_seen"),
            "records_kept": ingest_stats.get("records_kept"),
            "drops": ingest_stats.get("drops"),
        }

    results_dir = cfg["paths"]["results_dir"]
    results_dir.mkdir(parents=True, exist_ok=True)
    (results_dir / "metrics.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    log.info("wrote %s", results_dir / "metrics.json")
    (results_dir / "results.md").write_text(
        render_markdown(payload, k_values), encoding="utf-8"
    )
    log.info("wrote %s", results_dir / "results.md")


if __name__ == "__main__":
    main()
