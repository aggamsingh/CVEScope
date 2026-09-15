"""Stage 2: dense CVE search over the Chroma index.

    python search.py --query "heap overflow in image parser" --k 10
    python search.py --query "auth bypass" --k 5 --cwe CWE-287 --min-severity HIGH

Metadata filters are pushed into the Chroma query, not applied to the results
afterwards, so --k always returns k matching records when k exist.
"""
from __future__ import annotations

import argparse
import textwrap

from cvescope.config import load_config
from cvescope.index import (
    SEVERITY_LADDER,
    build_where,
    get_collection,
    load_model,
    query,
    quiet_logs,
)


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--query", required=True, help="free-text description to search for")
    parser.add_argument("--k", type=int, default=10, help="number of results (default 10)")
    parser.add_argument("--cwe", default=None, help="restrict to a primary CWE, e.g. CWE-79")
    parser.add_argument(
        "--min-severity",
        default=None,
        choices=SEVERITY_LADDER + [s.lower() for s in SEVERITY_LADDER],
        help="minimum CVSS v3.1 severity",
    )
    parser.add_argument("--desc-chars", type=int, default=140, help="description truncation")
    parser.add_argument("--config", default=None)
    args = parser.parse_args()

    quiet_logs()
    cfg = load_config(args.config)
    collection = get_collection(cfg)
    if collection.count() == 0:
        raise SystemExit("index is empty - run `python build_index.py` first")

    where = build_where(cwe=args.cwe, min_severity=args.min_severity)
    model = load_model(cfg)
    result = query(collection, model, [args.query], n_results=args.k, where=where)

    ids = result["ids"][0]
    if not ids:
        print("no matches" + (f" for filter {where}" if where else ""))
        return

    filter_note = f"  filter: {where}" if where else ""
    print(f'query: "{args.query}"   k={args.k}{filter_note}')
    print(f"{'rank':>4}  {'cve_id':<18} {'score':>6}  {'severity':<9} {'cwe':<12} description")
    print("-" * 110)
    for rank, (cve_id, distance, meta, doc) in enumerate(
        zip(ids, result["distances"][0], result["metadatas"][0], result["documents"][0]), start=1
    ):
        similarity = 1.0 - distance  # cosine distance -> cosine similarity
        snippet = textwrap.shorten(doc.replace("\n", " "), width=args.desc_chars, placeholder=" ...")
        print(
            f"{rank:>4}  {cve_id:<18} {similarity:>6.3f}  "
            f"{meta.get('cvss_v31_severity', '?'):<9} {meta.get('primary_cwe', '?'):<12} {snippet}"
        )


if __name__ == "__main__":
    main()
