"""Stage 1: fetch NVD CVE records, flatten them, write parquet + corpus stats.

    python ingest.py [--config config.yaml]

Raw API pages are cached under data/raw/; a rerun reads the cache and never
touches the network.
"""
from __future__ import annotations

import argparse
import json
import logging

import pandas as pd

from cvescope.config import load_config
from cvescope.flatten import COLUMNS, flatten_pages
from cvescope.nvd import iter_pages


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default=None)
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)-7s %(message)s"
    )
    log = logging.getLogger("ingest")
    cfg = load_config(args.config)

    pages = list(iter_pages(cfg))
    seen_total = sum(len(p.get("vulnerabilities") or []) for p in pages)
    rows, drops = flatten_pages(pages, cfg["ingest"]["drop_cwe_values"])

    log.info("records seen: %d", seen_total)
    for reason, count in drops.most_common():
        log.info("dropped %6d  %s", count, reason)
    log.info("records kept: %d", len(rows))

    df = pd.DataFrame(rows, columns=COLUMNS)
    out = cfg["paths"]["parquet"]
    out.parent.mkdir(parents=True, exist_ok=True)
    df.to_parquet(out, index=False)
    log.info("wrote %s (%d rows)", out, len(df))

    stats = {
        "records_seen": seen_total,
        "records_kept": len(df),
        "drops": dict(drops),
        "unique_primary_cwes": int(df["primary_cwe"].nunique()),
        "primary_cwe_distribution": df["primary_cwe"]
        .value_counts()
        .to_dict(),
        "severity_distribution": df["cvss_v31_severity"]
        .fillna("MISSING")
        .value_counts()
        .to_dict(),
        "missing_cvss_v31": int(df["cvss_v31_score"].isna().sum()),
    }
    stats_path = cfg["paths"]["parquet"].with_name("corpus_stats.json")
    stats_path.write_text(json.dumps(stats, indent=2), encoding="utf-8")
    log.info("wrote %s", stats_path)

    top = df["primary_cwe"].value_counts().head(10)
    log.info("top 10 primary CWEs:\n%s", top.to_string())


if __name__ == "__main__":
    main()
