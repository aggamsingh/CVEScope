"""Stage 2: embed CVE descriptions and store them in a persistent ChromaDB.

    python build_index.py [--config config.yaml] [--reset]

Resumable: each batch is checked against the collection first, so an interrupted
run picks up where it stopped. Rerunning a finished index is a no-op.
"""
from __future__ import annotations

import argparse
import logging

import pandas as pd
from tqdm import tqdm

from cvescope.config import load_config
from cvescope.index import embed, get_client, get_collection, load_model, row_metadata, existing_ids


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default=None)
    parser.add_argument(
        "--reset", action="store_true", help="drop the collection and rebuild from scratch"
    )
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)-7s %(message)s")
    log = logging.getLogger("build_index")
    cfg = load_config(args.config)

    df = pd.read_parquet(cfg["paths"]["parquet"])
    log.info("corpus: %d records from %s", len(df), cfg["paths"]["parquet"].name)

    client = get_client(cfg)
    if args.reset:
        try:
            client.delete_collection(cfg["index"]["collection_name"])
            log.info("deleted existing collection")
        except Exception as exc:  # collection may not exist yet
            log.info("nothing to delete (%s)", exc)
    collection = get_collection(cfg, client)
    log.info("collection '%s' currently holds %d vectors",
             cfg["index"]["collection_name"], collection.count())

    log.info("loading model %s", cfg["index"]["model_name"])
    model = load_model(cfg)

    batch_size = cfg["index"]["batch_size"]
    added = skipped = 0
    batches = range(0, len(df), batch_size)
    for start in tqdm(batches, desc="indexing", unit="batch"):
        chunk = df.iloc[start : start + batch_size]
        present = existing_ids(collection, chunk["cve_id"].tolist())
        todo = chunk[~chunk["cve_id"].isin(present)]
        skipped += len(chunk) - len(todo)
        if todo.empty:
            continue
        embeddings = embed(model, todo["description"].tolist(), batch_size=batch_size)
        collection.add(
            ids=todo["cve_id"].tolist(),
            embeddings=embeddings.tolist(),
            documents=todo["description"].tolist(),
            metadatas=[row_metadata(row) for _, row in todo.iterrows()],
        )
        added += len(todo)

    log.info("added %d, skipped %d already present", added, skipped)
    log.info("collection now holds %d vectors", collection.count())


if __name__ == "__main__":
    main()
