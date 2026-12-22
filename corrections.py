"""Multiple-comparison corrections over the evaluation's stored p-values.

    python corrections.py [--metrics results/metrics.json] [--alpha 0.05] [--top 10]

Read-only: loads the unadjusted paired-bootstrap p-values that `evaluate.py` wrote to
`metrics.json`, applies Bonferroni, Holm and Benjamini-Hochberg across the whole
family of comparisons, and prints how many survive each. Nothing is written, and no
metric is recomputed.

The family is every comparison in `significance.comparisons`: each slice, times each
duplicate variant, times each retriever pair, times each metric and k.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path


def load_pvalues(metrics_path: Path) -> list[tuple[float, str]]:
    payload = json.loads(metrics_path.read_text(encoding="utf-8"))
    rows: list[tuple[float, str]] = []
    for slice_name, variants in payload["significance"]["comparisons"].items():
        for variant, pairs in variants.items():
            for pair, metrics in pairs.items():
                for metric, result in metrics.items():
                    label = f"{slice_name} / {variant} / {pair} / {metric}"
                    rows.append((float(result["p_value"]), label))
    rows.sort()
    return rows


def bonferroni(pvalues: list[float]) -> list[float]:
    m = len(pvalues)
    return [min(1.0, p * m) for p in pvalues]


def holm(sorted_pvalues: list[float]) -> list[float]:
    """Holm step-down adjusted p-values; input must be sorted ascending."""
    m = len(sorted_pvalues)
    adjusted, running = [], 0.0
    for i, p in enumerate(sorted_pvalues):
        running = max(running, min(1.0, (m - i) * p))
        adjusted.append(running)
    return adjusted


def benjamini_hochberg(sorted_pvalues: list[float]) -> list[float]:
    """BH step-up adjusted p-values (q-values); input must be sorted ascending."""
    m = len(sorted_pvalues)
    adjusted, running = [0.0] * m, 1.0
    for i in range(m - 1, -1, -1):
        running = min(running, sorted_pvalues[i] * m / (i + 1))
        adjusted[i] = running
    return adjusted


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--metrics", default="results/metrics.json")
    parser.add_argument("--alpha", type=float, default=0.05)
    parser.add_argument("--top", type=int, default=10, help="smallest p-values to list")
    args = parser.parse_args()

    rows = load_pvalues(Path(args.metrics))
    pvalues = [p for p, _ in rows]
    corrected = {
        "bonferroni": bonferroni(pvalues),
        "holm": holm(pvalues),
        "benjamini-hochberg": benjamini_hochberg(pvalues),
    }

    alpha = args.alpha
    print(f"comparisons: {len(pvalues)}")
    print(f"unadjusted p < {alpha}: {sum(p < alpha for p in pvalues)}")
    for name, adjusted in corrected.items():
        print(f"{name} adjusted p < {alpha}: {sum(a < alpha for a in adjusted)}")

    print(f"\nsmallest {args.top} p-values:")
    print(f"{'p':>8} {'bonf':>8} {'holm':>8} {'bh':>8}  comparison")
    for i, (p, label) in enumerate(rows[: args.top]):
        print(f"{p:8.4f} {corrected['bonferroni'][i]:8.4f} {corrected['holm'][i]:8.4f} "
              f"{corrected['benjamini-hochberg'][i]:8.4f}  {label}")


if __name__ == "__main__":
    main()
