"""Tests for query-set construction.

Not required by the brief, but the reproducibility claim in the README rests on
this module, so it is worth pinning down.
"""
from __future__ import annotations

import pandas as pd

from cvescope.sampling import allocate_quotas, stratified_query_sample


def corpus() -> pd.DataFrame:
    """60 records: CWE-79 x30, CWE-89 x20, CWE-22 x9, CWE-99 x1 (a singleton)."""
    rows = []
    for cwe, count in (("CWE-79", 30), ("CWE-89", 20), ("CWE-22", 9), ("CWE-99", 1)):
        for i in range(count):
            rows.append({
                "cve_id": f"CVE-2026-{cwe[4:]}{i:03d}",
                "description": f"a {cwe} style weakness number {i}",
                "cwe_ids": [cwe],
                "primary_cwe": cwe,
                "cvss_v31_score": 7.5,
                "cvss_v31_severity": "HIGH",
                "published_date": "2026-01-01T00:00:00.000",
            })
    return pd.DataFrame(rows).reset_index(drop=True)


class TestAllocateQuotas:
    def test_quotas_sum_to_the_sample_size(self):
        quotas = allocate_quotas({"a": 100, "b": 50, "c": 3, "d": 1}, 20)
        assert sum(quotas.values()) == 20

    def test_allocation_is_proportional(self):
        # a is 2/3 of 150, b is 1/3 -> 20 seats split 13/7 after remainders
        quotas = allocate_quotas({"a": 100, "b": 50}, 20)
        assert quotas == {"a": 13, "b": 7}

    def test_no_class_exceeds_its_size(self):
        quotas = allocate_quotas({"a": 2, "b": 2}, 10)
        assert quotas == {"a": 2, "b": 2}

    def test_cannot_sample_more_than_the_corpus(self):
        quotas = allocate_quotas({"a": 3}, 99)
        assert sum(quotas.values()) == 3

    def test_zero_sample_size(self):
        assert allocate_quotas({"a": 10}, 0) == {}

    def test_is_deterministic(self):
        sizes = {"a": 7, "b": 7, "c": 7, "d": 7, "e": 7}
        assert allocate_quotas(sizes, 11) == allocate_quotas(sizes, 11)


class TestStratifiedQuerySample:
    def test_selects_the_requested_number(self):
        queries, stats = stratified_query_sample(corpus(), 20, min_cwe_support=2, seed=42)
        assert len(queries) == 20
        assert stats["selected"] == 20

    def test_singleton_cwes_are_excluded(self):
        """CWE-99 has one record, so its only relevant target is the query itself."""
        queries, stats = stratified_query_sample(corpus(), 20, min_cwe_support=2, seed=42)
        assert "CWE-99" not in set(queries["primary_cwe"])
        assert stats["excluded_cwes_below_support"] == 1
        assert stats["excluded_records_below_support"] == 1
        assert stats["eligible_cwes"] == 3

    def test_strata_follow_corpus_proportions(self):
        queries, _ = stratified_query_sample(corpus(), 20, min_cwe_support=2, seed=42)
        counts = queries["primary_cwe"].value_counts()
        # 30/20/9 of 59 eligible records, scaled to 20 seats
        assert counts["CWE-79"] > counts["CWE-89"] > counts["CWE-22"]

    def test_same_seed_gives_the_same_queries(self):
        a, _ = stratified_query_sample(corpus(), 20, min_cwe_support=2, seed=42)
        b, _ = stratified_query_sample(corpus(), 20, min_cwe_support=2, seed=42)
        assert a["cve_id"].tolist() == b["cve_id"].tolist()

    def test_different_seed_gives_different_queries(self):
        a, _ = stratified_query_sample(corpus(), 20, min_cwe_support=2, seed=42)
        b, _ = stratified_query_sample(corpus(), 20, min_cwe_support=2, seed=7)
        assert a["cve_id"].tolist() != b["cve_id"].tolist()

    def test_no_duplicate_queries(self):
        queries, _ = stratified_query_sample(corpus(), 40, min_cwe_support=2, seed=42)
        assert queries["cve_id"].is_unique

    def test_higher_support_threshold_excludes_more(self):
        _, stats = stratified_query_sample(corpus(), 10, min_cwe_support=10, seed=42)
        assert stats["eligible_cwes"] == 2  # only CWE-79 and CWE-89 have >= 10
