"""Metric tests.

Every expected value here is computed by hand in the docstring or comment, not
by re-implementing the function under test.
"""
from __future__ import annotations

from statistics import mean

import pytest

from cvescope.metrics import (
    evaluate_run,
    per_query_scores,
    precision_at_k,
    recall_at_k,
    reciprocal_rank,
)

# Relevant results sit at ranks 2 and 5 (0-indexed positions 1 and 4).
RANKED = [False, True, False, False, True]


class TestPrecisionAtK:
    def test_no_relevant_at_rank_1(self):
        # top 1 is [False] -> 0/1
        assert precision_at_k(RANKED, 1) == 0.0

    def test_one_relevant_in_top_2(self):
        # top 2 is [False, True] -> 1/2
        assert precision_at_k(RANKED, 2) == 0.5

    def test_two_relevant_in_top_5(self):
        # top 5 has 2 relevant -> 2/5
        assert precision_at_k(RANKED, 5) == 0.4

    def test_all_relevant(self):
        assert precision_at_k([True, True, True], 3) == 1.0

    def test_denominator_is_k_not_list_length(self):
        """A short result list is penalised for the slots it failed to fill.

        Two results, both relevant, but k=10: the score is 2/10, not 2/2.
        """
        assert precision_at_k([True, True], 10) == 0.2

    def test_k_must_be_positive(self):
        with pytest.raises(ValueError):
            precision_at_k(RANKED, 0)


class TestRecallAtK:
    def test_one_of_four_relevant_found(self):
        # top 2 contains 1 relevant; 4 exist in the corpus -> 1/4
        assert recall_at_k(RANKED, 2, total_relevant=4) == 0.25

    def test_two_of_ten_relevant_found(self):
        # top 5 contains 2 relevant; 10 exist -> 2/10
        assert recall_at_k(RANKED, 5, total_relevant=10) == 0.2

    def test_all_relevant_found(self):
        assert recall_at_k([True, True], 2, total_relevant=2) == 1.0

    def test_no_relevant_documents_exist(self):
        """Guards against divide-by-zero on a query with nothing to find."""
        assert recall_at_k(RANKED, 5, total_relevant=0) == 0.0

    def test_k_must_be_positive(self):
        with pytest.raises(ValueError):
            recall_at_k(RANKED, -1, total_relevant=5)


class TestReciprocalRank:
    def test_first_relevant_at_rank_2(self):
        assert reciprocal_rank(RANKED) == 0.5

    def test_first_relevant_at_rank_1(self):
        assert reciprocal_rank([True, False, False]) == 1.0

    def test_first_relevant_at_rank_4(self):
        assert reciprocal_rank([False, False, False, True]) == 0.25

    def test_nothing_relevant(self):
        assert reciprocal_rank([False, False]) == 0.0

    def test_cutoff_excludes_later_hit(self):
        """The only relevant result is at rank 2, so MRR@1 must be 0."""
        assert reciprocal_rank(RANKED, k=1) == 0.0
        assert reciprocal_rank(RANKED, k=2) == 0.5

    def test_empty_list(self):
        assert reciprocal_rank([]) == 0.0


class TestEvaluateRun:
    def test_macro_average_over_two_queries(self):
        """Query A: relevant at rank 1. Query B: relevant at rank 3.

        P@1  -> (1/1 + 0/1) / 2               = 0.5
        P@3  -> (1/3 + 1/3) / 2               = 1/3
        R@3  -> (1/2 + 1/4) / 2               = 0.375
        MRR@3-> (1/1 + 1/3) / 2               = 2/3
        """
        vectors = [
            [True, False, False],
            [False, False, True],
        ]
        totals = [2, 4]
        out = evaluate_run(vectors, totals, k_values=[1, 3])

        assert out["n_queries"] == 2
        assert out["precision@1"] == pytest.approx(0.5)
        assert out["precision@3"] == pytest.approx(1 / 3)
        assert out["recall@3"] == pytest.approx(0.375)
        assert out["mrr@3"] == pytest.approx(2 / 3)

    def test_mrr_at_1_ignores_later_hits(self):
        out = evaluate_run([[False, True]], [1], k_values=[1])
        assert out["mrr@1"] == 0.0

    def test_empty_slice_reports_zero_queries_not_zero_score(self):
        """An empty slice must be distinguishable from a slice that scored 0."""
        out = evaluate_run([], [], k_values=[1, 5])
        assert out == {"n_queries": 0}
        assert "precision@1" not in out

    def test_length_mismatch_is_an_error(self):
        with pytest.raises(ValueError):
            evaluate_run([[True]], [1, 2], k_values=[1])


class TestPerQueryScores:
    """The per-query refactor must not move any macro value."""

    VECTORS = [
        [True, False, False, True, False],
        [False, False, True, False, False],
        [False, False, False, False, False],
        [True, True, False, False, False],
    ]
    TOTALS = [3, 5, 2, 9]
    K_VALUES = [1, 5]

    def test_one_score_per_query_per_metric(self):
        scores = per_query_scores(self.VECTORS, self.TOTALS, self.K_VALUES)
        assert set(scores) == {
            "precision@1", "recall@1", "mrr@1", "precision@5", "recall@5", "mrr@5",
        }
        for values in scores.values():
            assert len(values) == len(self.VECTORS)

    def test_macro_is_exactly_the_mean_of_the_per_query_scores(self):
        macro = evaluate_run(self.VECTORS, self.TOTALS, self.K_VALUES)
        scores = per_query_scores(self.VECTORS, self.TOTALS, self.K_VALUES)
        for metric, values in scores.items():
            assert macro[metric] == pytest.approx(sum(values) / len(values))

    def test_macro_matches_direct_aggregation(self):
        """Equivalence assertion: the refactor must reproduce the original formula.

        The original implementation aggregated internally as
        `mean(precision_at_k(r, k) for r in vectors)`. Recomputing that here from
        the primitives and comparing pins the refactor against a drift.
        """
        macro = evaluate_run(self.VECTORS, self.TOTALS, self.K_VALUES)
        for k in self.K_VALUES:
            expected_p = mean(precision_at_k(r, k) for r in self.VECTORS)
            expected_r = mean(
                recall_at_k(r, k, n) for r, n in zip(self.VECTORS, self.TOTALS)
            )
            expected_m = mean(reciprocal_rank(r, k) for r in self.VECTORS)
            assert macro[f"precision@{k}"] == expected_p
            assert macro[f"recall@{k}"] == expected_r
            assert macro[f"mrr@{k}"] == expected_m

    def test_order_is_preserved_so_retrievers_can_be_paired(self):
        """Query order must survive, or the paired bootstrap pairs wrong queries."""
        scores = per_query_scores(self.VECTORS, self.TOTALS, self.K_VALUES)
        # query 0 has a hit at rank 1, query 1 does not
        assert scores["precision@1"][0] == 1.0
        assert scores["precision@1"][1] == 0.0
        assert scores["precision@1"][2] == 0.0
        assert scores["precision@1"][3] == 1.0

    def test_hand_computed_per_query_values(self):
        """Query 1 has its only hit at rank 3, of 5 relevant in the corpus.

        P@5 = 1/5, R@5 = 1/5, MRR@5 = 1/3
        """
        scores = per_query_scores(self.VECTORS, self.TOTALS, [5])
        assert scores["precision@5"][1] == pytest.approx(0.2)
        assert scores["recall@5"][1] == pytest.approx(0.2)
        assert scores["mrr@5"][1] == pytest.approx(1 / 3)

    def test_empty_input(self):
        assert per_query_scores([], [], [1, 5]) == {
            "precision@1": [], "recall@1": [], "mrr@1": [],
            "precision@5": [], "recall@5": [], "mrr@5": [],
        }

    def test_length_mismatch_is_an_error(self):
        with pytest.raises(ValueError):
            per_query_scores([[True]], [1, 2], [1])
