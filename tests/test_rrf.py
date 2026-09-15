"""Tests for Reciprocal Rank Fusion.

The scoring arithmetic is worked out by hand in the docstrings so the expected
ordering does not depend on re-running the function being tested.
"""
from __future__ import annotations

import pytest

from cvescope.retrievers import RRFRetriever, reciprocal_rank_fusion

K = 60


class FakeRetriever:
    """Returns a fixed ranked list per query, so fusion can be tested in isolation."""

    def __init__(self, results, name="fake"):
        self.results = results
        self.name = name
        self.calls = []

    def retrieve(self, query_ids, query_texts, n):
        self.calls.append((list(query_ids), n))
        return [list(r)[:n] for r in self.results]


class TestReciprocalRankFusion:
    def test_hand_worked_example(self):
        """A = [x, y, z], B = [y, x, w], k = 60.

        x: 1/61 + 1/62 = 0.0163934 + 0.0161290 = 0.0325224
        y: 1/61 + 1/62 = 0.0325224          (tie with x -> id order: x, y)
        z: 1/63       = 0.0158730
        w: 1/63       = 0.0158730           (tie -> id order: w, z)
        """
        fused = reciprocal_rank_fusion([["x", "y", "z"], ["y", "x", "w"]], K)
        assert fused == ["x", "y", "w", "z"]

    def test_agreement_reinforces_a_document(self):
        """d ranked 1st by both scores 2/61; e ranked 2nd by both scores 2/62."""
        assert reciprocal_rank_fusion([["d", "e"], ["d", "e"]], K) == ["d", "e"]

    def test_a_document_in_one_list_only_still_scores(self):
        """`only` is absent from list B, contributing nothing from it.

        top: 1/61 + 1/62 = 0.0325224 ; only: 1/62 = 0.0161290 -> top first.
        """
        fused = reciprocal_rank_fusion([["top", "only"], ["top"]], K)
        assert fused == ["top", "only"]

    def test_consensus_beats_a_single_first_place(self):
        """b is 2nd in both (2/62 = 0.032258); a is 1st in one only (1/61 = 0.016393)."""
        fused = reciprocal_rank_fusion([["a", "b"], ["c", "b"]], K)
        assert fused[0] == "b"

    def test_ties_break_by_document_id_ascending(self):
        """Symmetric input: both documents score identically, so id decides."""
        assert reciprocal_rank_fusion([["b", "a"], ["a", "b"]], K) == ["a", "b"]

    def test_single_list_preserves_its_order(self):
        assert reciprocal_rank_fusion([["c", "a", "b"]], K) == ["c", "a", "b"]

    def test_empty_inputs(self):
        assert reciprocal_rank_fusion([], K) == []
        assert reciprocal_rank_fusion([[]], K) == []
        assert reciprocal_rank_fusion([[], []], K) == []

    def test_k_damps_the_advantage_of_top_ranks(self):
        """Larger k flattens the curve, so rank gaps matter less.

        k=1:  1/2 - 1/3   = 0.16667
        k=60: 1/61 - 1/62 = 0.00026
        """
        small = 1 / (1 + 1) - 1 / (1 + 2)
        large = 1 / (60 + 1) - 1 / (60 + 2)
        assert small > large

    def test_two_second_places_beat_one_first_place_at_small_k(self):
        """k = 1. a is 1st in one list only; b is 2nd in both.

        a = 1/(1+1)             = 0.5000
        b = 1/(1+2) + 1/(1+2)   = 0.6667  -> b wins
        """
        assert reciprocal_rank_fusion([["a", "b"], ["c", "b"]], 1)[0] == "b"

    def test_unanimous_first_place_wins_at_any_k(self):
        for k in (1, 60, 1000):
            assert reciprocal_rank_fusion([["a", "b"], ["a", "b"]], k)[0] == "a"

    def test_output_is_deterministic(self):
        lists = [["p", "q", "r"], ["r", "q", "s"]]
        assert reciprocal_rank_fusion(lists, K) == reciprocal_rank_fusion(lists, K)


class TestRRFRetriever:
    def test_fuses_its_components(self):
        a = FakeRetriever([["x", "y", "z"]], name="a")
        b = FakeRetriever([["y", "x", "w"]], name="b")
        rrf = RRFRetriever([a, b], k_rrf=K)

        assert rrf.retrieve(["q1"], ["text"], 4) == [["x", "y", "w", "z"]]

    def test_truncates_to_n(self):
        a = FakeRetriever([["x", "y", "z"]])
        b = FakeRetriever([["y", "x", "w"]])
        assert rrf_len(RRFRetriever([a, b], k_rrf=K), 2) == 2

    def test_calls_each_component_with_the_same_queries(self):
        a = FakeRetriever([["x"], ["y"]], name="a")
        b = FakeRetriever([["y"], ["x"]], name="b")
        RRFRetriever([a, b], k_rrf=K).retrieve(["q1", "q2"], ["t1", "t2"], 5)

        assert a.calls == b.calls == [(["q1", "q2"], 5)]

    def test_handles_multiple_queries_independently(self):
        a = FakeRetriever([["x", "y"], ["p", "q"]])
        b = FakeRetriever([["x", "y"], ["q", "p"]])
        out = RRFRetriever([a, b], k_rrf=K).retrieve(["q1", "q2"], ["t1", "t2"], 2)

        assert out[0] == ["x", "y"]
        assert out[1] == ["p", "q"]  # tie on q2, resolved by id

    def test_self_exclusion_is_inherited_from_components(self):
        """RRF never sees the query id because its components already dropped it."""
        a = FakeRetriever([["other1", "other2"]])
        b = FakeRetriever([["other2", "other1"]])
        fused = RRFRetriever([a, b], k_rrf=K).retrieve(["CVE-QUERY"], ["t"], 5)
        assert "CVE-QUERY" not in fused[0]

    def test_default_name(self):
        assert RRFRetriever([], k_rrf=K).name == "rrf"


def rrf_len(retriever, n):
    return len(retriever.retrieve(["q1"], ["text"], n)[0])
