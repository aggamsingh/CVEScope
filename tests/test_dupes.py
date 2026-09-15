"""Tests for tokenisation and the near-duplicate detector."""
from __future__ import annotations

import pytest

from cvescope.dupes import is_near_duplicate, jaccard, token_set, tokenize


class TestTokenize:
    def test_lowercases_and_splits_on_punctuation(self):
        assert tokenize("Heap-based Buffer Overflow!") == ["heap", "based", "buffer", "overflow"]

    def test_keeps_digits_and_alphanumeric_runs(self):
        assert tokenize("CVE-2026-0001 v3.1") == ["cve", "2026", "0001", "v3", "1"]

    def test_preserves_repeats_and_order_for_bm25(self):
        """BM25 needs term frequency, so the list form must not deduplicate."""
        assert tokenize("overflow overflow buffer") == ["overflow", "overflow", "buffer"]

    def test_empty_string(self):
        assert tokenize("") == []

    def test_token_set_deduplicates(self):
        assert token_set("overflow overflow buffer") == frozenset({"overflow", "buffer"})


class TestJaccard:
    def test_identical_texts(self):
        assert jaccard(tokenize("heap overflow"), tokenize("heap overflow")) == 1.0

    def test_completely_disjoint(self):
        assert jaccard(tokenize("heap overflow"), tokenize("sql injection")) == 0.0

    def test_hand_computed_value(self):
        """{heap, overflow, in, parser} vs {heap, overflow, in, decoder}

        intersection = {heap, overflow, in} = 3
        union        = {heap, overflow, in, parser, decoder} = 5
        """
        a = tokenize("heap overflow in parser")
        b = tokenize("heap overflow in decoder")
        assert jaccard(a, b) == pytest.approx(3 / 5)

    def test_repeats_do_not_change_the_score(self):
        """Jaccard is a set measure; term frequency must not leak into it."""
        assert jaccard(tokenize("heap heap overflow"), tokenize("heap overflow")) == 1.0

    def test_both_empty_is_zero_not_one(self):
        """Two empty token sets are defined as dissimilar, not identical.

        Returning 1.0 would mark every empty-description pair a near-duplicate.
        """
        assert jaccard([], []) == 0.0

    def test_one_empty(self):
        assert jaccard(tokenize("heap overflow"), []) == 0.0

    def test_is_symmetric(self):
        a, b = tokenize("use after free in v8"), tokenize("use after free in views")
        assert jaccard(a, b) == jaccard(b, a)


class TestIsNearDuplicate:
    def test_templated_descriptions_are_caught(self):
        """The real case: vendor boilerplate differing by one component name."""
        a = tokenize("Use after free in Browser in Google Chrome prior to 152 allowed a remote "
                     "attacker who had compromised the renderer process to perform a sandbox escape")
        b = tokenize("Use after free in Views in Google Chrome prior to 152 allowed a remote "
                     "attacker who had compromised the renderer process to perform a sandbox escape")
        assert jaccard(a, b) > 0.8
        assert is_near_duplicate(a, b, threshold=0.8) is True

    def test_unrelated_descriptions_are_not_duplicates(self):
        a = tokenize("SQL injection in the login form allows authentication bypass")
        b = tokenize("Heap buffer overflow when decoding a malformed PNG image")
        assert is_near_duplicate(a, b, threshold=0.8) is False

    def test_threshold_is_strict_greater_than(self):
        """Config says 'Jaccard > 0.8', so exactly 0.8 is not a duplicate.

        {a,b,c,d} vs {a,b,c,d,e}: intersection 4, union 5 -> exactly 0.8.
        """
        a = tokenize("a b c d")
        b = tokenize("a b c d e")
        assert jaccard(a, b) == pytest.approx(0.8)
        assert is_near_duplicate(a, b, threshold=0.8) is False

    def test_identical_text_is_always_a_duplicate(self):
        a = tokenize("same text here")
        assert is_near_duplicate(a, a, threshold=0.8) is True

    def test_threshold_is_configurable(self):
        a = tokenize("heap overflow in parser")
        b = tokenize("heap overflow in decoder")  # Jaccard 0.6
        assert is_near_duplicate(a, b, threshold=0.5) is True
        assert is_near_duplicate(a, b, threshold=0.8) is False
