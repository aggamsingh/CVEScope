"""Tests for the paired bootstrap.

Cases are chosen so the correct answer is obvious without re-implementing the
bootstrap: constant differences give zero-width intervals, identical inputs give
a delta of exactly zero.
"""
from __future__ import annotations

import pytest

from cvescope.significance import compare_retrievers, draw_indices, paired_bootstrap

N_BOOT = 2000
CI = 0.95
SEED = 42


class TestObviousCases:
    def test_constant_margin_gives_a_zero_width_interval(self):
        """A beats B by exactly 0.5 on every query.

        Every bootstrap resample, whatever queries it draws, sees the same margin,
        so the interval collapses to [0.5, 0.5] and the result is distinguishable.
        """
        a = [0.5] * 50
        b = [0.0] * 50
        r = paired_bootstrap(a, b, N_BOOT, CI, SEED)

        assert r["delta"] == pytest.approx(0.5)
        assert r["ci_low"] == pytest.approx(0.5)
        assert r["ci_high"] == pytest.approx(0.5)
        assert r["distinguishable"] is True
        assert r["p_value"] < 0.05

    def test_interval_excludes_zero_on_a_lopsided_but_noisy_comparison(self):
        """36 of 40 queries favour A, 4 favour B: delta = 0.9 - 0.1 = 0.8.

        The sample must be large enough that no plausible resample reverses the
        sign. With only a handful of queries a bootstrap draw can pick the losing
        query repeatedly and the interval legitimately spans zero -- which is the
        method behaving correctly, not a defect.
        """
        a = [1.0] * 36 + [0.0] * 4
        b = [0.0] * 36 + [1.0] * 4
        r = paired_bootstrap(a, b, N_BOOT, CI, SEED)

        assert r["delta"] == pytest.approx(0.8)
        assert r["ci_low"] > 0
        assert r["distinguishable"] is True

    def test_a_tiny_sample_cannot_resolve_even_a_lopsided_difference(self):
        """The same 90/10 split with 5 queries instead of 40 stays unresolved.

        This is the property that matters for reading the real report: an
        interval straddling zero can mean "no effect" or "not enough queries".
        """
        r = paired_bootstrap([1.0] * 4 + [0.0], [0.0] * 4 + [1.0], N_BOOT, CI, SEED)
        assert r["delta"] == pytest.approx(0.6)
        assert r["ci_low"] < 0 < r["ci_high"]
        assert r["distinguishable"] is False

    def test_direction_is_reported_by_sign(self):
        r = paired_bootstrap([0.0] * 20, [0.5] * 20, N_BOOT, CI, SEED)
        assert r["delta"] == pytest.approx(-0.5)
        assert r["ci_high"] < 0


class TestDegenerateCases:
    def test_identical_inputs_give_a_ci_containing_zero(self):
        """The required degenerate case: no difference must not look like one."""
        scores = [0.3, 0.5, 0.7, 0.1, 0.9]
        r = paired_bootstrap(scores, scores, N_BOOT, CI, SEED)

        assert r["delta"] == 0.0
        assert r["ci_low"] <= 0.0 <= r["ci_high"]
        assert r["distinguishable"] is False
        assert r["p_value"] == pytest.approx(1.0)

    def test_pure_noise_is_not_distinguishable(self):
        a = [0.0, 1.0, 0.0, 1.0, 0.0, 1.0]
        b = [1.0, 0.0, 1.0, 0.0, 1.0, 0.0]
        r = paired_bootstrap(a, b, N_BOOT, CI, SEED)
        assert r["delta"] == pytest.approx(0.0)
        assert r["ci_low"] <= 0.0 <= r["ci_high"]
        assert r["distinguishable"] is False

    def test_empty_input_reports_no_queries(self):
        assert paired_bootstrap([], [], N_BOOT, CI, SEED) == {"n_queries": 0}

    def test_misaligned_vectors_are_an_error(self):
        """Unequal lengths mean the pairing is wrong; fail loudly."""
        with pytest.raises(ValueError):
            paired_bootstrap([0.1, 0.2], [0.1], N_BOOT, CI, SEED)

    def test_single_query(self):
        r = paired_bootstrap([1.0], [0.0], N_BOOT, CI, SEED)
        assert r["n_queries"] == 1
        assert r["delta"] == pytest.approx(1.0)


class TestPairing:
    def test_pairing_removes_shared_query_difficulty_variance(self):
        """Scores vary hugely across queries but differ by a constant 0.05.

        Because resampling is paired, that shared variance cancels and the
        interval is essentially zero-width. An unpaired test would see two
        high-variance samples and produce a wide, inconclusive interval.
        """
        a = [0.1, 0.5, 0.9, 0.3, 0.7, 0.2, 0.8]
        b = [x - 0.05 for x in a]
        r = paired_bootstrap(a, b, N_BOOT, CI, SEED)

        assert r["delta"] == pytest.approx(0.05)
        assert r["ci_high"] - r["ci_low"] < 1e-9
        assert r["distinguishable"] is True


class TestPValue:
    def test_p_value_is_never_exactly_zero(self):
        """The +1 correction floors p at 1/(n_bootstrap+1) rather than claiming 0."""
        r = paired_bootstrap([1.0] * 40, [0.0] * 40, N_BOOT, CI, SEED)
        assert r["p_value"] > 0
        assert r["p_value"] == pytest.approx(1.0 / (N_BOOT + 1))

    def test_p_value_is_bounded_by_one(self):
        scores = [0.4, 0.6]
        assert paired_bootstrap(scores, scores, N_BOOT, CI, SEED)["p_value"] <= 1.0

    def test_verdict_requires_both_ci_and_p_to_agree(self):
        """distinguishable must never contradict the p-value it is printed beside."""
        for a, b in (([0.5] * 30, [0.0] * 30), ([0.3, 0.7], [0.3, 0.7])):
            r = paired_bootstrap(a, b, N_BOOT, CI, SEED)
            ci_excludes_zero = r["ci_low"] > 0 or r["ci_high"] < 0
            p_clears_alpha = r["p_value"] < (1 - CI)
            assert r["distinguishable"] == (ci_excludes_zero and p_clears_alpha)


class TestReproducibility:
    def test_same_seed_gives_identical_results(self):
        a = [0.1, 0.9, 0.4, 0.6, 0.2]
        b = [0.2, 0.7, 0.5, 0.3, 0.4]
        assert paired_bootstrap(a, b, N_BOOT, CI, SEED) == paired_bootstrap(
            a, b, N_BOOT, CI, SEED
        )

    def test_indices_are_reproducible_and_correctly_shaped(self):
        first = draw_indices(10, 100, SEED)
        assert first.shape == (100, 10)
        assert first.min() >= 0 and first.max() < 10
        assert (first == draw_indices(10, 100, SEED)).all()

    def test_different_seed_changes_the_resamples(self):
        assert not (draw_indices(10, 100, SEED) == draw_indices(10, 100, SEED + 1)).all()


class TestCiLevel:
    def test_wider_confidence_level_gives_a_wider_interval(self):
        a = [0.1, 0.9, 0.4, 0.6, 0.2, 0.8, 0.3]
        b = [0.2, 0.7, 0.5, 0.3, 0.4, 0.5, 0.6]
        narrow = paired_bootstrap(a, b, N_BOOT, 0.80, SEED)
        wide = paired_bootstrap(a, b, N_BOOT, 0.99, SEED)
        assert (wide["ci_high"] - wide["ci_low"]) > (narrow["ci_high"] - narrow["ci_low"])


class TestCompareRetrievers:
    def test_every_shared_metric_is_compared(self):
        a = {"precision@1": [1.0, 0.0, 1.0], "mrr@1": [1.0, 0.0, 1.0]}
        b = {"precision@1": [0.0, 0.0, 0.0], "mrr@1": [0.0, 0.0, 0.0]}
        out = compare_retrievers(a, b, N_BOOT, CI, SEED)
        assert set(out) == {"precision@1", "mrr@1"}
        assert out["precision@1"]["delta"] == pytest.approx(2 / 3)

    def test_metrics_share_one_set_of_resamples(self):
        """Two metrics with identical values must get identical intervals.

        That only holds if the same bootstrap indices are used for both, which is
        what keeps comparisons within a slice mutually coherent.
        """
        values_a = [1.0, 0.0, 1.0, 1.0, 0.0]
        values_b = [0.0, 1.0, 1.0, 0.0, 0.0]
        a = {"precision@1": values_a, "recall@1": list(values_a)}
        b = {"precision@1": values_b, "recall@1": list(values_b)}
        out = compare_retrievers(a, b, N_BOOT, CI, SEED)
        assert out["precision@1"] == out["recall@1"]

    def test_empty_inputs(self):
        assert compare_retrievers({}, {}, N_BOOT, CI, SEED) == {}
        assert compare_retrievers({"precision@1": []}, {"precision@1": []},
                                  N_BOOT, CI, SEED) == {}
