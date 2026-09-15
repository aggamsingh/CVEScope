"""Tests for the NVD record flattening rules."""
from __future__ import annotations

from cvescope.flatten import (
    drop_reason,
    english_description,
    extract_cvss_v31,
    extract_cwes,
    flatten_pages,
    flatten_record,
)

DROP_VALUES = ["NVD-CWE-noinfo", "NVD-CWE-Other"]


def cve(**overrides):
    """A minimal well-formed CVE, overridable per test."""
    base = {
        "id": "CVE-2026-0001",
        "vulnStatus": "Analyzed",
        "published": "2026-01-01T00:00:00.000",
        "descriptions": [{"lang": "en", "value": "A stored XSS in the admin panel."}],
        "weaknesses": [{"type": "Primary", "description": [{"lang": "en", "value": "CWE-79"}]}],
        "metrics": {
            "cvssMetricV31": [
                {"type": "Primary", "cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}}
            ]
        },
    }
    base.update(overrides)
    return base


class TestEnglishDescription:
    def test_picks_english_over_other_languages(self):
        record = cve(descriptions=[
            {"lang": "es", "value": "Una vulnerabilidad"},
            {"lang": "en", "value": "A vulnerability"},
        ])
        assert english_description(record) == "A vulnerability"

    def test_returns_none_when_no_english(self):
        assert english_description(cve(descriptions=[{"lang": "ja", "value": "x"}])) is None

    def test_returns_none_when_descriptions_missing(self):
        assert english_description({"id": "CVE-2026-0002"}) is None

    def test_blank_english_value_is_not_a_description(self):
        assert english_description(cve(descriptions=[{"lang": "en", "value": "   "}])) is None

    def test_value_is_stripped(self):
        assert english_description(cve(descriptions=[{"lang": "en", "value": "  hi  "}])) == "hi"


class TestExtractCwes:
    def test_primary_wins_over_secondary_regardless_of_order(self):
        record = cve(weaknesses=[
            {"type": "Secondary", "description": [{"lang": "en", "value": "CWE-20"}]},
            {"type": "Primary", "description": [{"lang": "en", "value": "CWE-79"}]},
        ])
        all_cwes, primary = extract_cwes(record)
        assert primary == "CWE-79"
        assert all_cwes == ["CWE-20", "CWE-79"]

    def test_falls_back_to_document_order_when_nothing_is_primary(self):
        record = cve(weaknesses=[
            {"type": "Secondary", "description": [{"lang": "en", "value": "CWE-20"}]},
            {"type": "Secondary", "description": [{"lang": "en", "value": "CWE-79"}]},
        ])
        _, primary = extract_cwes(record)
        assert primary == "CWE-20"

    def test_non_cwe_values_are_ignored(self):
        record = cve(weaknesses=[
            {"type": "Primary", "description": [
                {"lang": "en", "value": "Insufficient information"},
                {"lang": "en", "value": "CWE-89"},
            ]},
        ])
        all_cwes, primary = extract_cwes(record)
        assert all_cwes == ["CWE-89"]
        assert primary == "CWE-89"

    def test_nvd_placeholder_values_are_kept_here_and_dropped_later(self):
        """Parsing keeps them; the drop rule removes them. Separation of concerns."""
        record = cve(weaknesses=[
            {"type": "Primary", "description": [{"lang": "en", "value": "NVD-CWE-noinfo"}]},
        ])
        _, primary = extract_cwes(record)
        assert primary == "NVD-CWE-noinfo"

    def test_duplicates_are_collapsed_preserving_order(self):
        record = cve(weaknesses=[
            {"type": "Secondary", "description": [{"lang": "en", "value": "CWE-79"}]},
            {"type": "Secondary", "description": [{"lang": "en", "value": "CWE-79"}]},
        ])
        all_cwes, _ = extract_cwes(record)
        assert all_cwes == ["CWE-79"]

    def test_non_english_weakness_entries_are_skipped(self):
        record = cve(weaknesses=[
            {"type": "Primary", "description": [{"lang": "fr", "value": "CWE-79"}]},
        ])
        assert extract_cwes(record) == ([], None)

    def test_no_weaknesses_at_all(self):
        assert extract_cwes(cve(weaknesses=[])) == ([], None)


class TestExtractCvss:
    def test_prefers_the_primary_scorer(self):
        record = cve(metrics={"cvssMetricV31": [
            {"type": "Secondary", "cvssData": {"baseScore": 5.0, "baseSeverity": "MEDIUM"}},
            {"type": "Primary", "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}},
        ]})
        assert extract_cvss_v31(record) == (9.8, "CRITICAL")

    def test_falls_back_to_first_entry_when_none_is_primary(self):
        record = cve(metrics={"cvssMetricV31": [
            {"type": "Secondary", "cvssData": {"baseScore": 5.0, "baseSeverity": "MEDIUM"}},
        ]})
        assert extract_cvss_v31(record) == (5.0, "MEDIUM")

    def test_missing_v31_returns_nulls(self):
        assert extract_cvss_v31(cve(metrics={})) == (None, None)

    def test_v2_only_is_not_used(self):
        """Mixing CVSS versions would make the severity filter incoherent."""
        record = cve(metrics={"cvssMetricV2": [
            {"type": "Primary", "cvssData": {"baseScore": 10.0}}
        ]})
        assert extract_cvss_v31(record) == (None, None)

    def test_score_is_coerced_to_float(self):
        record = cve(metrics={"cvssMetricV31": [
            {"type": "Primary", "cvssData": {"baseScore": 7, "baseSeverity": "HIGH"}}
        ]})
        score, _ = extract_cvss_v31(record)
        assert isinstance(score, float) and score == 7.0


class TestFlattenRecord:
    def test_full_row(self):
        row = flatten_record({"cve": cve()})
        assert row["cve_id"] == "CVE-2026-0001"
        assert row["description"] == "A stored XSS in the admin panel."
        assert row["cwe_ids"] == ["CWE-79"]
        assert row["primary_cwe"] == "CWE-79"
        assert row["cvss_v31_score"] == 7.5
        assert row["cvss_v31_severity"] == "HIGH"
        assert row["published_date"] == "2026-01-01T00:00:00.000"

    def test_accepts_a_bare_cve_without_the_wrapper(self):
        assert flatten_record(cve())["cve_id"] == "CVE-2026-0001"


class TestDropReason:
    def test_good_record_is_kept(self):
        assert drop_reason(flatten_record({"cve": cve()}), DROP_VALUES) is None

    def test_rejected_cve(self):
        row = flatten_record({"cve": cve(vulnStatus="Rejected")})
        assert drop_reason(row, DROP_VALUES) == "rejected_cve"

    def test_missing_english_description(self):
        row = flatten_record({"cve": cve(descriptions=[])})
        assert drop_reason(row, DROP_VALUES) == "missing_english_description"

    def test_missing_primary_cwe(self):
        row = flatten_record({"cve": cve(weaknesses=[])})
        assert drop_reason(row, DROP_VALUES) == "missing_primary_cwe"

    def test_uninformative_cwe_names_the_value(self):
        row = flatten_record({"cve": cve(weaknesses=[
            {"type": "Primary", "description": [{"lang": "en", "value": "NVD-CWE-Other"}]}
        ])})
        assert drop_reason(row, DROP_VALUES) == "uninformative_cwe:NVD-CWE-Other"

    def test_missing_cve_id(self):
        row = flatten_record({"cve": cve(id=None)})
        assert drop_reason(row, DROP_VALUES) == "missing_cve_id"

    def test_rejection_is_checked_before_label_quality(self):
        """A rejected CVE is reported as rejected, not as a labelling problem."""
        row = flatten_record({"cve": cve(vulnStatus="Rejected", weaknesses=[])})
        assert drop_reason(row, DROP_VALUES) == "rejected_cve"


class TestFlattenPages:
    def test_counts_kept_and_dropped(self):
        pages = [{"vulnerabilities": [
            {"cve": cve(id="CVE-2026-1000")},
            {"cve": cve(id="CVE-2026-1001", vulnStatus="Rejected")},
            {"cve": cve(id="CVE-2026-1002", weaknesses=[
                {"type": "Primary", "description": [{"lang": "en", "value": "NVD-CWE-noinfo"}]}
            ])},
        ]}]
        rows, drops = flatten_pages(pages, DROP_VALUES)
        assert [r["cve_id"] for r in rows] == ["CVE-2026-1000"]
        assert drops["rejected_cve"] == 1
        assert drops["uninformative_cwe:NVD-CWE-noinfo"] == 1

    def test_duplicate_ids_are_counted_once(self):
        pages = [{"vulnerabilities": [{"cve": cve()}, {"cve": cve()}]}]
        rows, drops = flatten_pages(pages, DROP_VALUES)
        assert len(rows) == 1
        assert drops["duplicate_cve_id"] == 1

    def test_deduplicates_across_pages(self):
        pages = [
            {"vulnerabilities": [{"cve": cve(id="CVE-2026-2000")}]},
            {"vulnerabilities": [{"cve": cve(id="CVE-2026-2000")}]},
        ]
        rows, drops = flatten_pages(pages, DROP_VALUES)
        assert len(rows) == 1
        assert drops["duplicate_cve_id"] == 1

    def test_internal_status_field_is_not_exported(self):
        rows, _ = flatten_pages([{"vulnerabilities": [{"cve": cve()}]}], DROP_VALUES)
        assert "vuln_status" not in rows[0]

    def test_empty_input(self):
        rows, drops = flatten_pages([], DROP_VALUES)
        assert rows == [] and not drops
