"""Flatten raw NVD API 2.0 records into tabular rows.

Kept free of I/O so the parsing rules are unit-testable against small fixtures.
"""
from __future__ import annotations

from collections import Counter
from typing import Any, Iterable

CWE_PREFIXES = ("CWE-", "NVD-CWE")

COLUMNS = [
    "cve_id",
    "description",
    "cwe_ids",
    "primary_cwe",
    "cvss_v31_score",
    "cvss_v31_severity",
    "published_date",
]


def english_description(cve: dict[str, Any]) -> str | None:
    """First English description, if any."""
    for entry in cve.get("descriptions") or []:
        if entry.get("lang") == "en" and entry.get("value", "").strip():
            return entry["value"].strip()
    return None


def extract_cwes(cve: dict[str, Any]) -> tuple[list[str], str | None]:
    """All CWE identifiers plus the primary one.

    NVD tags each weakness entry with type "Primary" or "Secondary". We take the
    first value on a Primary entry; if no entry is marked Primary we fall back to
    the first value seen, so ordering of the source document decides. That keeps
    the rule deterministic across reruns.
    """
    all_cwes: list[str] = []
    primary: str | None = None
    for weakness in cve.get("weaknesses") or []:
        for desc in weakness.get("description") or []:
            if desc.get("lang") != "en":
                continue
            value = (desc.get("value") or "").strip()
            if not value.startswith(CWE_PREFIXES):
                continue
            if value not in all_cwes:
                all_cwes.append(value)
            if primary is None and weakness.get("type") == "Primary":
                primary = value
    if primary is None and all_cwes:
        primary = all_cwes[0]
    return all_cwes, primary


def extract_cvss_v31(cve: dict[str, Any]) -> tuple[float | None, str | None]:
    """CVSS v3.1 base score and severity, preferring the Primary scorer (NVD)."""
    metrics = (cve.get("metrics") or {}).get("cvssMetricV31") or []
    if not metrics:
        return None, None
    chosen = next((m for m in metrics if m.get("type") == "Primary"), metrics[0])
    data = chosen.get("cvssData") or {}
    score = data.get("baseScore")
    severity = data.get("baseSeverity")
    return (float(score) if score is not None else None), severity


def flatten_record(vulnerability: dict[str, Any]) -> dict[str, Any]:
    """One `vulnerabilities[]` element -> one row. No filtering happens here."""
    cve = vulnerability.get("cve", vulnerability)
    cwe_ids, primary_cwe = extract_cwes(cve)
    score, severity = extract_cvss_v31(cve)
    return {
        "cve_id": cve.get("id"),
        "description": english_description(cve),
        "cwe_ids": cwe_ids,
        "primary_cwe": primary_cwe,
        "cvss_v31_score": score,
        "cvss_v31_severity": severity,
        "published_date": cve.get("published"),
        "vuln_status": cve.get("vulnStatus"),
    }


def drop_reason(row: dict[str, Any], drop_cwe_values: Iterable[str]) -> str | None:
    """Why this row is unusable for a CWE-labelled retrieval experiment, or None."""
    if row.get("vuln_status") == "Rejected":
        return "rejected_cve"
    if not row.get("cve_id"):
        return "missing_cve_id"
    if not row.get("description"):
        return "missing_english_description"
    primary = row.get("primary_cwe")
    if not primary:
        return "missing_primary_cwe"
    if primary in set(drop_cwe_values):
        return f"uninformative_cwe:{primary}"
    return None


def flatten_pages(
    pages: Iterable[dict[str, Any]], drop_cwe_values: Iterable[str]
) -> tuple[list[dict[str, Any]], Counter]:
    """Flatten many NVD pages into kept rows plus a counter of drop reasons."""
    drop_cwe_values = list(drop_cwe_values)
    kept: list[dict[str, Any]] = []
    seen: set[str] = set()
    drops: Counter = Counter()
    for page in pages:
        for vulnerability in page.get("vulnerabilities") or []:
            row = flatten_record(vulnerability)
            reason = drop_reason(row, drop_cwe_values)
            if reason:
                drops[reason] += 1
                continue
            if row["cve_id"] in seen:
                drops["duplicate_cve_id"] += 1
                continue
            seen.add(row["cve_id"])
            row.pop("vuln_status", None)
            kept.append(row)
    return kept, drops
