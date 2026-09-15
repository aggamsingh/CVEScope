"""NVD API 2.0 client: paginated fetch, polite rate limiting, retry/backoff,
and on-disk caching so a rerun never re-hits the network."""
from __future__ import annotations

import json
import logging
import os
import time
from pathlib import Path
from typing import Any, Iterator

import requests

log = logging.getLogger(__name__)

# Errors worth retrying: NVD returns 403 for rate-limit violations, not just 429.
RETRY_STATUS = {403, 408, 429, 500, 502, 503, 504}


def page_path(raw_dir: Path, start_index: int) -> Path:
    return raw_dir / f"page_{start_index:06d}.json"


def _probe_total_results(
    session: requests.Session, cfg: dict[str, Any], headers: dict[str, str]
) -> int:
    """Cheapest possible call (1 result) just to learn how many CVEs NVD holds."""
    resp = session.get(
        cfg["ingest"]["api_url"],
        params={"startIndex": 0, "resultsPerPage": 1},
        headers=headers,
        timeout=cfg["ingest"]["timeout_seconds"],
    )
    resp.raise_for_status()
    return int(resp.json()["totalResults"])


def resolve_start_index(
    session: requests.Session, cfg: dict[str, Any], headers: dict[str, str]
) -> int:
    """Decide where in NVD's result set to start, then pin it forever.

    NVD returns CVEs in ascending CVE-ID order, so startIndex=0 is 1999 and the
    tail is the newest. `start_index: recent` walks back from the end; the
    resolved value is written to data/raw/manifest.json and reused on every later
    run, so a growing NVD never shifts the corpus out from under the metrics.
    """
    raw_dir: Path = cfg["paths"]["raw_dir"]
    manifest = raw_dir / "manifest.json"
    if manifest.exists():
        pinned = json.loads(manifest.read_text(encoding="utf-8"))
        log.info("using pinned start_index=%d from %s", pinned["start_index"], manifest.name)
        return int(pinned["start_index"])

    ing = cfg["ingest"]
    setting = ing.get("start_index", 0)
    if isinstance(setting, int):
        start_index = setting
        total = None
    elif setting == "oldest":
        start_index, total = 0, None
    elif setting == "recent":
        total = _probe_total_results(session, cfg, headers)
        rpp = ing["results_per_page"]
        # align to a page boundary so cache filenames stay stable
        start_index = max(0, ((total - ing["target_records"]) // rpp) * rpp)
        log.info("totalResults=%d -> starting at %d for the newest records",
                 total, start_index)
    else:
        raise ValueError(f"ingest.start_index must be an int, 'oldest' or 'recent'; got {setting!r}")

    raw_dir.mkdir(parents=True, exist_ok=True)
    manifest.write_text(
        json.dumps({
            "start_index": start_index,
            "setting": setting,
            "total_results_at_probe": total,
            "target_records": ing["target_records"],
            "results_per_page": ing["results_per_page"],
        }, indent=2),
        encoding="utf-8",
    )
    return start_index


def _fetch_page(
    session: requests.Session,
    cfg: dict[str, Any],
    start_index: int,
    headers: dict[str, str],
) -> dict[str, Any]:
    """One page with exponential backoff. Raises after max_retries."""
    ing = cfg["ingest"]
    params = {
        "startIndex": start_index,
        "resultsPerPage": ing["results_per_page"],
    }
    last_error: Exception | None = None
    for attempt in range(ing["max_retries"]):
        try:
            resp = session.get(
                ing["api_url"],
                params=params,
                headers=headers,
                timeout=ing["timeout_seconds"],
            )
            if resp.status_code == 200:
                return resp.json()
            if resp.status_code not in RETRY_STATUS:
                resp.raise_for_status()
            last_error = RuntimeError(f"HTTP {resp.status_code}: {resp.text[:200]}")
        except (requests.RequestException, json.JSONDecodeError) as exc:
            last_error = exc
        wait = ing["backoff_base_seconds"] * (2**attempt)
        log.warning(
            "startIndex=%d attempt %d/%d failed (%s); sleeping %.1fs",
            start_index, attempt + 1, ing["max_retries"], last_error, wait,
        )
        time.sleep(wait)
    raise RuntimeError(f"giving up on startIndex={start_index}: {last_error}")


def iter_pages(cfg: dict[str, Any]) -> Iterator[dict[str, Any]]:
    """Yield raw NVD page payloads, fetching only what is not already cached."""
    ing = cfg["ingest"]
    raw_dir: Path = cfg["paths"]["raw_dir"]
    raw_dir.mkdir(parents=True, exist_ok=True)

    api_key = os.environ.get("NVD_API_KEY")
    headers = {"apiKey": api_key} if api_key else {}
    delay = ing["delay_seconds_with_key"] if api_key else ing["delay_seconds_no_key"]
    log.info("NVD API key %s; inter-request delay %.1fs",
             "present" if api_key else "absent (slower rate limit)", delay)

    session = requests.Session()
    fetched_any = False
    start_index = resolve_start_index(session, cfg, headers)
    stop_index = start_index + ing["target_records"]
    while start_index < stop_index:
        cache = page_path(raw_dir, start_index)
        if cache.exists():
            log.info("cache hit  startIndex=%d -> %s", start_index, cache.name)
            payload = json.loads(cache.read_text(encoding="utf-8"))
        else:
            if fetched_any:
                time.sleep(delay)  # polite: only between live requests
            log.info("fetching   startIndex=%d", start_index)
            payload = _fetch_page(session, cfg, start_index, headers)
            cache.write_text(json.dumps(payload), encoding="utf-8")
            fetched_any = True

        yield payload

        n = len(payload.get("vulnerabilities", []))
        if n == 0:
            log.info("empty page at startIndex=%d; stopping", start_index)
            break
        total = payload.get("totalResults", 0)
        start_index += ing["results_per_page"]
        if start_index >= total:
            log.info("reached end of NVD result set (totalResults=%d)", total)
            break
