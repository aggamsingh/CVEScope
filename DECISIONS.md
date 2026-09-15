# Decision log

Written as I built it, stage by stage: what I chose, what I rejected, and why.
Intended as interview prep — every entry is a question someone could ask.

---

## Stage 1 — Ingest + flatten

### Why cache raw API pages instead of just the parquet?
The parquet is derived data. If I change a parsing rule (say, how `primary_cwe` is
picked) I need to re-derive it without re-hitting NVD. So `data/raw/page_NNNNNN.json`
holds verbatim API payloads and `ingest.py` reads the cache when the file exists.
The cache key is `startIndex`, which is stable because NVD returns results in a
fixed order for an unfiltered query.

**Trade-off:** the cache is a point-in-time snapshot of NVD. It will drift from live
NVD over time. That is the right call here — a retrieval benchmark needs a frozen
corpus, otherwise metrics move for reasons that have nothing to do with the retriever.

### Rate limiting
NVD allows 5 requests / 30s without an API key and 50 / 30s with one. I sleep
between live requests (6.5s without a key, 0.8s with) and skip the sleep entirely on
cache hits. The key is read from `NVD_API_KEY` in the environment, never committed.

### Why retry on HTTP 403?
NVD returns **403**, not 429, when you exceed the rate limit. Retrying only on 429
would make the ingest fail exactly when it is being throttled. The retry set is
`{403, 408, 429, 500, 502, 503, 504}` with exponential backoff (4s, 8s, 16s...).

### How `primary_cwe` is chosen
NVD tags each weakness entry `type: "Primary"` or `"Secondary"`. Rule:
1. first English CWE value on a `Primary` entry;
2. if nothing is marked Primary, the first CWE value in document order.

Document order is deterministic for a cached payload, so two runs agree. A CVE can
carry several CWEs; `cwe_ids` keeps all of them, but the *evaluation* uses only
`primary_cwe` so that relevance is a single-label judgement (see Stage 3).

### Which records get dropped, and why it matters
| Reason | Rationale |
|---|---|
| `rejected_cve` | `vulnStatus == "Rejected"` — the description is a withdrawal notice, not a vulnerability. |
| `missing_english_description` | Nothing to embed. |
| `missing_primary_cwe` | No label, so relevance is undefined. |
| `uninformative_cwe:NVD-CWE-noinfo` | NVD's "we don't know" placeholder. |
| `uninformative_cwe:NVD-CWE-Other` | Catch-all bucket — two CVEs sharing it share nothing meaningful. |
| `duplicate_cve_id` | Defensive; page boundaries could overlap. |

Keeping `noinfo`/`Other` would *inflate* every retriever's scores, because the bucket
is large and any two members would count as a match. Dropping them makes the task
harder and the numbers honest. Counts are logged and written to
`data/corpus_stats.json` — they are part of the result, not a detail.

### Why CVSS v3.1 specifically
The corpus mixes v2, v3.0 and v3.1 scores. Mixing scales would make the severity
filter incoherent, so I take v3.1 only and leave the field null where absent (the
null count is reported). Where several v3.1 entries exist I prefer the one typed
`Primary`, which is NVD's own scoring rather than a vendor's (CNA) self-assessment.

### Why parsing is separated from I/O
`cvescope/flatten.py` has no network or disk access — it maps dicts to rows. That is
what makes the flattening logic unit-testable on small hand-written fixtures
(Stage 4) without mocking HTTP.

### The fetch window: why "newest 20k", not "first 20k"
**This was the one real surprise in Stage 1 and it is worth being able to tell the
story.**

My first ingest pulled `startIndex=0..20000`. NVD returns CVEs in ascending CVE-ID
order, so that is the oldest records — CVE-1999-0095 through roughly CVE-2005. The
result:

| | oldest 20k |
|---|---|
| records seen | 20,000 |
| dropped `NVD-CWE-Other` | 17,450 (87%) |
| dropped `NVD-CWE-noinfo` | 220 |
| dropped `rejected_cve` | 219 |
| **kept** | **2,111** |

NVD never back-filled fine-grained CWE labels onto pre-2006 CVEs; they sit in the
`NVD-CWE-Other` catch-all. 2,111 usable records cannot support a 500-query
evaluation — the query set would be 24% of the corpus, and the per-CWE strata would
be too thin to say anything about tail classes.

**Fix:** `ingest.start_index` in config, accepting `"recent"`, `"oldest"` or an exact
integer. `"recent"` makes one cheap probe request (`resultsPerPage=1`) to read
`totalResults`, then starts at `totalResults - target_records` aligned down to a page
boundary.

**Reproducibility problem this creates, and the fix:** NVD grows daily, so
`totalResults - 20000` points somewhere different every day, which would silently
change the corpus. So the resolved index is written once to
`data/raw/manifest.json` and every later run reads the pin instead of re-probing.
The corpus is frozen from the first run onward.

The oldest-20k artifacts are kept as `data/*_oldest_20k.*` rather than deleted — they
are the evidence for this decision.

**Interview framing:** the honest version of this is "I didn't check the corpus
before designing the experiment, the label distribution bit me, and the fix was a
config knob plus a pin for reproducibility." The drop counters are what made it
visible immediately — which is the argument for logging drops as a first-class
output instead of silently filtering.

### Resulting corpus (newest 20k, pinned at startIndex 370000)

| | |
|---|---|
| records seen | 20,000 |
| dropped `missing_primary_cwe` | 1,981 |
| dropped `rejected_cve` | 593 |
| dropped `NVD-CWE-noinfo` | 210 |
| dropped `NVD-CWE-Other` | 8 |
| **kept** | **17,208 (86%)** |
| distinct primary CWEs | 414 (306 with >=2 records; 108 singletons) |
| head-10 CWE share | 40.8% |
| published range | 2026-07-24 -> 2026-09-11 |
| missing CVSS v3.1 | 1,717 (10.0%) |

Note the inversion versus the oldest-20k run: `NVD-CWE-Other` collapses from 17,450
to 8, and the dominant drop reason becomes `missing_primary_cwe` (CVEs published but
not yet analysed by NVD). Different era, different failure mode.

**Two properties that shape the evaluation:**
1. **108 singleton CWEs** have exactly one record, so they can never yield a relevant
   target. `eval.min_cwe_support: 2` excludes them from the query set — otherwise
   those queries would score a guaranteed zero for every retriever and drag all
   three systems down equally while adding noise.
2. **The corpus spans ~7 weeks.** That is the cost of taking the newest records
   contiguously. It keeps CWE labelling conventions consistent, but it does mean the
   terminology diversity on offer is whatever 7 weeks of disclosures contain. An
   alternative would be date-windowed sampling across several years; NVD caps
   `pubStartDate`/`pubEndDate` ranges at 120 days, so that needs many more requests.
   Noted as a limitation rather than solved.
