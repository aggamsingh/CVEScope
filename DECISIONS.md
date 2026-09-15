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

*The two tables in this section are ingest statistics recorded at the time the
decision was made, kept because they are the evidence for it. They are not metric
values and nothing reads them. Live corpus figures are regenerated into
`data/corpus_stats.json` and `results/results.md` on every run; the archived
oldest-20k run is in `data/corpus_stats_oldest_20k.json`.*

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

---

## Stage 2 — Index + search CLI

### Why cosine, and why normalise
`all-MiniLM-L6-v2` is trained with a cosine objective, so the collection is created
with `hnsw:space: cosine` and embeddings are L2-normalised at encode time
(`normalize_embeddings=True`). Chroma returns a *distance*; the CLI prints
`similarity = 1 - distance` because a similarity that rises with relevance is what a
reader expects from a "score" column.

### Metadata filters are pushed to Chroma, never applied afterwards
`build_where()` builds a Chroma `where` clause that is passed into `collection.query`:

```python
{"$and": [{"primary_cwe": {"$eq": "CWE-79"}},
          {"cvss_v31_severity": {"$in": ["HIGH", "CRITICAL"]}}]}
```

**Why this matters beyond tidiness:** if you fetch k results and *then* drop the ones
that fail the filter, you return fewer than k. Precision@k computed on a list that is
sometimes 10 long and sometimes 3 long is not Precision@k. Pushing the filter down
means Chroma searches until it has k *matching* neighbours. I verified the pushdown
on a 3-vector fixture before building the real index, and on the real index
`--cwe CWE-79 --min-severity HIGH` returns exactly 5 records, all CWE-79 and all
HIGH/CRITICAL.

### `--min-severity` is a ladder over the categorical field, not a score comparison
Severity is stored as the CVSS v3.1 label and `--min-severity HIGH` expands to
`$in ["HIGH", "CRITICAL"]`. The alternative — `cvss_v31_score >= 7.0` — would be
equivalent for records that have a score, but 10% of the corpus has no v3.1 vector at
all. Filtering on the label keeps the semantics explicit, and those records carry
`UNKNOWN` so they are filterable rather than invisible.

Chroma metadata cannot hold nulls, so: severity missing -> the string `UNKNOWN`;
score missing -> the key is omitted entirely, which makes any future range filter
exclude them. That is the right default, since an unknown score should not satisfy
"at least HIGH".

### Resumability
Indexing walks the corpus in batches of 256; each batch first asks Chroma which of
its ids already exist (`collection.get(ids=..., include=[])`) and encodes only the
remainder. Re-running a complete build reports `added 0, skipped 17208` and costs
about 10 seconds. Interrupting a build loses at most one batch.

**Why id-based rather than a checkpoint file:** the collection *is* the checkpoint.
A separate progress file could disagree with the actual collection contents after a
crash; asking the collection directly cannot.

### Build cost (useful to know if asked "how does this scale")
17,208 descriptions, MiniLM on CPU, batch 256: **7 min 11 s**, ~40 records/sec,
77 MB on disk. The embedding model is the bottleneck, not Chroma.

### An observation that foreshadows Stage 3
Searching "use after free in the browser rendering engine" returns three Chrome CVEs
whose descriptions are near-identical boilerplate ("Use after free in {Browser, V8,
Views} in Google Chrome prior to ..."). Retrieving those is trivially easy and they
would inflate the dense retriever's score without demonstrating any semantic ability.
This is precisely what the near-duplicate control in Stage 3 exists to measure.

---

## Stage 3 — Evaluation harness

No metric values appear in this file. All figures live in `results/results.md`,
regenerated from the data by `evaluate.py`.

### Query sampling: proportional allocation, largest remainder
"Stratified across CWE classes" can mean two very different things. Sampling
*uniformly* across classes would over-represent rare CWEs and make the head/tail
comparison circular. I used **proportional allocation**: each eligible CWE's quota is
`500 * n_c / N`, floored, with leftover seats handed out by largest fractional
remainder (ties broken by CWE name, so it is deterministic). The query set therefore
mirrors the corpus distribution, and the head/tail slice measures something real.

Classes below `min_cwe_support` (default 2) are excluded — a singleton CWE's only
member is the query itself, so no relevant document is reachable and every retriever
would score a forced zero.

### The query is excluded from its own results
A CVE is always its own nearest neighbour. Every retriever asks for `n + 1`
candidates and strips the query id, so Precision@1 measures retrieval rather than
the index's ability to find a document it was just given.

### Why a random baseline is not a strawman
CWE frequency is heavily skewed — the head-10 classes are a large share of the
corpus. Drawing uniformly at random therefore scores measurably above zero. Without
that floor printed next to the real systems there is no way to tell whether a given
Precision@10 reflects retrieval skill or just the shape of the label distribution.

### Recall@k has a low ceiling, by construction
`total_relevant` is the count of same-CWE records in the whole corpus, not in the
result list. For a CWE with hundreds of members, Recall@10 cannot exceed a few
percent. I kept the true denominator rather than the common `min(R, k)` fudge: the
ceiling is identical for all three retrievers, so comparisons stay valid, and the
honest number makes it obvious that this is a *ranking* experiment, not a
*coverage* one.

### Near-duplicate control
Vendors publish in templated batches — Chrome's "Use after free in {component} in
Google Chrome prior to X" is the clearest case. Retrieving those is trivial and says
nothing about semantic ability.

Control: a candidate whose Jaccard token overlap with the query exceeds the threshold
(config, default 0.8) is a near-duplicate. In the `duplicates_excluded` variant such
candidates are removed from the ranked list *and* from the recall denominator, so
precision and recall stay mutually consistent — removing a document from the
numerator's reach while leaving it in the denominator would understate recall.

**This control earned its place.** The two variants do not merely shift the numbers,
they change which retriever leads on the overall table. BM25 retrieves noticeably
more near-duplicates than the dense retriever, which flatters it when duplicates are
counted. Reporting only the duplicates-included view would have supported a
different conclusion than the data actually justifies. See `results/results.md`.

### The lexical-mismatch slice: I built the wrong one first
My first implementation defined relevance pair-wise: a retrieved CVE counted only if
it shared the query's CWE **and** its token overlap with the query fell in the bottom
tercile. On a smoke run both real retrievers scored ~zero while `random` scored above
them.

That is not a finding, it is a broken metric. The overlap distribution across
query/relevant-target pairs is compressed and low, so the bottom tercile cut sits
near the mass of the distribution. Any competent retriever ranks the lexically
similar matches first — correctly — and so fills its top 10 with pairs the definition
declares irrelevant. The measure punishes the behaviour it should reward, and an
indiscriminate retriever wins by accident.

**Fix:** a second, query-level slice, which is now the headline. Take the bottom
tercile of *queries* by mean overlap with their own relevant targets — the queries
whose same-CWE counterparts are worded least like them — and apply ordinary CWE
relevance. A lexical retriever has least to work with on exactly these queries, so
this isolates the terminology-gap effect without penalising correct ranking.

The pair-level version is still reported, labelled strict, with an explicit warning
that it does not rank the retrievers. It bounds how much of the overall result rests
on shared wording, which is worth knowing.

**Interview framing:** the general lesson is that a slice definition can encode an
assumption about what good behaviour looks like, and that assumption can be wrong.
The tell was `random` beating both real systems — a baseline that exists only to
establish a floor turned out to be the thing that caught the bug. That is the second
time in this project a diagnostic output (drop counters in Stage 1, the random
baseline here) caught a design error faster than the primary metric did.

### Ablation: severity metadata filtering
Compares dense retrieval with and without `cvss_v31_severity >= HIGH` pushed into
Chroma, over the subset of queries that are themselves at least HIGH.

Relevance is CWE equality, which severity does not determine, so the filter can only
shrink the reachable pool — it cannot add a relevant document. The report therefore
also prints the mean fraction of each query's relevant targets that survive the
filter, which is the ceiling the filtered retriever works against. Without that
number a reader could mistake a mechanical consequence of filtering for a retrieval
failure.

### Determinism
One seed in config drives query sampling and the random retriever. Sampling iterates
CWEs in sorted order so the sequence of RNG draws cannot depend on dict ordering.
Verified by running the harness twice and comparing `metrics.json` with
`generated_at` removed: byte-identical.

---

## Stage 4 — Tests, README, and a reproducibility bug

### The bug: Chroma's HNSW search is not reproducible across processes
The brief required that two runs on the same cache produce identical metrics. After
writing the README's reproducibility section I went to verify the claim rather than
assert it, and it failed.

**Diagnosis:**
1. First comparison of two full runs showed differences confined to the
   severity-filtered dense arm. Small differences, but real.
2. Querying the collection repeatedly *inside one process* gave identical results
   every time — so it was not a seeding problem in my code.
3. Querying from three *fresh interpreters* diverged: a small fraction of query
   result lists differed, in both the filtered and unfiltered paths.

HNSW is an approximate index. Its traversal is sensitive to process-level state, so a
handful of queries land on a slightly different neighbour set each run. That is
completely fine for interactive search and fatal for a benchmark.

Note the near-miss: two consecutive full runs *had* agreed, which would have let me
sign off on a reproducibility claim that was not true. The isolation probe over 200
queries in three processes is what settled it. Verifying across two runs was not
enough; the failure rate is low enough to hide.

### The fix: exact cosine in the evaluation, ANN in the CLI
`ExactDenseRetriever` reads the stored vectors out of Chroma once and ranks them by
exact cosine similarity (a single matmul over the corpus matrix), with ties broken by
CVE id ascending so the ordering is total and stable.

- `search.py` still uses `collection.query`, so the CLI keeps Chroma's ANN speed and
  its metadata-filter pushdown.
- `evaluate.py` uses exact search, so the experiment is reproducible.
- Metadata filtering in the evaluation still goes through Chroma, via
  `collection.get(where=...)`, which is a deterministic metadata scan rather than an
  ANN query. Filter semantics are therefore identical in both paths.

**This is arguably the better measurement anyway.** The hypothesis is about whether
dense embeddings capture CWE-level similarity better than lexical matching. Routing
that through an approximate index confounds the embedding model's quality with the
index's approximation error. Exact search measures the thing the question is about.
The honest framing is that ANN recall is a separate, legitimate question that this
experiment does not address.

Cost is negligible at this scale: 17k vectors x 384 dimensions is a matmul that
finishes faster than the BM25 baseline.

**Verification:** three fresh processes now produce byte-identical `metrics.json`
(with `generated_at` removed).

**Interview framing:** this is the strongest thing in the project to talk about. The
lesson is not "HNSW is nondeterministic" but "I claimed reproducibility, then tried
to break the claim, and it broke." Two runs agreeing was not evidence — the failure
rate was low enough that a two-run check passed by luck. And the fix improved the
experiment rather than just patching it.

### Tests
Four modules, covering what the brief asked for plus query sampling:

- `test_flatten.py` — CWE Primary/Secondary precedence, CVSS scorer precedence,
  v2-is-not-v3.1, every drop reason, deduplication within and across pages.
- `test_metrics.py` — hand-computed toy inputs with the arithmetic written out in the
  docstrings. Notably: Precision@k divides by k rather than by result-list length,
  MRR@1 ignores a hit at rank 2, and an empty slice reports `n_queries: 0` rather
  than a score of zero.
- `test_dupes.py` — includes the real templated-vendor-boilerplate case the detector
  exists to catch, and pins the threshold as strictly greater-than.
- `test_sampling.py` — proportional allocation, class-size caps, singleton exclusion,
  same-seed/different-seed behaviour.

### README scope
The README documents setup, how to rerun, and the evaluation design. It deliberately
contains no results, no metric values and no performance claims; its results section
is a pointer to `results/results.md`. That file and `results/metrics.json` are
generated by `evaluate.py` on every run, so the numbers cannot drift from the data.

---

## Stage 5 — Significance testing and rank fusion

Still no metric values in this file. Figures are in `results/results.md`.

### Why a paired bootstrap rather than a t-test
The quantity being tested is a difference in mean per-query metric scores. A paired
t-test would be the textbook move, and it assumes the per-query differences are
roughly normal. They are not:

- **Precision@1 is binary.** Its per-query difference takes exactly three values:
  -1, 0, +1. That is as far from normal as a variable gets.
- **Recall@k is extremely right-skewed.** The denominator is the size of the query's
  CWE class, which ranges over three orders of magnitude, so per-query recall is a
  spike near zero with a long tail.
- **MRR is a discrete ladder** — 1, 1/2, 1/3 and so on — not a continuous scale.

The bootstrap makes no distributional assumption; it resamples the thing that was
actually sampled, which is the query set. It is also the standard in IR evaluation
for exactly this reason.

**Why paired.** Both retrievers answer the same queries, so their scores are strongly
correlated: an unanswerable query is hard for everyone. Drawing separate resamples
for each system would treat that shared query-difficulty variance as noise in the
comparison, and the interval would come out far too wide. One set of indices per
replicate, used for both systems, cancels it. There is a test that pins this: scores
that vary wildly across queries but differ by a constant produce a zero-width
interval under pairing.

**Implementation choices worth defending:**

- Indices are drawn once per slice and reused across metrics, so Precision@10 and
  MRR@10 in the same table are judged on the same replicates rather than on two
  unrelated sets of draws.
- The p-value recentres the replicate distribution on zero (the null) and measures
  how often a recentred replicate is at least as extreme as the observed delta.
- `(count + 1) / (n + 1)` rather than `count / n`, so a p-value can never be printed
  as exactly zero. With ten thousand replicates the floor is about 1e-4, which is an
  honest resolution limit rather than a claim of impossibility.
- **`distinguishable` requires the interval to exclude zero *and* the p-value to
  clear the same alpha.** The percentile CI and the recentred p-value are computed
  differently and can disagree right at the boundary. The first run of the report
  printed a verdict of "favours bm25" beside a p-value that had not cleared the
  threshold, which is the kind of internal contradiction a reader is right to
  distrust. Requiring both to agree costs a little power and buys consistency.
- Pairing is only sound if both retrievers were scored on the same queries in the
  same order. `score_slice` returns the query positions it scored and `evaluate.py`
  raises if two retrievers disagree, rather than trusting the argument that they
  cannot. If that assertion ever fires, every p-value in the run would have been
  meaningless.

### Multiple comparisons: unadjusted, and labelled
**Choice: report unadjusted p-values, and say so prominently in the report caption.**

The report contains roughly ninety comparisons — each slice, times each duplicate
variant, times each metric, times each k. Applying Holm across that family would set
the effective threshold near 1e-3 and erase nearly everything, including effects
whose direction is consistent across independent slices.

The reasoning for not correcting:

1. **These are not independent hypotheses.** They are different views of one
   experiment on one query set. The overall slice and the head/tail slices are
   computed from overlapping queries; P@5 and P@10 on the same slice are near
   duplicates of each other. A family-wise correction assumes a family of separate
   tests, which this is not.
2. **The report is exploratory, not confirmatory.** There is no single pre-registered
   hypothesis whose false-positive rate needs protecting. The honest framing is
   "here is the effect size and its uncertainty", not "here is a verdict".
3. **Hiding low power behind a correction is worse than showing it.** Most
   comparisons here are not distinguishable even unadjusted. Correcting would convert
   an honest "this experiment cannot resolve this" into an implied "we tested
   rigorously and found nothing", which reads as a stronger negative claim than the
   data supports.

The cost of this choice is stated in the report: a p-value close to the threshold
should be read as suggestive, and any single one of ninety comparisons landing just
under 0.05 is unremarkable. A reader who wants the conservative view can apply Holm
to `metrics.json` themselves — every p-value is there.

### Why RRF rather than a tuned hybrid
**Rank fusion sidesteps score calibration.** Cosine similarity and BM25 scores are on
incomparable scales; BM25 is unbounded and corpus-dependent, cosine is bounded. Any
score-level combination needs a normalisation, and min-max normalisation per query is
sensitive to outliers in a way that would quietly become part of the result. RRF only
reads rank, so the problem does not arise.

**No tuning, deliberately.** `k_rrf` is the conventional 60 from the original paper
and both components are weighted equally. Tuning either against this evaluation set
would fit the thing being measured — the reported numbers would then be optimistic by
an unknown margin, and the comparison against the unfused components would no longer
be fair, since they got no such fitting. A tuned or learned hybrid needs its own
held-out split, which is a different experiment.

This also makes a negative result interpretable. If untuned RRF fails to beat its
components, that is a clean finding about fusion on this task. If a *tuned* hybrid had
failed, the result would be ambiguous between "fusion does not help" and "the tuning
was inadequate".

**Implementation:** `RRFRetriever` calls its component retrievers rather than being
handed their precomputed output. It costs an extra pass over each component, but it
means the fused result cannot drift from what those retrievers actually return under
the evaluation's own conditions. Self-exclusion is inherited: the components have
already removed the query's own id, so the fused list cannot contain it. Ties break by
document id, so the fused order is total and two runs agree.

`rrf` is absent from the severity-filter ablation, which isolates one filter on the
dense retriever and is not a question about fusion.
