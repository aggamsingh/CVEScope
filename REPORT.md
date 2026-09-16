# CVEScope: CWE-aware semantic retrieval over the NVD CVE corpus

A retrieval experiment comparing dense embedding search, lexical search, and their
rank fusion over 17,208 CVE records labelled by weakness class.

Every figure comes from `results/metrics.json` and `data/corpus_stats.json`, both
generated at runtime. Comparison tables show primary metrics; the full set across all
k values is in `metrics.json`.

---

## 1. Objective

Vulnerability knowledge is fragmented across CVE records, vendor advisories and
exploit databases, each written under different conventions. An analyst who finds one
instance of a weakness usually wants others of the same kind, but keyword search
returns only entries sharing vocabulary: two records describing the same weakness in
divergent terminology will not retrieve each other.

This project tests one claim, that dense embedding retrieval finds CVEs sharing a
weakness class (CWE) more effectively than lexical retrieval, with the largest
advantage where descriptions use different words for the same thing.

The arc of the result: the premise did not resolve at the available statistical power;
a different intervention, rank fusion, did resolve; and the fusion result is indirect
evidence for the structure the direct comparison could not detect.

---

## 2. Data

Records were pulled from NVD API 2.0 at 2000 per page with rate limiting and
exponential backoff. Raw pages are cached, so re-running never re-contacts NVD.

**Fetch window.** NVD returns CVEs in ascending CVE-ID order, so `startIndex=0` is the
oldest records. An initial ingest from index 0 retained only 2,111 of 20,000: 17,450
(87%) were `NVD-CWE-Other`, because NVD never back-filled fine-grained labels onto
pre-2006 CVEs. The fetch moved to the newest 20,000 records and the resolved index
(370000) is pinned to a manifest on first run. Without the pin, NVD growing daily would
shift the window and silently change the corpus between runs.

**Fields.** `cve_id`, English `description`, `cwe_ids`, `primary_cwe`,
`cvss_v31_score`, `cvss_v31_severity`, `published_date`. `primary_cwe` is the first
English CWE on an entry NVD marks `Primary`, falling back to document order. CVSS is
v3.1 only, preferring the `Primary` scorer; mixing versions would make the severity
filter incoherent.

**Drops.** Of 20,000 fetched, 17,208 retained (86.0%).

| Reason | Count |
|---|---|
| `missing_primary_cwe` | 1,981 |
| `rejected_cve` | 593 |
| `uninformative_cwe:NVD-CWE-noinfo` | 210 |
| `uninformative_cwe:NVD-CWE-Other` | 8 |

The `noinfo` and `Other` placeholders are dropped because any two records sharing them
share nothing meaningful, which would inflate every retriever's score.

**Profile.** 414 distinct primary CWEs, published 2026-07-24 to 2026-09-11. 1,717
records (10.0%) have no CVSS v3.1 vector. Severity: HIGH 6,765; MEDIUM 6,066; CRITICAL
2,098; missing 1,717; LOW 560; NONE 2.

| Records per CWE | Classes | Records |
|---|---|---|
| 500+ | 8 | 6,078 |
| 100-499 | 28 | 6,912 |
| 10-99 | 108 | 3,400 |
| 2-9 | 162 | 710 |
| 1 (singleton) | 108 | 108 |

The ten most frequent classes hold 40.8%: CWE-79 (1,311), CWE-284 (1,158), CWE-862
(853), CWE-22 (618), CWE-122 (566), CWE-416 (560), CWE-89 (511), CWE-125 (501),
CWE-863 (483), CWE-200 (460).

---

## 3. Methodology

**Index.** Descriptions embedded with `all-MiniLM-L6-v2`, L2-normalised, stored in a
persistent ChromaDB collection configured for cosine distance, with `primary_cwe` and
`cvss_v31_severity` as metadata.

**Retrievers.** `dense` (MiniLM, exact cosine); `bm25` (Okapi BM25 over the shared
tokeniser); `rrf` (Reciprocal Rank Fusion of the two); `random` (seeded uniform).

RRF scores a document as the sum over input lists of `1/(k_rrf + rank(d))`, rank
1-based, absent documents contributing nothing. Fusing on rank avoids normalising
cosine similarities against unbounded BM25 scores. `k_rrf = 60` is conventional and
untuned, since fitting it here would make the comparison against its own components
unfair. Ties break by document id. `random` is a chance floor rather than a strawman:
CWE frequency is skewed enough that uniform guessing scores above zero.

The evaluation ranks by exact cosine rather than Chroma's HNSW index, which returns a
different neighbour set for a small fraction of queries from a fresh interpreter and
would break reproducibility. Metadata filtering still uses Chroma via
`collection.get(where=...)`, a deterministic scan, so filter semantics match the CLI.

**Relevance.** A retrieved CVE is relevant if and only if its `primary_cwe` equals the
query's. Using the full `cwe_ids` list would make relevance depend on how many
secondary labels an analyst attached, which varies by record rather than by weakness.

**Query set.** 500 CVEs, seed 42, stratified across CWE classes by proportional
allocation with largest remainder, so the sample mirrors the corpus distribution.
Classes with fewer than 2 records are excluded, since a singleton's only member is the
query itself and no relevant document is reachable; this removed 108 classes and 108
records. Of 306 eligible classes, 125 are represented; the largest stratum contributes
38 queries. Each retriever requests 30 candidates and the query's own id is stripped,
since a CVE is always its own nearest neighbour.

**Metrics.** Precision@k, Recall@k, MRR for k in {1, 5, 10}, macro-averaged.
Precision@k divides by k, so unfilled slots count against a retriever. Recall@k divides
by the count of same-CWE records in the whole corpus, putting the ceiling well under
one percent for a large class. That ceiling is identical across retrievers, so
comparisons stay valid; it marks this as a ranking rather than coverage experiment.

**Near-duplicate control.** Vendors publish in templated batches. A candidate whose
Jaccard token overlap with the query exceeds 0.8 is a near-duplicate. Every metric is
reported twice; in the excluded variant such candidates leave both the ranked list and
the recall denominator, so precision and recall stay consistent. Of 224,027
query/relevant-target pairs, 1,107 (0.49%) exceed the threshold; the overlap
distribution is compressed, at p25 0.073, p50 0.104, p75 0.150.

**Slices.** Overall (500 queries); lexical mismatch query-level (bottom tercile of
queries by mean overlap with their own relevant targets, 167); lexical mismatch
pair-level (section 8); head CWEs (top ten classes, 207); tail CWEs (293); severity
ablation (264 queries at HIGH or above).

**Significance.** Each comparison is a paired bootstrap over per-query scores: one set
of query indices drawn with replacement per replicate, used for both retrievers. Both
systems answered the same queries, so treating that shared query-difficulty variance
as noise would widen intervals without cause. Indices are drawn once per slice and
reused across metrics. 10,000 replicates, 95% percentile interval. The two-sided
p-value recentres the replicate distribution on zero and takes the share of recentred
replicates at least as extreme as the observed delta, as `(count + 1) / (n + 1)` so it
never prints as exactly zero.

A bootstrap rather than a t-test because the per-query differences are far from normal:
Precision@1 differences take only -1, 0 and +1; MRR is a discrete ladder; Recall@k is
heavily right-skewed, its denominator spanning three orders of magnitude. A comparison
is distinguishable only when the interval excludes zero and the p-value clears the same
alpha, since the two can disagree at the boundary.

---

## 4. Results

Near-duplicates excluded unless stated.

### 4a. Rank fusion

| Retriever | P@1 | P@10 | MRR@10 |
|---|---|---|---|
| dense | 0.4720 | 0.3870 | 0.5786 |
| bm25 | 0.4800 | 0.3788 | 0.5809 |
| rrf | 0.5100 | 0.3952 | 0.6110 |
| random | 0.0300 | 0.0280 | 0.0711 |

| Comparison | Metric | Delta | 95% CI | p | Verdict |
|---|---|---|---|---|---|
| rrf vs dense | P@1 | +0.03800 | [+0.01000, +0.06800] | 0.0132 | distinguishable |
| rrf vs dense | P@10 | +0.00820 | [-0.00440, +0.02060] | 0.2030 | not distinguishable |
| rrf vs dense | MRR@10 | +0.03235 | [+0.01148, +0.05329] | 0.0028 | distinguishable |
| rrf vs dense | R@10 | +0.00198 | [+0.00050, +0.00380] | 0.0200 | distinguishable |
| rrf vs bm25 | P@1 | +0.03000 | [-0.00600, +0.06600] | 0.1132 | not distinguishable |
| rrf vs bm25 | P@10 | +0.01640 | [+0.00360, +0.02980] | 0.0177 | distinguishable |
| rrf vs bm25 | MRR@10 | +0.03006 | [+0.00489, +0.05539] | 0.0200 | distinguishable |
| rrf vs bm25 | R@10 | +0.00002 | [-0.00193, +0.00205] | 0.9857 | not distinguishable |

RRF ranked higher than both components on MRR@10, both intervals excluding zero.

### 4b. Dense versus BM25

Of 234 comparisons, 56 are distinguishable. For dense versus bm25 specifically, 7 of
72 resolve across both duplicate variants and 3 of 36 in the duplicates-excluded
variant. All three are recall metrics.

| Slice | Metric | Delta | 95% CI | Width | p | Verdict |
|---|---|---|---|---|---|---|
| overall | P@1 | -0.00800 | [-0.05400, +0.03600] | 0.09000 | 0.7499 | not distinguishable |
| overall | P@10 | +0.00820 | [-0.01240, +0.02940] | 0.04180 | 0.4455 | not distinguishable |
| overall | MRR@10 | -0.00229 | [-0.03623, +0.03127] | 0.06750 | 0.8911 | not distinguishable |
| overall | R@10 | -0.00196 | [-0.00424, +0.00016] | 0.00440 | 0.0810 | not distinguishable |
| mismatch | P@1 | +0.04790 | [-0.02994, +0.12575] | 0.15569 | 0.2539 | not distinguishable |
| mismatch | MRR@10 | +0.03423 | [-0.02741, +0.09394] | 0.12135 | 0.2659 | not distinguishable |
| head | P@10 | +0.03527 | [-0.00097, +0.07246] | 0.07343 | 0.0590 | not distinguishable |
| head | MRR@10 | +0.04399 | [-0.00631, +0.09523] | 0.10154 | 0.0899 | not distinguishable |
| head | R@10 | +0.00065 | [+0.00004, +0.00129] | 0.00125 | 0.0442 | distinguishable |
| tail | P@10 | -0.01092 | [-0.03481, +0.01331] | 0.04812 | 0.3884 | not distinguishable |
| tail | MRR@10 | -0.03498 | [-0.07913, +0.00818] | 0.08730 | 0.1147 | not distinguishable |
| tail | R@1 | -0.00145 | [-0.00292, -0.00002] | 0.00291 | 0.0498 | distinguishable |
| tail | R@10 | -0.00380 | [-0.00766, -0.00018] | 0.00749 | 0.0455 | distinguishable |

No precision or MRR comparison between dense and bm25 resolves in any slice.

### 4c. Slice-wise fusion pattern

| Slice | rrf vs dense (MRR@10) | rrf vs bm25 (MRR@10) |
|---|---|---|
| head | +0.00901, [-0.02156, +0.03936], p 0.5576, not distinguishable | +0.05300, [+0.01325, +0.09433], p 0.0103, distinguishable |
| tail | +0.04884, [+0.02135, +0.07711], p 0.0013, distinguishable | +0.01386, [-0.01796, +0.04507], p 0.3950, not distinguishable |

On head classes fusion is indistinguishable from dense and ranks above bm25; on tail
classes the pattern reverses. On the lexical-mismatch slice, no rrf comparison against
either component resolves.

### 4d. Near-duplicate control

Near-duplicates retrieved: dense 770, bm25 1,004, rrf 944, random 5.

| Slice | Variant | dense P@10 | bm25 P@10 |
|---|---|---|---|
| overall | included | 0.4094 | 0.4214 |
| overall | excluded | 0.3870 | 0.3788 |
| head | included | 0.5870 | 0.5937 |
| head | excluded | 0.5609 | 0.5256 |

Removing near-duplicates cost bm25 0.0681 on head P@10 and dense 0.0261. The ordering
of point estimates reverses between variants in both rows, though neither comparison is
distinguishable in either variant.

### 4e. Head versus tail

| Slice | dense P@10 | bm25 P@10 | rrf P@10 | random P@10 |
|---|---|---|---|---|
| head (n=207) | 0.5609 | 0.5256 | 0.5628 | 0.0464 |
| tail (n=293) | 0.2642 | 0.2751 | 0.2768 | 0.0150 |

Recall@10 is higher on tail (dense 0.02864) than head (dense 0.00761), following from
the denominator: tail classes have fewer members, so a cutoff of 10 covers more of them.

### 4f. Severity ablation

Over 264 queries at HIGH or above, a mean of 61.39% of each query's relevant targets
survive the `cvss_v31_severity >= HIGH` filter. That fraction is the ceiling the
filtered retriever works against.

| Retriever | P@1 | P@10 | R@10 | MRR@10 |
|---|---|---|---|---|
| dense | 0.5455 | 0.4428 | 0.01840 | 0.6397 |
| dense_severity_filtered | 0.5341 | 0.4314 | 0.01649 | 0.6225 |

| Metric | Delta | 95% CI | Width | p | Verdict |
|---|---|---|---|---|---|
| P@1 | +0.01136 | [-0.01894, +0.04167] | 0.06061 | 0.5461 | not distinguishable |
| P@10 | +0.01136 | [-0.00417, +0.02727] | 0.03144 | 0.1577 | not distinguishable |
| MRR@10 | +0.01725 | [-0.00567, +0.04202] | 0.04769 | 0.1602 | not distinguishable |
| R@10 | +0.00190 | [+0.00028, +0.00394] | 0.00366 | 0.0411 | distinguishable |

Only the recall effect resolves, the expected direction given the filter removes
roughly 39% of reachable relevant targets.

---

## 5. Discussion

**The premise did not resolve.** On the lexical-mismatch slice, designed as the
headline test, no dense-versus-bm25 comparison is distinguishable on any metric at any
k. The largest delta there is P@1 at +0.04790 with an interval of [-0.02994, +0.12575],
spanning both directions. This is not evidence the premise is false; it is evidence the
experiment cannot adjudicate it.

**Effect near zero, or unresolvable?** Interval width relative to observed delta
separates two situations. Overall MRR@10 has delta -0.00229 against width 0.06750, a
point estimate sitting essentially on zero; overall Recall@10 has delta -0.00196 with
width 0.00440, a small effect measured with reasonable relative precision. By contrast
head P@10 (delta +0.03527, width 0.07343) and head MRR@10 (delta +0.04399, width
0.10154) show margins that would matter in practice, with intervals merely too wide to
exclude zero. Assuming width scales with the inverse square root of query count, the
counts needed for each half-width to fall below its observed delta:

| Slice | Metric | Current n | Delta | Half-width | Projected n |
|---|---|---|---|---|---|
| head | P@10 | 207 | 0.03527 | 0.03671 | 224 |
| head | MRR@10 | 207 | 0.04399 | 0.05077 | 276 |
| tail | MRR@10 | 293 | 0.03498 | 0.04365 | 456 |
| mismatch | P@1 | 167 | 0.04790 | 0.07784 | 441 |
| overall | P@10 | 500 | 0.00820 | 0.02090 | 3,248 |
| overall | MRR@10 | 500 | 0.00229 | 0.03375 | 108,920 |

The head and tail effects are close to resolving. The overall MRR@10 projection exceeds
the corpus itself, a quantitative way of saying that difference is near zero rather than
merely unmeasured. This report cannot always tell the two cases apart. The test suite
encodes the same ambiguity: one lopsided comparison resolves at 40 queries and does not
at 5, because a bootstrap draw can select the losing query repeatedly.

**The logical status of the fusion result.** RRF ranked above both components on MRR@10
with intervals excluding zero. The tempting reading is that dense and bm25 are
complementary. That is consistent with the data but not established by it: rank fusion
also gains from variance reduction, since two retrievers of similar accuracy making
uncorrelated errors fuse to something better than either with no division of labour. A
fusion gain alone does not separate the two explanations.

The evidence bearing on the distinction is the tie pattern in 4c. Fusion is
indistinguishable from dense on head classes while ranking above bm25 there, and
indistinguishable from bm25 on tail classes while ranking above dense there. Undirected
variance reduction would not be expected to track a corpus property this way. That
structure makes complementarity a hypothesis this experiment supports, not one it
establishes; confirming it would need per-query analysis of which retriever succeeded
where, which was not measured.

**A possible mechanism, untested.** BM25's IDF weighting rewards rare distinctive
vocabulary, which is what tail classes offer: an unusual weakness is often described
with unusual words appearing in few other records. Frequent classes are described in
common vulnerability language a general-purpose embedding model is more likely to have
represented well during pretraining. Nothing here tests this; doing so would require
analysis of term-level IDF distributions across head and tail classes.

**Implications of the duplicate control.** BM25 retrieved 1,004 near-duplicates against
dense's 770, and removing them cost bm25 more than twice what it cost dense on head
P@10, reversing the point-estimate ordering in two rows. The implication is that a
retrieval comparison on NVD which does not deduplicate may be measuring template
matching rather than retrieval, since vendors publish families of near-identical
advisories and retrieving those rewards surface-form matching specifically. Any
comparison of lexical against semantic methods on this corpus should report a
deduplicated variant or risk reporting an artefact of disclosure practice as a property
of the retrievers.

**Multiple comparisons.** p-values are unadjusted and labelled as such. The 234
comparisons are not independent hypotheses but nested, highly correlated views of a
single 500-query set: the overall, head and tail slices are computed from overlapping
queries, P@5 and P@10 on the same slice are near duplicates, and the two duplicate
variants differ only by removal of a few candidates. Bonferroni assumes independence,
which does not hold, and across a family of this size it would be severely
over-conservative.

The cost should be stated plainly. Under Bonferroni at family size 234 the threshold
would be approximately 0.0002, and neither the headline rrf-versus-dense MRR@10 result
(p = 0.0028) nor the smallest p-value in the report, head-CWE rrf versus bm25 Recall@10
(p = 0.0005), would survive. Every raw p-value is in `metrics.json`, so a reader
preferring a family-wise correction can apply Holm. The argument against applying one
here is that most comparisons do not resolve even unadjusted, and correcting would
convert an honest statement of low power into an implied claim of rigorous testing with
a null result.

---

## 6. Limitations

- The corpus spans roughly seven weeks (2026-07-24 to 2026-09-11), so terminology
  diversity is limited to that window.
- Relevance is single-label `primary_cwe` equality, so sibling CWEs count as
  non-relevant. This is a weak proxy for semantic relatedness, understating every
  retriever equally.
- `primary_cwe` is NVD's label and inherits any inconsistency in NVD's analysis.
- Only one embedding model was evaluated; this is dense against lexical, not a survey
  of models.
- The task is description-to-description retrieval. A practical system more often needs
  to match source code or configuration against CVE records, a substantially harder
  problem not addressed here.
- The evaluation uses exact cosine; the production cost of approximate search is a
  separate question.
- Statistical power is the binding constraint. At 500 queries most dense-versus-bm25
  effects of the observed size cannot be resolved.

---

## 7. Future work

- **Larger query set.** Resolving the head and tail effects needs roughly 224 to 456
  queries within those slices, reachable with about 1,000 to 1,500 queries at current
  head/tail proportions. Overall P@10 would need on the order of 3,200. Overall MRR@10
  is not worth pursuing at any feasible scale.
- **Hierarchy-aware relevance**, grading by CWE tree distance rather than exact match,
  removing the sibling penalty.
- **Multiple embedding models**, separating whether dense retrieval helps from whether
  this model helps.
- **Code-aware embeddings** for code-to-CVE retrieval, the task a practical system needs.
- **Wider publication window**, subject to NVD's 120-day cap on date-range queries.

---

## 8. Methodological note: the pair-level mismatch slice

The report retains a second lexical-mismatch slice marked as not ranking retrievers.

It was built first, defining relevance pair-wise: a retrieved CVE counted only if it
shared the query's CWE and its token overlap with the query fell in the bottom tercile
(Jaccard <= 0.08403). The definition is degenerate. The overlap distribution is
compressed and low, median 0.104, so the bottom-tercile cut sits near the mass of the
distribution. A competent retriever ranks lexically similar matches first, which is
correct behaviour, and thereby fills its top 10 with pairs the definition declares
irrelevant. The measure penalises what it should reward.

The numbers show this: `random` scores highest (P@10 0.0089, MRR@10 0.0229) against
dense (0.0056, 0.0097) and bm25 (0.0014, 0.0036). An indiscriminate retriever wins by
not concentrating on similar documents.

It was retained rather than deleted, labelled non-ranking with no significance testing
attached. It still bounds how much of the overall result rests on shared wording, and
deleting it would remove the record of a design error whose detection depended on the
experiment having a random baseline at all.

---

## 9. Tech stack

| Component | Version | Role |
|---|---|---|
| Python | 3.11.9 | runtime |
| sentence-transformers | 6.0.1 | `all-MiniLM-L6-v2` description encoder |
| torch | 2.14.0 | CPU backend for the encoder |
| ChromaDB | 1.5.9 | vector store, metadata filtering |
| rank-bm25 | 0.2.2 | Okapi BM25 baseline |
| pandas | 3.0.5 | corpus flattening and slicing |
| pyarrow | 25.0.1 | parquet storage |
| NumPy | 2.4.6 | exact cosine ranking, bootstrap resampling |
| requests | 2.34.2 | NVD API client |
| PyYAML | 6.0.3 | configuration loading |
| pytest | 9.1.1 | test suite |
| uv | | environment and dependency resolution |

Measured on Windows-10-10.0.26200-SP0.

---

## 10. Reproduction

```bash
uv venv --python 3.11
uv pip install -r requirements.txt

python ingest.py          # fetch and flatten -> data/cves.parquet
python build_index.py     # embed and store   -> data/chroma/
python search.py --query "heap overflow while parsing an image file" --k 10
python evaluate.py        # the experiment    -> results/
```

Determinism check; two runs on the same cache differ only in `generated_at`:

```bash
python evaluate.py && cp results/metrics.json run_a.json
python evaluate.py
python -c "import json; a=json.load(open('run_a.json')); b=json.load(open('results/metrics.json')); [d.pop('generated_at') for d in (a, b)]; print('identical' if a == b else 'DIFFERS')"
```

Test suite, 126 tests:

```bash
python -m pytest
```

Tests cover the flattening rules, the metric functions against hand-computed inputs,
the near-duplicate detector, query-set construction, the paired bootstrap including its
degenerate cases, the equivalence of the per-query refactor with the original
aggregation, and the RRF scoring function on hand-worked examples.
