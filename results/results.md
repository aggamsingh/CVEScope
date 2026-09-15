# CVEScope evaluation results

Generated 2026-09-15T20:40:24.726181+00:00 | seed 42 | model `sentence-transformers/all-MiniLM-L6-v2`

> Regenerate with `python evaluate.py`. Every number below is computed at runtime.

## Corpus

| property | value |
|---|---|
| records | 17208 |
| distinct primary CWEs | 414 |
| head-10 CWE share | 40.8% |
| published range | 2026-07-24 to 2026-09-11 |
| records fetched | 20000 |
| records kept | 17208 |

Dropped during ingest:

| reason | count |
|---|---|
| `missing_primary_cwe` | 1981 |
| `rejected_cve` | 593 |
| `uninformative_cwe:NVD-CWE-noinfo` | 210 |
| `uninformative_cwe:NVD-CWE-Other` | 8 |

Most frequent primary CWEs:

| CWE | records |
|---|---|
| CWE-79 | 1311 |
| CWE-284 | 1158 |
| CWE-862 | 853 |
| CWE-22 | 618 |
| CWE-122 | 566 |
| CWE-416 | 560 |
| CWE-89 | 511 |
| CWE-125 | 501 |
| CWE-863 | 483 |
| CWE-200 | 460 |

CWE frequency distribution (the skew the metrics sit on top of):

| records per CWE | CWE classes | records |
|---|---|---|
| 500+ | 8 | 6078 |
| 100-499 | 28 | 6912 |
| 10-99 | 108 | 3400 |
| 2-9 | 162 | 710 |
| 1 (singleton) | 108 | 108 |

The full per-CWE distribution is in `metrics.json` under `corpus.primary_cwe_distribution`.

## Query set

| property | value |
|---|---|
| requested | 500 |
| selected | 500 |
| cwes represented in query set | 125 |
| eligible cwes | 306 |
| excluded cwes below support | 108 |
| excluded records below support | 108 |
| min cwe support | 2 |
| largest stratum | 38 |

## Near-duplicate control

A candidate counts as a near-duplicate of its query when Jaccard token overlap exceeds **0.8**.

| property | value |
|---|---|
| query/relevant-target pairs | 224027 |
| near-duplicate pairs | 1107 |
| near-duplicate rate | 0.0049 |
| bottom-tercile overlap threshold | 0.0840 |

Overlap distribution over query/relevant-target pairs:

| percentile | Jaccard |
|---|---|
| p10 | 0.0469 |
| p25 | 0.0727 |
| p33 | 0.0833 |
| p50 | 0.1042 |
| p75 | 0.1500 |
| p90 | 0.4314 |

Near-duplicates appearing in retrieved results:

| retriever | near-duplicates retrieved |
|---|---|
| dense | 770 |
| bm25 | 1004 |
| random | 5 |

## Significance testing

Each slice table is followed by a comparison table giving the observed delta between two retrievers, a 95% confidence interval on that delta, and a two-sided p-value.

Method: **paired bootstrap over queries, percentile CI**, 10000 replicates, seed 42. Queries are resampled with replacement and the same resampled query indices are used for both retrievers, so the comparison is paired. An interval that straddles zero is marked *not distinguishable* -- the sign of the delta is unresolved at this sample size.

**p-values are none (unadjusted).** Many comparisons are reported (each slice x each metric x each k), and they are different views of one experiment rather than independent hypotheses. Read any single p-value near the threshold as suggestive rather than conclusive. `DECISIONS.md` records the reasoning.

The pair-level strict mismatch slice has no comparison table: it does not rank retrievers, so a p-value there would imply a comparison it cannot support.

## Overall

All queries. A retrieved CVE is relevant iff its primary CWE equals the query's.

### Near-duplicates included

| retriever | queries | precision@1 | recall@1 | mrr@1 | precision@5 | recall@5 | mrr@5 | precision@10 | recall@10 | mrr@10 |
|---|---|---|---|---|---|---|---|---|---|---|
| dense | 500 | 0.5240 | 0.0029 | 0.5240 | 0.4408 | 0.0124 | 0.6095 | 0.4094 | 0.0212 | 0.6204 |
| bm25 | 500 | 0.5440 | 0.0036 | 0.5440 | 0.4596 | 0.0132 | 0.6274 | 0.4214 | 0.0236 | 0.6366 |
| random | 500 | 0.0300 | 0.0000 | 0.0300 | 0.0268 | 0.0002 | 0.0566 | 0.0282 | 0.0005 | 0.0713 |

| comparison | metric | delta | CI | p | verdict |
|---|---|---|---|---|---|
| dense vs bm25 | precision@1 | -0.02000 | [-0.06200, +0.02000] | 0.3519 | not distinguishable |
| dense vs bm25 | recall@1 | -0.00068 | [-0.00135, -0.00010] | 0.0328 | **favours bm25** |
| dense vs bm25 | mrr@1 | -0.02000 | [-0.06200, +0.02000] | 0.3519 | not distinguishable |
| dense vs bm25 | precision@5 | -0.01880 | [-0.04000, +0.00280] | 0.0871 | not distinguishable |
| dense vs bm25 | recall@5 | -0.00085 | [-0.00209, +0.00042] | 0.1841 | not distinguishable |
| dense vs bm25 | mrr@5 | -0.01787 | [-0.04970, +0.01323] | 0.2603 | not distinguishable |
| dense vs bm25 | precision@10 | -0.01200 | [-0.02980, +0.00600] | 0.1918 | not distinguishable |
| dense vs bm25 | recall@10 | -0.00242 | [-0.00466, -0.00034] | 0.0291 | **favours bm25** |
| dense vs bm25 | mrr@10 | -0.01614 | [-0.04628, +0.01376] | 0.2905 | not distinguishable |

### Near-duplicates excluded

| retriever | queries | precision@1 | recall@1 | mrr@1 | precision@5 | recall@5 | mrr@5 | precision@10 | recall@10 | mrr@10 |
|---|---|---|---|---|---|---|---|---|---|---|
| dense | 500 | 0.4720 | 0.0025 | 0.4720 | 0.4112 | 0.0119 | 0.5670 | 0.3870 | 0.0199 | 0.5786 |
| bm25 | 500 | 0.4800 | 0.0033 | 0.4800 | 0.4116 | 0.0127 | 0.5704 | 0.3788 | 0.0219 | 0.5809 |
| random | 500 | 0.0300 | 0.0000 | 0.0300 | 0.0268 | 0.0002 | 0.0566 | 0.0280 | 0.0005 | 0.0711 |

| comparison | metric | delta | CI | p | verdict |
|---|---|---|---|---|---|
| dense vs bm25 | precision@1 | -0.00800 | [-0.05400, +0.03600] | 0.7499 | not distinguishable |
| dense vs bm25 | recall@1 | -0.00082 | [-0.00169, -0.00000] | 0.0560 | not distinguishable |
| dense vs bm25 | mrr@1 | -0.00800 | [-0.05400, +0.03600] | 0.7499 | not distinguishable |
| dense vs bm25 | precision@5 | -0.00040 | [-0.02440, +0.02440] | 0.9799 | not distinguishable |
| dense vs bm25 | recall@5 | -0.00084 | [-0.00210, +0.00047] | 0.1989 | not distinguishable |
| dense vs bm25 | mrr@5 | -0.00340 | [-0.03907, +0.03117] | 0.8468 | not distinguishable |
| dense vs bm25 | precision@10 | +0.00820 | [-0.01240, +0.02940] | 0.4455 | not distinguishable |
| dense vs bm25 | recall@10 | -0.00196 | [-0.00424, +0.00016] | 0.0810 | not distinguishable |
| dense vs bm25 | mrr@10 | -0.00229 | [-0.03623, +0.03127] | 0.8911 | not distinguishable |

## Lexical-mismatch slice, query-level (headline)

The bottom tercile of queries by mean token overlap with their own relevant targets (mean Jaccard <= 0.1042). These are the queries whose same-CWE counterparts are worded least like them, so a purely lexical retriever has least to work with. Relevance is ordinary CWE equality. **This is the headline experiment.**

### Near-duplicates included

| retriever | queries | precision@1 | recall@1 | mrr@1 | precision@5 | recall@5 | mrr@5 | precision@10 | recall@10 | mrr@10 |
|---|---|---|---|---|---|---|---|---|---|---|
| dense | 167 | 0.3533 | 0.0010 | 0.3533 | 0.2407 | 0.0046 | 0.4284 | 0.1988 | 0.0071 | 0.4438 |
| bm25 | 167 | 0.3114 | 0.0010 | 0.3114 | 0.2347 | 0.0049 | 0.3974 | 0.2030 | 0.0084 | 0.4103 |
| random | 167 | 0.0479 | 0.0000 | 0.0479 | 0.0287 | 0.0002 | 0.0705 | 0.0293 | 0.0005 | 0.0820 |

| comparison | metric | delta | CI | p | verdict |
|---|---|---|---|---|---|
| dense vs bm25 | precision@1 | +0.04192 | [-0.02994, +0.11976] | 0.3082 | not distinguishable |
| dense vs bm25 | recall@1 | +0.00004 | [-0.00040, +0.00051] | 0.8637 | not distinguishable |
| dense vs bm25 | mrr@1 | +0.04192 | [-0.02994, +0.11976] | 0.3082 | not distinguishable |
| dense vs bm25 | precision@5 | +0.00599 | [-0.02395, +0.03593] | 0.7148 | not distinguishable |
| dense vs bm25 | recall@5 | -0.00036 | [-0.00169, +0.00087] | 0.5792 | not distinguishable |
| dense vs bm25 | mrr@5 | +0.03104 | [-0.03054, +0.09112] | 0.3223 | not distinguishable |
| dense vs bm25 | precision@10 | -0.00419 | [-0.02754, +0.01976] | 0.7238 | not distinguishable |
| dense vs bm25 | recall@10 | -0.00136 | [-0.00334, +0.00043] | 0.1503 | not distinguishable |
| dense vs bm25 | mrr@10 | +0.03351 | [-0.02507, +0.09051] | 0.2599 | not distinguishable |

### Near-duplicates excluded

| retriever | queries | precision@1 | recall@1 | mrr@1 | precision@5 | recall@5 | mrr@5 | precision@10 | recall@10 | mrr@10 |
|---|---|---|---|---|---|---|---|---|---|---|
| dense | 167 | 0.3353 | 0.0010 | 0.3353 | 0.2251 | 0.0044 | 0.4097 | 0.1904 | 0.0070 | 0.4263 |
| bm25 | 167 | 0.2874 | 0.0009 | 0.2874 | 0.2228 | 0.0048 | 0.3784 | 0.1934 | 0.0084 | 0.3921 |
| random | 167 | 0.0479 | 0.0000 | 0.0479 | 0.0287 | 0.0002 | 0.0705 | 0.0293 | 0.0005 | 0.0820 |

| comparison | metric | delta | CI | p | verdict |
|---|---|---|---|---|---|
| dense vs bm25 | precision@1 | +0.04790 | [-0.02994, +0.12575] | 0.2539 | not distinguishable |
| dense vs bm25 | recall@1 | +0.00009 | [-0.00036, +0.00056] | 0.7098 | not distinguishable |
| dense vs bm25 | mrr@1 | +0.04790 | [-0.02994, +0.12575] | 0.2539 | not distinguishable |
| dense vs bm25 | precision@5 | +0.00240 | [-0.02754, +0.03234] | 0.8997 | not distinguishable |
| dense vs bm25 | recall@5 | -0.00042 | [-0.00174, +0.00081] | 0.5136 | not distinguishable |
| dense vs bm25 | mrr@5 | +0.03124 | [-0.03293, +0.09381] | 0.3315 | not distinguishable |
| dense vs bm25 | precision@10 | -0.00299 | [-0.02575, +0.02036] | 0.8145 | not distinguishable |
| dense vs bm25 | recall@10 | -0.00137 | [-0.00334, +0.00041] | 0.1458 | not distinguishable |
| dense vs bm25 | mrr@10 | +0.03423 | [-0.02741, +0.09394] | 0.2659 | not distinguishable |

## Lexical-mismatch slice, pair-level (strict)

A stricter variant: relevance is restricted to same-CWE targets whose overlap with the query is itself in the bottom tercile (Jaccard <= 0.0840). Read this one with care. Ranking lexically similar matches first is correct behaviour, but under this definition it is punished, so a good retriever can score near zero while `random` scores above it. It is reported because it bounds how much of the result rests on shared wording, not because it ranks the retrievers.

### Near-duplicates included

| retriever | queries | precision@1 | recall@1 | mrr@1 | precision@5 | recall@5 | mrr@5 | precision@10 | recall@10 | mrr@10 |
|---|---|---|---|---|---|---|---|---|---|---|
| dense | 496 | 0.0020 | 0.0001 | 0.0020 | 0.0032 | 0.0001 | 0.0059 | 0.0054 | 0.0006 | 0.0095 |
| bm25 | 496 | 0.0020 | 0.0000 | 0.0020 | 0.0020 | 0.0002 | 0.0034 | 0.0014 | 0.0009 | 0.0036 |
| random | 496 | 0.0101 | 0.0000 | 0.0101 | 0.0085 | 0.0002 | 0.0177 | 0.0089 | 0.0005 | 0.0229 |

### Near-duplicates excluded

| retriever | queries | precision@1 | recall@1 | mrr@1 | precision@5 | recall@5 | mrr@5 | precision@10 | recall@10 | mrr@10 |
|---|---|---|---|---|---|---|---|---|---|---|
| dense | 496 | 0.0020 | 0.0001 | 0.0020 | 0.0032 | 0.0001 | 0.0059 | 0.0056 | 0.0006 | 0.0097 |
| bm25 | 496 | 0.0020 | 0.0000 | 0.0020 | 0.0020 | 0.0002 | 0.0034 | 0.0014 | 0.0009 | 0.0036 |
| random | 496 | 0.0101 | 0.0000 | 0.0101 | 0.0085 | 0.0002 | 0.0177 | 0.0089 | 0.0005 | 0.0229 |

## Head CWEs (top 10)

Queries whose primary CWE is among the most frequent classes in the corpus.

### Near-duplicates included

| retriever | queries | precision@1 | recall@1 | mrr@1 | precision@5 | recall@5 | mrr@5 | precision@10 | recall@10 | mrr@10 |
|---|---|---|---|---|---|---|---|---|---|---|
| dense | 207 | 0.6860 | 0.0010 | 0.6860 | 0.6184 | 0.0042 | 0.7630 | 0.5870 | 0.0078 | 0.7700 |
| bm25 | 207 | 0.6667 | 0.0009 | 0.6667 | 0.6309 | 0.0043 | 0.7529 | 0.5937 | 0.0080 | 0.7569 |
| random | 207 | 0.0580 | 0.0001 | 0.0580 | 0.0464 | 0.0003 | 0.0990 | 0.0469 | 0.0005 | 0.1211 |

| comparison | metric | delta | CI | p | verdict |
|---|---|---|---|---|---|
| dense vs bm25 | precision@1 | +0.01932 | [-0.04348, +0.08213] | 0.5410 | not distinguishable |
| dense vs bm25 | recall@1 | +0.00003 | [-0.00007, +0.00012] | 0.6091 | not distinguishable |
| dense vs bm25 | mrr@1 | +0.01932 | [-0.04348, +0.08213] | 0.5410 | not distinguishable |
| dense vs bm25 | precision@5 | -0.01256 | [-0.04444, +0.02029] | 0.4552 | not distinguishable |
| dense vs bm25 | recall@5 | -0.00017 | [-0.00041, +0.00007] | 0.1712 | not distinguishable |
| dense vs bm25 | mrr@5 | +0.01006 | [-0.03326, +0.05435] | 0.6556 | not distinguishable |
| dense vs bm25 | precision@10 | -0.00676 | [-0.03382, +0.02077] | 0.6249 | not distinguishable |
| dense vs bm25 | recall@10 | -0.00015 | [-0.00057, +0.00027] | 0.4919 | not distinguishable |
| dense vs bm25 | mrr@10 | +0.01303 | [-0.02942, +0.05679] | 0.5565 | not distinguishable |

### Near-duplicates excluded

| retriever | queries | precision@1 | recall@1 | mrr@1 | precision@5 | recall@5 | mrr@5 | precision@10 | recall@10 | mrr@10 |
|---|---|---|---|---|---|---|---|---|---|---|
| dense | 207 | 0.6377 | 0.0009 | 0.6377 | 0.5816 | 0.0039 | 0.7257 | 0.5609 | 0.0076 | 0.7341 |
| bm25 | 207 | 0.5894 | 0.0008 | 0.5894 | 0.5604 | 0.0038 | 0.6845 | 0.5256 | 0.0070 | 0.6901 |
| random | 207 | 0.0580 | 0.0001 | 0.0580 | 0.0464 | 0.0003 | 0.0990 | 0.0464 | 0.0005 | 0.1206 |

| comparison | metric | delta | CI | p | verdict |
|---|---|---|---|---|---|
| dense vs bm25 | precision@1 | +0.04831 | [-0.02415, +0.12077] | 0.1978 | not distinguishable |
| dense vs bm25 | recall@1 | +0.00008 | [-0.00004, +0.00019] | 0.1996 | not distinguishable |
| dense vs bm25 | mrr@1 | +0.04831 | [-0.02415, +0.12077] | 0.1978 | not distinguishable |
| dense vs bm25 | precision@5 | +0.02126 | [-0.01836, +0.06280] | 0.3144 | not distinguishable |
| dense vs bm25 | recall@5 | +0.00016 | [-0.00017, +0.00050] | 0.3601 | not distinguishable |
| dense vs bm25 | mrr@5 | +0.04122 | [-0.00958, +0.09308] | 0.1187 | not distinguishable |
| dense vs bm25 | precision@10 | +0.03527 | [-0.00097, +0.07246] | 0.0590 | not distinguishable |
| dense vs bm25 | recall@10 | +0.00065 | [+0.00004, +0.00129] | 0.0442 | **favours dense** |
| dense vs bm25 | mrr@10 | +0.04399 | [-0.00631, +0.09523] | 0.0899 | not distinguishable |

## Tail CWEs

All other queries. Fewer relevant targets exist per query, so recall ceilings are higher.

### Near-duplicates included

| retriever | queries | precision@1 | recall@1 | mrr@1 | precision@5 | recall@5 | mrr@5 | precision@10 | recall@10 | mrr@10 |
|---|---|---|---|---|---|---|---|---|---|---|
| dense | 293 | 0.4096 | 0.0043 | 0.4096 | 0.3154 | 0.0182 | 0.5011 | 0.2840 | 0.0306 | 0.5148 |
| bm25 | 293 | 0.4573 | 0.0055 | 0.4573 | 0.3386 | 0.0195 | 0.5387 | 0.2997 | 0.0346 | 0.5516 |
| random | 293 | 0.0102 | 0.0000 | 0.0102 | 0.0130 | 0.0002 | 0.0267 | 0.0150 | 0.0006 | 0.0361 |

| comparison | metric | delta | CI | p | verdict |
|---|---|---|---|---|---|
| dense vs bm25 | precision@1 | -0.04778 | [-0.10239, +0.00341] | 0.0889 | not distinguishable |
| dense vs bm25 | recall@1 | -0.00118 | [-0.00232, -0.00021] | 0.0300 | **favours bm25** |
| dense vs bm25 | mrr@1 | -0.04778 | [-0.10239, +0.00341] | 0.0889 | not distinguishable |
| dense vs bm25 | precision@5 | -0.02321 | [-0.05188, +0.00478] | 0.1114 | not distinguishable |
| dense vs bm25 | recall@5 | -0.00134 | [-0.00342, +0.00088] | 0.2216 | not distinguishable |
| dense vs bm25 | mrr@5 | -0.03760 | [-0.08123, +0.00478] | 0.0866 | not distinguishable |
| dense vs bm25 | precision@10 | -0.01570 | [-0.03823, +0.00785] | 0.1907 | not distinguishable |
| dense vs bm25 | recall@10 | -0.00403 | [-0.00781, -0.00050] | 0.0328 | **favours bm25** |
| dense vs bm25 | mrr@10 | -0.03675 | [-0.07859, +0.00339] | 0.0797 | not distinguishable |

### Near-duplicates excluded

| retriever | queries | precision@1 | recall@1 | mrr@1 | precision@5 | recall@5 | mrr@5 | precision@10 | recall@10 | mrr@10 |
|---|---|---|---|---|---|---|---|---|---|---|
| dense | 293 | 0.3549 | 0.0036 | 0.3549 | 0.2908 | 0.0175 | 0.4548 | 0.2642 | 0.0286 | 0.4688 |
| bm25 | 293 | 0.4027 | 0.0051 | 0.4027 | 0.3065 | 0.0190 | 0.4898 | 0.2751 | 0.0324 | 0.5038 |
| random | 293 | 0.0102 | 0.0000 | 0.0102 | 0.0130 | 0.0002 | 0.0267 | 0.0150 | 0.0006 | 0.0361 |

| comparison | metric | delta | CI | p | verdict |
|---|---|---|---|---|---|
| dense vs bm25 | precision@1 | -0.04778 | [-0.10580, +0.00683] | 0.1113 | not distinguishable |
| dense vs bm25 | recall@1 | -0.00145 | [-0.00292, -0.00002] | 0.0498 | **favours bm25** |
| dense vs bm25 | mrr@1 | -0.04778 | [-0.10580, +0.00683] | 0.1113 | not distinguishable |
| dense vs bm25 | precision@5 | -0.01570 | [-0.04505, +0.01297] | 0.2882 | not distinguishable |
| dense vs bm25 | recall@5 | -0.00154 | [-0.00365, +0.00067] | 0.1586 | not distinguishable |
| dense vs bm25 | mrr@5 | -0.03493 | [-0.08112, +0.00973] | 0.1355 | not distinguishable |
| dense vs bm25 | precision@10 | -0.01092 | [-0.03481, +0.01331] | 0.3884 | not distinguishable |
| dense vs bm25 | recall@10 | -0.00380 | [-0.00766, -0.00018] | 0.0455 | **favours bm25** |
| dense vs bm25 | mrr@10 | -0.03498 | [-0.07913, +0.00818] | 0.1147 | not distinguishable |

## Ablation: dense retrieval with and without severity metadata filtering

Subset: the 264 queries whose own severity is at least **HIGH**. `dense_severity_filtered` pushes `cvss_v31_severity >= HIGH` into the Chroma query. Relevance is still CWE equality, which severity does not determine, so the filter can only shrink the reachable pool.

Mean fraction of each query's relevant targets that survive the filter: **0.6139** -- this is the ceiling the filtered retriever is working against.

### Near-duplicates included

| retriever | queries | precision@1 | recall@1 | mrr@1 | precision@5 | recall@5 | mrr@5 | precision@10 | recall@10 | mrr@10 |
|---|---|---|---|---|---|---|---|---|---|---|
| dense | 264 | 0.5985 | 0.0028 | 0.5985 | 0.4947 | 0.0118 | 0.6755 | 0.4667 | 0.0195 | 0.6844 |
| dense_severity_filtered | 264 | 0.5795 | 0.0028 | 0.5795 | 0.4962 | 0.0108 | 0.6542 | 0.4572 | 0.0177 | 0.6632 |

| comparison | metric | delta | CI | p | verdict |
|---|---|---|---|---|---|
| dense vs dense_severity_filtered | precision@1 | +0.01894 | [-0.00758, +0.04924] | 0.2478 | not distinguishable |
| dense vs dense_severity_filtered | recall@1 | +0.00001 | [-0.00012, +0.00014] | 0.8225 | not distinguishable |
| dense vs dense_severity_filtered | mrr@1 | +0.01894 | [-0.00758, +0.04924] | 0.2478 | not distinguishable |
| dense vs dense_severity_filtered | precision@5 | -0.00152 | [-0.01970, +0.01667] | 0.8865 | not distinguishable |
| dense vs dense_severity_filtered | recall@5 | +0.00099 | [-0.00010, +0.00233] | 0.1078 | not distinguishable |
| dense vs dense_severity_filtered | mrr@5 | +0.02134 | [-0.00190, +0.04646] | 0.0836 | not distinguishable |
| dense vs dense_severity_filtered | precision@10 | +0.00947 | [-0.00492, +0.02424] | 0.2091 | not distinguishable |
| dense vs dense_severity_filtered | recall@10 | +0.00180 | [+0.00019, +0.00382] | 0.0509 | not distinguishable |
| dense vs dense_severity_filtered | mrr@10 | +0.02116 | [-0.00087, +0.04535] | 0.0734 | not distinguishable |

### Near-duplicates excluded

| retriever | queries | precision@1 | recall@1 | mrr@1 | precision@5 | recall@5 | mrr@5 | precision@10 | recall@10 | mrr@10 |
|---|---|---|---|---|---|---|---|---|---|---|
| dense | 264 | 0.5455 | 0.0025 | 0.5455 | 0.4659 | 0.0107 | 0.6309 | 0.4428 | 0.0184 | 0.6397 |
| dense_severity_filtered | 264 | 0.5341 | 0.0024 | 0.5341 | 0.4644 | 0.0098 | 0.6129 | 0.4314 | 0.0165 | 0.6225 |

| comparison | metric | delta | CI | p | verdict |
|---|---|---|---|---|---|
| dense vs dense_severity_filtered | precision@1 | +0.01136 | [-0.01894, +0.04167] | 0.5461 | not distinguishable |
| dense vs dense_severity_filtered | recall@1 | +0.00000 | [-0.00013, +0.00013] | 0.9426 | not distinguishable |
| dense vs dense_severity_filtered | mrr@1 | +0.01136 | [-0.01894, +0.04167] | 0.5461 | not distinguishable |
| dense vs dense_severity_filtered | precision@5 | +0.00152 | [-0.01667, +0.01970] | 0.8822 | not distinguishable |
| dense vs dense_severity_filtered | recall@5 | +0.00090 | [-0.00012, +0.00219] | 0.1191 | not distinguishable |
| dense vs dense_severity_filtered | mrr@5 | +0.01799 | [-0.00574, +0.04331] | 0.1589 | not distinguishable |
| dense vs dense_severity_filtered | precision@10 | +0.01136 | [-0.00417, +0.02727] | 0.1577 | not distinguishable |
| dense vs dense_severity_filtered | recall@10 | +0.00190 | [+0.00028, +0.00394] | 0.0411 | **favours dense** |
| dense vs dense_severity_filtered | mrr@10 | +0.01725 | [-0.00567, +0.04202] | 0.1602 | not distinguishable |

## How to read these tables

- `random` is the chance floor given the corpus's CWE skew, not a strawman: the top 10 CWEs are 40.8% of the corpus, so guessing scores above zero. Any retriever that does not clear it has learned nothing.
- Recall@k is bounded by k divided by the number of relevant records, which for a large CWE is in the hundreds. Low absolute recall is a property of the task; compare retrievers to each other, not to 1.0.
- Queries with no reachable relevant target under a given slice definition are excluded from that slice, so `queries` varies between tables.
