# CVEScope evaluation results

Generated 2026-09-15T18:49:42.706281+00:00 | seed 42 | model `sentence-transformers/all-MiniLM-L6-v2`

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

## Overall

All queries. A retrieved CVE is relevant iff its primary CWE equals the query's.

### Near-duplicates included

| retriever | queries | precision@1 | recall@1 | mrr@1 | precision@5 | recall@5 | mrr@5 | precision@10 | recall@10 | mrr@10 |
|---|---|---|---|---|---|---|---|---|---|---|
| dense | 500 | 0.5240 | 0.0029 | 0.5240 | 0.4424 | 0.0124 | 0.6104 | 0.4104 | 0.0212 | 0.6212 |
| bm25 | 500 | 0.5440 | 0.0036 | 0.5440 | 0.4596 | 0.0132 | 0.6274 | 0.4214 | 0.0236 | 0.6366 |
| random | 500 | 0.0300 | 0.0000 | 0.0300 | 0.0268 | 0.0002 | 0.0566 | 0.0282 | 0.0005 | 0.0713 |

### Near-duplicates excluded

| retriever | queries | precision@1 | recall@1 | mrr@1 | precision@5 | recall@5 | mrr@5 | precision@10 | recall@10 | mrr@10 |
|---|---|---|---|---|---|---|---|---|---|---|
| dense | 500 | 0.4720 | 0.0025 | 0.4720 | 0.4128 | 0.0119 | 0.5679 | 0.3880 | 0.0200 | 0.5794 |
| bm25 | 500 | 0.4800 | 0.0033 | 0.4800 | 0.4116 | 0.0127 | 0.5704 | 0.3788 | 0.0219 | 0.5809 |
| random | 500 | 0.0300 | 0.0000 | 0.0300 | 0.0268 | 0.0002 | 0.0566 | 0.0280 | 0.0005 | 0.0711 |

## Lexical-mismatch slice, query-level (headline)

The bottom tercile of queries by mean token overlap with their own relevant targets (mean Jaccard <= 0.1042). These are the queries whose same-CWE counterparts are worded least like them, so a purely lexical retriever has least to work with. Relevance is ordinary CWE equality. **This is the headline experiment.**

### Near-duplicates included

| retriever | queries | precision@1 | recall@1 | mrr@1 | precision@5 | recall@5 | mrr@5 | precision@10 | recall@10 | mrr@10 |
|---|---|---|---|---|---|---|---|---|---|---|
| dense | 167 | 0.3533 | 0.0010 | 0.3533 | 0.2419 | 0.0046 | 0.4296 | 0.2000 | 0.0073 | 0.4446 |
| bm25 | 167 | 0.3114 | 0.0010 | 0.3114 | 0.2347 | 0.0049 | 0.3974 | 0.2030 | 0.0084 | 0.4103 |
| random | 167 | 0.0479 | 0.0000 | 0.0479 | 0.0287 | 0.0002 | 0.0705 | 0.0293 | 0.0005 | 0.0820 |

### Near-duplicates excluded

| retriever | queries | precision@1 | recall@1 | mrr@1 | precision@5 | recall@5 | mrr@5 | precision@10 | recall@10 | mrr@10 |
|---|---|---|---|---|---|---|---|---|---|---|
| dense | 167 | 0.3353 | 0.0010 | 0.3353 | 0.2263 | 0.0044 | 0.4109 | 0.1916 | 0.0072 | 0.4271 |
| bm25 | 167 | 0.2874 | 0.0009 | 0.2874 | 0.2228 | 0.0048 | 0.3784 | 0.1934 | 0.0084 | 0.3921 |
| random | 167 | 0.0479 | 0.0000 | 0.0479 | 0.0287 | 0.0002 | 0.0705 | 0.0293 | 0.0005 | 0.0820 |

## Lexical-mismatch slice, pair-level (strict)

A stricter variant: relevance is restricted to same-CWE targets whose overlap with the query is itself in the bottom tercile (Jaccard <= 0.0840). Read this one with care. Ranking lexically similar matches first is correct behaviour, but under this definition it is punished, so a good retriever can score near zero while `random` scores above it. It is reported because it bounds how much of the result rests on shared wording, not because it ranks the retrievers.

### Near-duplicates included

| retriever | queries | precision@1 | recall@1 | mrr@1 | precision@5 | recall@5 | mrr@5 | precision@10 | recall@10 | mrr@10 |
|---|---|---|---|---|---|---|---|---|---|---|
| dense | 496 | 0.0020 | 0.0001 | 0.0020 | 0.0032 | 0.0001 | 0.0059 | 0.0056 | 0.0006 | 0.0095 |
| bm25 | 496 | 0.0020 | 0.0000 | 0.0020 | 0.0020 | 0.0002 | 0.0034 | 0.0014 | 0.0009 | 0.0036 |
| random | 496 | 0.0101 | 0.0000 | 0.0101 | 0.0085 | 0.0002 | 0.0177 | 0.0089 | 0.0005 | 0.0229 |

### Near-duplicates excluded

| retriever | queries | precision@1 | recall@1 | mrr@1 | precision@5 | recall@5 | mrr@5 | precision@10 | recall@10 | mrr@10 |
|---|---|---|---|---|---|---|---|---|---|---|
| dense | 496 | 0.0020 | 0.0001 | 0.0020 | 0.0032 | 0.0001 | 0.0059 | 0.0058 | 0.0007 | 0.0097 |
| bm25 | 496 | 0.0020 | 0.0000 | 0.0020 | 0.0020 | 0.0002 | 0.0034 | 0.0014 | 0.0009 | 0.0036 |
| random | 496 | 0.0101 | 0.0000 | 0.0101 | 0.0085 | 0.0002 | 0.0177 | 0.0089 | 0.0005 | 0.0229 |

## Head CWEs (top 10)

Queries whose primary CWE is among the most frequent classes in the corpus.

### Near-duplicates included

| retriever | queries | precision@1 | recall@1 | mrr@1 | precision@5 | recall@5 | mrr@5 | precision@10 | recall@10 | mrr@10 |
|---|---|---|---|---|---|---|---|---|---|---|
| dense | 207 | 0.6860 | 0.0010 | 0.6860 | 0.6203 | 0.0042 | 0.7630 | 0.5879 | 0.0079 | 0.7704 |
| bm25 | 207 | 0.6667 | 0.0009 | 0.6667 | 0.6309 | 0.0043 | 0.7529 | 0.5937 | 0.0080 | 0.7569 |
| random | 207 | 0.0580 | 0.0001 | 0.0580 | 0.0464 | 0.0003 | 0.0990 | 0.0469 | 0.0005 | 0.1211 |

### Near-duplicates excluded

| retriever | queries | precision@1 | recall@1 | mrr@1 | precision@5 | recall@5 | mrr@5 | precision@10 | recall@10 | mrr@10 |
|---|---|---|---|---|---|---|---|---|---|---|
| dense | 207 | 0.6377 | 0.0009 | 0.6377 | 0.5836 | 0.0040 | 0.7257 | 0.5618 | 0.0076 | 0.7346 |
| bm25 | 207 | 0.5894 | 0.0008 | 0.5894 | 0.5604 | 0.0038 | 0.6845 | 0.5256 | 0.0070 | 0.6901 |
| random | 207 | 0.0580 | 0.0001 | 0.0580 | 0.0464 | 0.0003 | 0.0990 | 0.0464 | 0.0005 | 0.1206 |

## Tail CWEs

All other queries. Fewer relevant targets exist per query, so recall ceilings are higher.

### Near-duplicates included

| retriever | queries | precision@1 | recall@1 | mrr@1 | precision@5 | recall@5 | mrr@5 | precision@10 | recall@10 | mrr@10 |
|---|---|---|---|---|---|---|---|---|---|---|
| dense | 293 | 0.4096 | 0.0043 | 0.4096 | 0.3167 | 0.0183 | 0.5026 | 0.2850 | 0.0307 | 0.5158 |
| bm25 | 293 | 0.4573 | 0.0055 | 0.4573 | 0.3386 | 0.0195 | 0.5387 | 0.2997 | 0.0346 | 0.5516 |
| random | 293 | 0.0102 | 0.0000 | 0.0102 | 0.0130 | 0.0002 | 0.0267 | 0.0150 | 0.0006 | 0.0361 |

### Near-duplicates excluded

| retriever | queries | precision@1 | recall@1 | mrr@1 | precision@5 | recall@5 | mrr@5 | precision@10 | recall@10 | mrr@10 |
|---|---|---|---|---|---|---|---|---|---|---|
| dense | 293 | 0.3549 | 0.0036 | 0.3549 | 0.2922 | 0.0176 | 0.4564 | 0.2652 | 0.0288 | 0.4697 |
| bm25 | 293 | 0.4027 | 0.0051 | 0.4027 | 0.3065 | 0.0190 | 0.4898 | 0.2751 | 0.0324 | 0.5038 |
| random | 293 | 0.0102 | 0.0000 | 0.0102 | 0.0130 | 0.0002 | 0.0267 | 0.0150 | 0.0006 | 0.0361 |

## Ablation: dense retrieval with and without severity metadata filtering

Subset: the 264 queries whose own severity is at least **HIGH**. `dense_severity_filtered` pushes `cvss_v31_severity >= HIGH` into the Chroma query. Relevance is still CWE equality, which severity does not determine, so the filter can only shrink the reachable pool.

Mean fraction of each query's relevant targets that survive the filter: **0.6139** -- this is the ceiling the filtered retriever is working against.

### Near-duplicates included

| retriever | queries | precision@1 | recall@1 | mrr@1 | precision@5 | recall@5 | mrr@5 | precision@10 | recall@10 | mrr@10 |
|---|---|---|---|---|---|---|---|---|---|---|
| dense | 264 | 0.5985 | 0.0028 | 0.5985 | 0.4955 | 0.0118 | 0.6761 | 0.4674 | 0.0194 | 0.6850 |
| dense_severity_filtered | 264 | 0.5795 | 0.0028 | 0.5795 | 0.4977 | 0.0108 | 0.6549 | 0.4576 | 0.0176 | 0.6634 |

### Near-duplicates excluded

| retriever | queries | precision@1 | recall@1 | mrr@1 | precision@5 | recall@5 | mrr@5 | precision@10 | recall@10 | mrr@10 |
|---|---|---|---|---|---|---|---|---|---|---|
| dense | 264 | 0.5455 | 0.0025 | 0.5455 | 0.4667 | 0.0107 | 0.6316 | 0.4436 | 0.0183 | 0.6404 |
| dense_severity_filtered | 264 | 0.5341 | 0.0024 | 0.5341 | 0.4652 | 0.0097 | 0.6137 | 0.4318 | 0.0164 | 0.6226 |

## How to read these tables

- `random` is the chance floor given the corpus's CWE skew, not a strawman: the top 10 CWEs are 40.8% of the corpus, so guessing scores above zero. Any retriever that does not clear it has learned nothing.
- Recall@k is bounded by k divided by the number of relevant records, which for a large CWE is in the hundreds. Low absolute recall is a property of the task; compare retrievers to each other, not to 1.0.
- Queries with no reachable relevant target under a given slice definition are excluded from that slice, so `queries` varies between tables.
