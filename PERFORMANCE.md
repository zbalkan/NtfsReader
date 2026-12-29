# Performance

The latest performance-qualified production source is [`c5d6e5f`](https://github.com/zbalkan/NtfsReader/commit/c5d6e5f00058345a77fc2cb68a3945293f425ffb), including the optional metadata predicate overload. The experimental programme concluded on 29 December 2026. The previous indexed baseline was [`641ad93`](https://github.com/zbalkan/NtfsReader/commit/641ad93e64b8a54c2be2fcc46147fffbc222a1f9).

## Latest measured implementation

[Final isolation run 52502205373](https://github.com/zbalkan/NtfsReader/actions/runs/52502205373) measured candidate, pinned master and identical control on .NET 10.0.16 with GitHub-hosted Windows and Linux runners. All eight configurations completed; all 1,152 results (384 three-way matched groups) passed identity checks, including hardlink fingerprints and scan I/O. Candidate medians are reported below. Each scenario uses 12 fresh processes per variant with rotated order. The fixtures are synthetic NTFS images read through a file-backed volume reader; OS caches were not explicitly flushed.

### Whole-corpus enumeration

Unfiltered `GetNodes` on the corpus directory, followed by full-path access. Median times in milliseconds; scan, listing and first path access use the length consumer, with repeat hash measured separately.

| Corpus / mode | OS | Returned paths | Scan | Listing | First paths | Repeat length | Repeat hash |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1M standard / Minimal | Windows | 1,002,001 | 1065.11 | 70.14 | 344.03 | 15.04 | 53.45 |
| 1M standard / Minimal | Linux | 1,002,001 | 895.29 | 107.45 | 326.29 | 10.53 | 50.74 |
| 1M standard / All | Windows | 1,002,001 | 1162.01 | 95.94 | 320.00 | 10.65 | 51.25 |
| 1M standard / All | Linux | 1,002,001 | 948.48 | 55.61 | 237.60 | 11.08 | 44.30 |
| 1M hardlink-heavy / All | Linux | 1,265,628 | 1682.61 | 63.96 | 365.97 | 44.10 | 87.00 |
| 60k wide / All | Linux | 60,002 | 110.84 | 8.41 | 30.41 | 0.98 | 2.67 |
| 60k directory-heavy / All | Linux | 67,501 | 118.13 | 9.61 | 33.08 | 1.17 | 3.18 |
| 60k sparse / All | Linux | 15,121 | 50.06 | 6.47 | 7.77 | 0.29 | 0.61 |

Memory in MiB, from the length-consumer runs:

| Corpus / mode | OS | Scan allocations | Scan + listing + first and repeat paths allocations | Retained managed memory | Peak working set | Repeat allocations |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 1M standard / Minimal | Windows | 309.59 | 463.14 | 319.19 | 427.58 | 0.00 |
| 1M standard / Minimal | Linux | 309.59 | 463.14 | 319.19 | 408.22 | 0.00 |
| 1M standard / All | Windows | 468.34 | 621.89 | 384.13 | 558.94 | 0.00 |
| 1M standard / All | Linux | 468.33 | 621.88 | 384.13 | 544.12 | 0.00 |
| 1M hardlink-heavy / All | Linux | 654.39 | 890.36 | 462.47 | 680.24 | 26.70 |
| 60k wide / All | Linux | 30.26 | 39.50 | 22.94 | 76.13 | 0.00 |
| 60k directory-heavy / All | Linux | 32.47 | 43.52 | 25.74 | 79.34 | 0.00 |
| 60k sparse / All | Linux | 10.72 | 13.05 | 9.44 | 55.85 | 0.00 |

Allocations are measured on the calling thread; retained memory is the managed heap increase after collection, including retained paths. Peak working set includes the runtime and benchmark process. Secondary hardlink paths can still allocate on repeat. Standard scans made 4,233 reads (1,026,249,728 bytes); hardlink-heavy scans made 4,118 (1,040,204,288 bytes), wide 268 (61,523,968 bytes), directory-heavy 270 (69,201,408 bytes), and sparse 255 (61,518,336 bytes). Queries issued no additional image reads.

### Indexed queries

These historical indexed-query figures are from [run 52488137784](https://github.com/zbalkan/NtfsReader/actions/runs/52488137784), before the optional overload was restored; the isolation benchmark did not repeat the sustained exact/missing lookup phases. Subtree time is the median of one lookup after the exact, case-folded and missing lookup phases. Sustained values are medians of the per-process median of the final six blocks, divided by the number of operations per block. The path column is per pass over the selected paths, not per path.

| Corpus / mode | OS | Subtree paths | Subtree (ms) | Exact (µs/op) | Missing (µs/op) | Repeated paths (µs/pass) |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 1M standard / Minimal | Windows | 501 | 0.313 | 6.82 | 6.14 | 11.13 |
| 1M standard / Minimal | Linux | 501 | 0.228 | 16.75 | 12.71 | 17.42 |
| 1M standard / All | Windows | 501 | 0.238 | 5.42 | 4.96 | 10.19 |
| 1M standard / All | Linux | 501 | 0.160 | 5.10 | 4.66 | 8.52 |
| 1M hardlink-heavy / All | Linux | 129 | 0.100 | 12.36 | 9.15 | 8.48 |
| 60k wide / All | Linux | 60,001 | 10.408 | 5.09 | 4.95 | 8.73 |
| 60k directory-heavy / All | Linux | 9 | 0.289 | 8.11 | 8.24 | 6.76 |
| 60k sparse / All | Linux | 126 | 0.306 | 11.07 | 10.20 | 10.45 |

### Qualification decision

The final experiments on [leaf lookup](https://github.com/zbalkan/NtfsReader/actions/runs/52488128128) and [index link counting](https://github.com/zbalkan/NtfsReader/actions/runs/52488137784) were not integrated: completed paired measurements showed smaller-subtree and cold-path regressions, respectively. [Metadata filtering diagnostics](https://github.com/zbalkan/NtfsReader/actions/runs/52488230095) found that forced collection between query and path consumption affected the cold phase. On Windows Minimal, all-match cold path latency regressed 14.60% (length) and 13.07% (hash) with forced collection, but improved 6.90% and 1.62% without it. This is diagnostic evidence, not full qualification. Earlier filtering, cache and data-structure alternatives also failed strict no-regression qualification. The original single-argument `GetNodes` implementation and runtime defaults remain unchanged. After the experiment programme closed, the optional metadata predicate overload was approved explicitly, with its documented trade-offs; the obsolete `GetNodesParallel` alias was removed.

### Optional metadata filtering

The approved overload is `GetNodes(string rootPath, Func<string?, Attributes, ulong, bool> predicate)`. It resolves the root first, evaluates the predicate per entry, and creates wrappers only for matches. It does not prune descendants or reduce the initial MFT scan.

[Final filtering benchmark 52493944898](https://github.com/zbalkan/NtfsReader/actions/runs/52493944898) compared the accepted source with master and identical control. All 4,608 results passed identity checks. Selective whole-corpus queries (length consumer; median milliseconds and paired median changes):

| Corpus / mode | OS | Query (ms), master → candidate | Query change | Query allocations change |
| --- | --- | ---: | ---: | ---: |
| 1M standard / Minimal | Windows | 171.38 → 42.40 | -75.02% | -98.85% |
| 1M standard / Minimal | Linux | 122.41 → 34.59 | -72.30% | -98.86% |
| 1M standard / All | Windows | 121.61 → 31.39 | -74.07% | -98.86% |
| 1M standard / All | Linux | 183.54 → 44.30 | -75.85% | -98.85% |
| 1M hardlink-heavy / All | Linux | 232.20 → 65.81 | -71.44% | -98.43% |
| 60k wide / All | Linux | 13.42 → 10.39 | -22.52% | -98.68% |
| 60k directory-heavy / All | Linux | 11.37 → 9.01 | -20.13% | -99.14% |
| 60k sparse / All | Linux | 10.39 → 9.55 | -8.98% | -95.13% |

Across both consumers, selective query latency decreased 8.98–75.85%, combined query and path latency 5.75–68.42%, end-to-end latency 1.31–12.64%, query allocations 95.13–99.14%, and peak working set 0.37–15.07%. All-match predicates can instead increase first-path latency (up to 24.80% in the final benchmark); the original overload remains preferable for unfiltered enumeration.

The final isolation run showed no systematic existing-API latency regression: paired median end-to-end changes ranged from −5.28% to +2.11% (identical control −8.46% to +2.18%), with retained managed memory after paths −0.031% to 0%. Repeat length access on Linux Standard All was 9.63 → 11.08 ms (+14.42% paired), but was slower than control in only seven of 12 trials. The Windows Standard All subtree hash peak working set increased by a paired median 268 KiB (+0.059%), in all 12 trials against master. This small, observed process-memory cost is explicitly accepted in exchange for the optional selective-query benefits; it is not a strict zero-regression pass. No gates were changed.

The additional `GetNodes(string, Func<INode, bool>)` overload is intended for filters requiring full node metadata. It allocates a wrapper per visited path but retains only matches in the result list; it does not change MFT scanning, traversal or lazy path construction. The selective-query allocation reductions above refer to the metadata-only overload, not the node predicate. The node predicate has not been independently performance-qualified.

## Comparison with the original library

[Direct Windows comparison run 52104944388](https://github.com/zbalkan/NtfsReader/actions/runs/52104944388) compared [`75ca146`](https://github.com/zbalkan/NtfsReader/commit/75ca146ce8acd8d335fb9eedb30bfd4ae1c3987f) with [`250a585`](https://github.com/zbalkan/NtfsReader/commit/250a58556fe4def9be249cba4df01d9d10070e9c), whose production source was identical to the previous accepted baseline. Five fresh processes per configuration and mode on .NET 10.0.16 used NTFS virtual disks; all 60 results passed output verification. Original → accepted, one-million-file results:

| Metric | Minimal | All |
| --- | ---: | ---: |
| Scan (ms) | 3716 → 4022 | 3656 → 4020 |
| First full enumeration (ms) | 1215 → 393 | 1224 → 389 |
| Scan + first enumeration (ms) | 5003 → 4387 | 4897 → 4417 |
| Warm listing (ms) | 512 → 53.67 | 492 → 52.75 |
| 500-file subtree (ms) | 167.476 → 0.623 | 175.821 → 0.607 |
| Repeated full paths (ms) | 12.333 → 17.656 | 12.030 → 17.414 |
| Combined allocations (MiB) | 1055.9 → 447.9 | 1117.7 → 606.6 |
| Retained after scan (MiB) | 76.9 → 166.1 | 107.9 → 231.0 |
| Retained after full paths (MiB) | 230.1 → 303.8 | 261.1 → 368.8 |

### Accepted trade-offs and justification

Master was selected as the production baseline, not because it is faster in every scenario, but because it offers the preferred balance of correctness, query performance and implementation complexity. The indexed hierarchy enables direct root-scoped traversal, preserves hardlink paths and supports repeated queries without rereading the image. This requires upfront construction work and additional retained state.

The direct comparison at one million files shows why this trade-off was accepted: first full enumeration is about 68% faster, warm listing about 89% faster, and a 500-file subtree query is approximately 270–290 times faster. Combined scan and first enumeration latency falls by about 10–12%, while combined allocations fall by 46–58%. These gains align with the intended use of the library: scan once, then retrieve relevant subsets or perform multiple queries.

The cost is explicit: initial scans are approximately 8–10% slower, retained memory after scanning is more than twice that of the original implementation, and repeated full-path access is approximately 43–45% slower. At 60k files, combined scan and first enumeration also increased from 280 to 300 ms (Minimal) and from 279 to 300 ms (All). Consequently, the original implementation can be preferable for small, single-pass workloads or where retained memory is the dominant constraint. No universal performance improvement is claimed.

The experiments assessed whether these costs could be reduced without sacrificing the established query benefits, correctness or API compatibility. None of the tested alternatives demonstrated a consistent improvement across the required workload and consumer matrix without another regression. Further complexity was therefore not justified. The historical regressions are consciously accepted against the original implementation; strict no-regression remains the criterion for changes to existing operations against the accepted master baseline. The explicitly approved optional filtering overload and its measured residual working-set increase are a separate, recorded exception. This distinction does not retroactively label the historical comparison a no-regression pass.

These are separate benchmark measurements, not directly comparable with the file-backed image timings above.

## Cross-platform support

The [`3300585`](https://github.com/zbalkan/NtfsReader/commit/3300585cf09b3f7bb4d48633f57c1cb75ea33090) change exposes the existing parser through `OpenImage` and targets `net10.0`. [Cross-platform correctness qualification 52507846755](https://github.com/zbalkan/NtfsReader/actions/runs/52507846755) passed on Windows (109 passed, 1 platform skip), Ubuntu (108 passed, 2 platform skips) and macOS (108 passed, 2 platform skips). Native volume access remains Windows-only.

This qualification establishes correctness, not a new performance baseline. The measurements above used the internal file-backed source on Windows and Linux; the public factory and macOS have not been independently benchmarked. Synthetic results do not establish native live-volume, VSS, fragmented-stream or physical storage performance.
