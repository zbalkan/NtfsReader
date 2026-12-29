# Performance

The accepted production baseline is [`641ad93`](https://github.com/zbalkan/NtfsReader/commit/641ad93e64b8a54c2be2fcc46147fffbc222a1f9). The experimental programme concluded on 29 December 2026 without integrating further production changes.

## Current implementation

[Qualification run 52488137784](https://github.com/zbalkan/NtfsReader/actions/runs/52488137784) measured master, an identical control and an experimental candidate on .NET 10.0.16 with GitHub-hosted Windows and Linux runners. All eight configurations completed; all 1,440 process results (480 paired scenario groups) passed identity checks, including hardlink fingerprints and scan I/O. Only master values are reported below. Each scenario uses 12 fresh processes per variant with rotated order. The fixtures are synthetic NTFS images read through a file-backed volume reader; OS caches were not explicitly flushed.

### Whole-corpus enumeration

Unfiltered `GetNodes` on the corpus directory, followed by full-path access. Median times in milliseconds; scan, listing and first path access use the length consumer, with repeat hash measured separately.

| Corpus / mode | OS | Returned paths | Scan | Listing | First paths | Repeat length | Repeat hash |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1M standard / Minimal | Windows | 1,002,001 | 984.74 | 135.32 | 343.77 | 14.95 | 53.16 |
| 1M standard / Minimal | Linux | 1,002,001 | 845.81 | 145.12 | 352.16 | 9.49 | 50.90 |
| 1M standard / All | Windows | 1,002,001 | 1031.95 | 104.55 | 246.25 | 10.66 | 44.77 |
| 1M standard / All | Linux | 1,002,001 | 897.63 | 46.30 | 277.71 | 12.69 | 47.62 |
| 1M hardlink-heavy / All | Linux | 1,265,628 | 1077.89 | 83.29 | 241.57 | 40.66 | 81.90 |
| 60k wide / All | Linux | 60,002 | 111.11 | 10.09 | 32.34 | 1.13 | 2.66 |
| 60k directory-heavy / All | Linux | 67,501 | 94.44 | 12.59 | 24.49 | 1.39 | 2.47 |
| 60k sparse / All | Linux | 15,121 | 65.53 | 8.59 | 9.51 | 0.35 | 0.77 |

Memory in MiB, from the length-consumer runs:

| Corpus / mode | OS | Scan allocations | Scan + listing + first paths allocations | Retained managed memory | Peak working set | Repeat allocations |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 1M standard / Minimal | Windows | 309.59 | 463.14 | 319.22 | 498.40 | 0.00 |
| 1M standard / Minimal | Linux | 309.59 | 463.14 | 319.22 | 462.48 | 0.00 |
| 1M standard / All | Windows | 468.34 | 621.88 | 384.16 | 592.85 | 0.00 |
| 1M standard / All | Linux | 468.33 | 621.88 | 384.16 | 592.15 | 0.00 |
| 1M hardlink-heavy / All | Linux | 654.39 | 863.66 | 462.47 | 636.39 | 26.70 |
| 60k wide / All | Linux | 30.26 | 39.50 | 22.96 | 81.22 | 0.00 |
| 60k directory-heavy / All | Linux | 32.47 | 43.51 | 25.76 | 85.83 | 0.00 |
| 60k sparse / All | Linux | 10.72 | 13.05 | 9.45 | 57.35 | 0.00 |

Allocations are measured on the calling thread; retained memory is the managed heap increase after collection, including retained paths. Peak working set includes the runtime and benchmark process. Secondary hardlink paths can still allocate on repeat. Standard scans made 4,233 reads (1,026,249,728 bytes); hardlink-heavy scans made 4,118 (1,040,204,288 bytes), wide 268 (61,523,968 bytes), directory-heavy 270 (69,201,408 bytes), and sparse 255 (61,518,336 bytes). Queries issued no additional image reads.

### Indexed queries

Subtree time is the median of one lookup after the exact, case-folded and missing lookup phases. Sustained values are medians of the per-process median of the final six blocks, divided by the number of operations per block. The path column is per pass over the selected paths, not per path.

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

[Original filtering benchmark 52401595879](https://github.com/zbalkan/NtfsReader/actions/runs/52401595879) measured selective whole-corpus queries across eight configurations and both consumers. The metadata predicate reduced query latency by approximately 9–75% and query allocations by 95–99%. For the Linux All standard fixture (length consumer), the query fell from 127.46 to 34.67 ms and allocations from 62.07 to 0.71 MiB. The hardlink-heavy length query fell from 180.07 to 61.37 ms, with 90.35 to 1.42 MiB allocated.

All-match predicates may regress cold path access (up to 32.94% in the original Windows Minimal benchmark). As above, collection diagnostics showed sensitivity to forced GC; these are accepted trade-offs for callers who opt into filtering, not evidence that every filtered query is faster. The original overload remains available for unfiltered enumeration. No adaptive capacity reservation was integrated.

## Comparison with the original library

[Direct Windows comparison run 52104944388](https://github.com/zbalkan/NtfsReader/actions/runs/52104944388) compared [`75ca146`](https://github.com/zbalkan/NtfsReader/commit/75ca146ce8acd8d335fb9eedb30bfd4ae1c3987f) with [`250a585`](https://github.com/zbalkan/NtfsReader/commit/250a58556fe4def9be249cba4df01d9d10070e9c), whose production source remains identical to the accepted library. Five fresh processes per configuration and mode on .NET 10.0.16 used NTFS virtual disks; all 60 results passed output verification. Original → accepted, one-million-file results:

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

The experiments assessed whether these costs could be reduced without sacrificing the established query benefits, correctness or API compatibility. None of the tested alternatives demonstrated a consistent improvement across the required workload and consumer matrix without another regression. Further complexity was therefore not justified. The historical regressions are consciously accepted against the original implementation; strict no-regression remains the criterion for changes to existing operations against the accepted master baseline. The explicitly approved optional filtering overload is a separate API trade-off. This distinction does not retroactively label the historical comparison a no-regression pass.

These are separate benchmark measurements, not directly comparable with the file-backed image timings above.

Synthetic results do not establish native live-volume, VSS, fragmented-stream or physical storage performance. Linux measurements exercise the parser and image reader, not the Windows-only public volume-opening API.
