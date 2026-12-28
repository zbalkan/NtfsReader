# Performance

Measured on 27–28 December 2026 using .NET 10.0.16 and GitHub-hosted Windows and Linux runners. The final library revision is [`e5ab272`](https://github.com/zbalkan/NtfsReader/commit/e5ab2722a56a616e3f0dbb675991a71e5a95a0eb). All figures are medians, not throughput guarantees.

## Current implementation

[Qualification run 52309961847](https://github.com/zbalkan/NtfsReader/actions/runs/52309961847) measured the final library against experimental variants and an identical control. Each workload used 12 fresh processes per variant, query and consumer, with rotated execution order. The harness read synthetic NTFS images through a file-backed volume reader; OS caches were not explicitly flushed between trials.

The following results use unfiltered `GetNodes` on the corpus directory and access all returned full paths. Latency is in milliseconds. Scan, listing and first path access use the length consumer; the final repeat-hash column uses the independent hash consumer, which also hashes node metadata.

| Corpus / mode | OS | Returned paths | Scan | Listing | First paths | Repeat length | Repeat hash |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1M standard / Minimal | Windows | 1,002,001 | 990.64 | 190.97 | 342.75 | 11.00 | 51.27 |
| 1M standard / Minimal | Linux | 1,002,001 | 702.50 | 89.81 | 230.16 | 9.59 | 36.81 |
| 1M hardlink-heavy / All | Linux | 1,265,628 | 1539.42 | 235.12 | 398.33 | 41.64 | 82.46 |
| 60k directory-heavy / All | Linux | 67,501 | 182.23 | 19.56 | 43.71 | 2.14 | 3.97 |

Memory usage for the same length-consumer runs (MiB):

| Corpus / OS | Scan allocations | Scan + listing + first paths allocations | Retained managed memory | Peak working set | Repeat allocations |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1M standard / Windows | 309.6 | 463.2 | 319.2 | 435.2 | 0 |
| 1M standard / Linux | 309.6 | 463.2 | 319.2 | 408.0 | 0 |
| 1M hardlink-heavy / Linux | 654.4 | 863.7 | 462.5 | 676.7 | 26.7 |
| 60k directory-heavy / Linux | 32.5 | 43.5 | 25.7 | 82.3 | 0 |

Allocations are measured on the calling thread; retained memory is the managed heap increase measured after a full collection. Peak working set includes the runtime and benchmark process. Secondary hardlink paths can still allocate on repeated access. Standard scans made 4,377 reads (1,026,255,360 bytes); directory-heavy scans made 270 reads (69,201,408 bytes), and hardlink-heavy scans made 4,118 reads (1,040,204,288 bytes). Queries issued no additional image reads.

## Repeated path access

[Final attribution run 52324128576](https://github.com/zbalkan/NtfsReader/actions/runs/52324128576) measured the same final revision with default runtime settings, plus separate JIT experiments. On the million-file standard image, the benchmark enumerated the corpus and selected 500 paths containing the first corpus directory component. This is a whole-corpus enumeration and filter, not an indexed subtree lookup. The listing phase has already accessed the full paths.

| OS / consumer | Listing + first access (ms) | First access (µs) | Repeat (µs) | Sustained pass (µs) |
| --- | ---: | ---: | ---: | ---: |
| Windows / length | 469.47 | 290.3 | 81.6 | 9.87 |
| Windows / hash | 467.94 | 1548.2 | 109.2 | 26.62 |
| Linux / length | 444.39 | 259.3 | 63.6 | 10.16 |
| Linux / hash | 446.49 | 1474.2 | 99.4 | 27.51 |

Sustained values are medians of the per-process median of the final six 256-pass blocks, divided by 256. Path-access phases allocated zero bytes on the calling thread. All 2,304 process results across both qualification runs matched their paired result counts, fingerprints and scan I/O, including the experimental variants. Experimental filtered enumeration and secondary-link caching were excluded because they failed the no-regression criterion.

## Comparison with the original library

[Direct Windows comparison run 52104944388](https://github.com/zbalkan/NtfsReader/actions/runs/52104944388) tested the original [`75ca146`](https://github.com/zbalkan/NtfsReader/commit/75ca146ce8acd8d335fb9eedb30bfd4ae1c3987f) and [`250a585`](https://github.com/zbalkan/NtfsReader/commit/250a58556fe4def9be249cba4df01d9d10070e9c), whose production source is identical to the final library. Both ran on .NET 10.0.16, with five fresh processes per configuration and mode using NTFS virtual disks. All 60 results passed output verification. Values below show original → final; this is a separate benchmark and its absolute timings must not be mixed with the image-reader results above.

| Metric | 60k Minimal | 60k All | 1M Minimal | 1M All |
| --- | ---: | ---: | ---: | ---: |
| Scan (ms) | 219 → 266 | 222 → 267 | 3716 → 4022 | 3656 → 4020 |
| First full enumeration (ms) | 59.71 → 34.09 | 56.88 → 32.19 | 1215 → 393 | 1224 → 389 |
| Scan + first enumeration (ms) | 280 → 300 | 279 → 300 | 5003 → 4387 | 4897 → 4417 |
| Warm listing (ms) | 19.30 → 3.16 | 20.33 → 2.12 | 512 → 53.67 | 492 → 52.75 |
| 500-file subtree (ms) | 13.229 → 0.429 | 12.806 → 0.393 | 167.476 → 0.623 | 175.821 → 0.607 |
| Repeated full paths (ms) | 0.382 → 1.151 | 0.351 → 1.126 | 12.333 → 17.656 | 12.030 → 17.414 |
| Combined allocations (MiB) | 63.8 → 26.1 | 67.5 → 35.8 | 1055.9 → 447.9 | 1117.7 → 606.6 |
| Retained after scan (MiB) | 4.7 → 9.7 | 6.5 → 13.6 | 76.9 → 166.1 | 107.9 → 231.0 |
| Retained after full paths (MiB) | 13.9 → 17.9 | 15.7 → 21.8 | 230.1 → 303.8 | 261.1 → 368.8 |

At one million files, first full enumeration is about 68% lower in latency, warm listing about 89% lower in latency and indexed subtree lookup about 270–290 times faster. Combined scan and enumeration allocations fall by 46–58%. The trade-offs are slower initial scans, higher retained memory and slower repeated full-path access than the original library. Comparisons are ratios of medians from this run.

These synthetic results do not establish native live-volume, VSS, fragmented-stream or physical storage performance. Linux measurements exercise the parser and image reader, not the Windows-only public volume-opening API.
