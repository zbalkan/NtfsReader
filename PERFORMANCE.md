# Performance

The original NtfsReader revision scanned the MFT and reconstructed paths while searching the node array. The current library validates more metadata, builds directory and name indexes during construction, and caches paths lazily. These changes trade construction time and retained memory for faster queries and fewer temporary allocations. The move to .NET 10 also changes runtime performance.

The following measurements compare the original source at [`75ca146`](https://github.com/zbalkan/NtfsReader/commit/75ca146ce8acd8d335fb9eedb30bfd4ae1c3987f) with the current indexed source at [`f743b39`](https://github.com/zbalkan/NtfsReader/commit/f743b39e0d5b169a19545e80dc0ec3dc14590878), using three configurations:

| Configuration | Library target | Application runtime |
| --- | --- | --- |
| A: original | .NET Standard 2.0 | .NET 8.0.34 |
| B: original | .NET Standard 2.0 | .NET 10.0.16 |
| C: indexed baseline | .NET 10 for Windows | .NET 10.0.16 |

A to B measures the effect of changing the application runtime on the original code. B to C measures the combined library and library-target changes on the same runtime. A to C is the overall comparison. The original revision did not prescribe a runtime, so .NET 8 is a reference configuration, not a reconstruction of its historical deployment.

## Method

The [benchmark workflow](https://github.com/zbalkan/NtfsReader/actions/runs/52093414372) ran on Windows Server 2025 GitHub-hosted runners on 27 December 2026. Each scale used a dedicated NTFS virtual disk containing one-byte files in directories of 500 files. Both source revisions were checked out unchanged and built with an identical external measurement program. For each scale and retrieval mode, five fresh processes per configuration ran in rotated order against the same volume; OS disk caches were not flushed between trials. All 60 trials passed file-count, path-fingerprint, file-size and subtree-count verification.

The tables report medians, in milliseconds or MiB. Percentage columns are relative changes, with negative values indicating reduced latency or memory use. Full enumeration includes the first listing and access to every returned full path. Repeated paths access the same wrappers again; warm listing and subtree query request new lists. Combined values are medians of per-trial scan plus first full enumeration. Allocation counters measure total managed allocations during the relevant operation; retained memory is the managed heap estimate after a forced collection relative to the pre-scan baseline, not process working set. Different scales ran on separate runners, so compare configurations within each scale.

## 60,000 files (60,121 corpus nodes)

### Minimal

| Metric | A: old / .NET 8 | B: old / .NET 10 | C: indexed baseline / .NET 10 | Runtime (B/A) | Library (C/B) | Overall (C/A) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Scan latency (ms) | 292.067 | 275.952 | 382.923 | -5.5% | +38.8% | +31.1% |
| First full enumeration (ms) | 79.583 | 80.246 | 44.975 | +0.8% | -44.0% | -43.5% |
| Scan + first full enumeration (ms) | 371.649 | 357.349 | 429.714 | -3.8% | +20.3% | +15.6% |
| Warm listing (ms) | 27.052 | 27.036 | 3.601 | -0.1% | -86.7% | -86.7% |
| 500-file subtree query (ms) | 19.395 | 20.738 | 0.524 | +6.9% | -97.5% | -97.3% |
| Repeated paths (ms) | 0.529 | 0.573 | 1.452 | +8.3% | +153.5% | +174.6% |
| Scan allocations (MiB) | 9.58 | 9.58 | 17.31 | 0.0% | +80.7% | +80.7% |
| First full enumeration allocations (MiB) | 54.21 | 54.21 | 8.80 | 0.0% | -83.8% | -83.8% |
| Combined allocations (MiB) | 63.79 | 63.79 | 26.11 | 0.0% | -59.1% | -59.1% |
| Retained after scan (MiB) | 4.65 | 4.65 | 9.66 | 0.0% | +107.8% | +107.8% |
| Retained after paths (MiB) | 13.86 | 13.86 | 17.93 | 0.0% | +29.4% | +29.4% |

### All

| Metric | A: old / .NET 8 | B: old / .NET 10 | C: indexed baseline / .NET 10 | Runtime (B/A) | Library (C/B) | Overall (C/A) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Scan latency (ms) | 285.129 | 280.323 | 386.658 | -1.7% | +37.9% | +35.6% |
| First full enumeration (ms) | 75.398 | 76.134 | 42.340 | +1.0% | -44.4% | -43.8% |
| Scan + first full enumeration (ms) | 365.407 | 357.502 | 428.538 | -2.2% | +19.9% | +17.3% |
| Warm listing (ms) | 28.042 | 29.669 | 2.577 | +5.8% | -91.3% | -90.8% |
| 500-file subtree query (ms) | 19.111 | 20.638 | 0.475 | +8.0% | -97.7% | -97.5% |
| Repeated paths (ms) | 0.454 | 0.436 | 1.446 | -3.9% | +231.9% | +218.8% |
| Scan allocations (MiB) | 13.30 | 13.30 | 26.97 | 0.0% | +102.8% | +102.8% |
| First full enumeration allocations (MiB) | 54.21 | 54.21 | 8.80 | 0.0% | -83.8% | -83.8% |
| Combined allocations (MiB) | 67.51 | 67.51 | 35.78 | 0.0% | -47.0% | -47.0% |
| Retained after scan (MiB) | 6.52 | 6.52 | 13.56 | 0.0% | +108.0% | +108.0% |
| Retained after paths (MiB) | 15.73 | 15.73 | 21.84 | 0.0% | +38.8% | +38.8% |

## 1,000,000 files (1,002,001 corpus nodes)

### Minimal

| Metric | A: old / .NET 8 | B: old / .NET 10 | C: indexed baseline / .NET 10 | Runtime (B/A) | Library (C/B) | Overall (C/A) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Scan latency (ms) | 3500.382 | 3512.932 | 3727.166 | +0.4% | +6.1% | +6.5% |
| First full enumeration (ms) | 728.207 | 759.514 | 330.483 | +4.3% | -56.5% | -54.6% |
| Scan + first full enumeration (ms) | 4218.809 | 4270.915 | 4055.338 | +1.2% | -5.0% | -3.9% |
| Warm listing (ms) | 297.470 | 294.491 | 90.663 | -1.0% | -69.2% | -69.5% |
| 500-file subtree query (ms) | 115.332 | 109.983 | 0.579 | -4.6% | -99.5% | -99.5% |
| Repeated paths (ms) | 5.413 | 5.460 | 9.540 | +0.9% | +74.7% | +76.2% |
| Scan allocations (MiB) | 153.24 | 153.24 | 301.96 | 0.0% | +97.1% | +97.1% |
| First full enumeration allocations (MiB) | 902.70 | 902.70 | 145.92 | 0.0% | -83.8% | -83.8% |
| Combined allocations (MiB) | 1055.94 | 1055.94 | 447.88 | 0.0% | -57.6% | -57.6% |
| Retained after scan (MiB) | 76.92 | 76.92 | 166.05 | 0.0% | +115.9% | +115.9% |
| Retained after paths (MiB) | 230.08 | 230.08 | 303.96 | 0.0% | +32.1% | +32.1% |

### All

| Metric | A: old / .NET 8 | B: old / .NET 10 | C: indexed baseline / .NET 10 | Runtime (B/A) | Library (C/B) | Overall (C/A) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Scan latency (ms) | 3582.324 | 3588.774 | 3834.011 | +0.2% | +6.8% | +7.0% |
| First full enumeration (ms) | 722.998 | 756.557 | 317.823 | +4.6% | -58.0% | -56.0% |
| Scan + first full enumeration (ms) | 4310.449 | 4343.952 | 4154.684 | +0.8% | -4.4% | -3.6% |
| Warm listing (ms) | 293.980 | 291.746 | 91.709 | -0.8% | -68.6% | -68.8% |
| 500-file subtree query (ms) | 119.963 | 104.956 | 0.566 | -12.5% | -99.5% | -99.5% |
| Repeated paths (ms) | 5.485 | 5.275 | 9.384 | -3.8% | +77.9% | +71.1% |
| Scan allocations (MiB) | 215.00 | 214.99 | 460.69 | 0.0% | +114.3% | +114.3% |
| First full enumeration allocations (MiB) | 902.70 | 902.70 | 145.92 | 0.0% | -83.8% | -83.8% |
| Combined allocations (MiB) | 1117.69 | 1117.69 | 606.61 | 0.0% | -45.7% | -45.7% |
| Retained after scan (MiB) | 107.92 | 107.92 | 230.99 | 0.0% | +114.0% | +114.0% |
| Retained after paths (MiB) | 261.08 | 261.08 | 368.90 | 0.0% | +41.3% | +41.3% |

## Historical comparison interpretation

On .NET 10, the indexed baseline reduces first full enumeration latency by 44% at 60,000 files and 57–58% at one million files. At one million files, combined scan and first enumeration latency falls by 4–5%, full enumeration allocations fall by 84%, and the 500-file subtree query is about 185–190 times faster. The original implementation on .NET 10 does not show comparable query improvements relative to .NET 8.

The trade-off is higher initial scan latency, scan allocations and retained managed memory, as well as slower repeated access to already materialised paths. At one million files, initial scans are 6–7% slower and retained scan memory is approximately 2.1 times larger on the same runtime. The indexed code performs additional validation and retains indexes, so these are not identical internal workloads. The improvement is most relevant to applications that query a scanned volume repeatedly.

These synthetic results do not establish live-volume, fragmented-stream, snapshot or real storage-device performance. The benchmark program and raw trial logs are available on the [temporary benchmark branch](https://github.com/zbalkan/NtfsReader/tree/bench/historical-performance) and in the [CI run](https://github.com/zbalkan/NtfsReader/actions/runs/52093414372), respectively.

## Rejected primary-path experiment

The experimental primary-path optimisation at [`02a7001`](https://github.com/zbalkan/NtfsReader/commit/02a70018d52fcfa7a5c58f2447f3d104682ad801) accesses cached paths directly rather than resolving the primary link on every request. It did not increase wrapper size or scan allocations, but was rejected because it increased measured listing latency. The current library retains the earlier implementation. The [qualification run](https://github.com/zbalkan/NtfsReader/actions/runs/52104944388) repeated the Windows virtual-disk method with the original revision, the preceding master revision (`250a585`) and the optimised source, all on .NET 10. All 60 trials passed output verification. Compare only within this run, not across the historical tables above.

| Files | Mode | Original repeated paths (ms) | Prior master (ms) | Optimised (ms) | Change vs prior master | Change vs original |
| ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 60,000 | Minimal | 0.382 | 1.152 | 0.424 | -63.2% | +11.0% |
| 60,000 | All | 0.351 | 1.126 | 0.409 | -63.7% | +16.4% |
| 1,000,000 | Minimal | 12.333 | 17.656 | 12.926 | -26.8% | +4.8% |
| 1,000,000 | All | 12.030 | 17.414 | 12.325 | -29.2% | +2.5% |

| Latency change vs prior master | 60k Minimal | 60k All | 1M Minimal | 1M All |
| --- | ---: | ---: | ---: | ---: |
| Initial scan | +0.2% | +0.9% | -0.4% | +0.3% |
| First full enumeration | +1.5% | +1.5% | +3.0% | -1.8% |
| Warm listing | +0.7% | +7.0% | +4.6% | +1.3% |
| Scan allocations | 0.0% | 0.0% | 0.0% | 0.0% |
| Retained after scan | 0.0% | 0.0% | 0.0% | 0.0% |

Although repeated-path latency improved, warm listing increased by up to 7.0% and first full enumeration by up to 3.0%. The experiment did not meet the no-regression criterion and is not included in the current library. CPU time and filesystem-call counts were not measured in this experiment.
