# Wave 5 — independent JPEG evidence and low-allocation selection

## Scope and reproducibility

This wave adds an offline benchmark adapter for the [NIST CFReDS file-carving corpus](https://cfreds-archive.nist.gov/FileCarving/index.html), an independent exact-byte scorer and a paired recovery runner. The original NIST files and disk images were not acquired: the archive returned HTTP 403 to the local download client. No original-CFReDS score is claimed; the adapter was exercised on explicitly generated synthetic controls. Do not treat a synthetic layout as an independent public corpus.

The [official image layout](https://cfreds-archive.nist.gov/FileCarving/ImageLayouts.htm) and [original file inventory](https://cfreds-archive.nist.gov/FileCarving/TestFiles/index.html) specify cases L0 (contiguous), L2 (reordered segments), L3 (missing tail) and L4 (nested JPEG). The adapter extracts contiguous sector-aligned windows from supplied raw images, with unchanged bytes and offsets relative to the window. It does not reconstruct the drive in logical order or pass expected offsets to the recovery engine. The four planned windows are 69,120, 69,120, 38,400 and 130,560 bytes. An optional trusted digest file pins both originals and entire decompressed disk images; without trusted pins, layout and byte checks alone do not authenticate provenance. No source media is modified or included in the repository.

The scorer uses an independent length and SHA-256 multiset, counts duplicate and unexpected exports separately, and checks whether a known partial was accurately declared. It refuses overlapping, unstable, linked or unbounded input trees. An unexpected export is not necessarily a false recovered file outside the known target inventory. Structural validity, an image that displays and an exact original are distinct evidence levels.

On Windows, with local official inputs if independently obtained:

```powershell
python -B tests/nist_graphic_corpus.py --source-dir INPUT --output-dir .build/cfreds-verified --pins TRUSTED_DIGESTS.json
python -B tests/nist_graphic_benchmark.py --manifest .build/cfreds-verified/manifest.json --report .build/cfreds-paired.json
```

The benchmark uses two pinned Git revisions (90b2594 and e9e1cc7), the same regular-file bytes, managed ExtraPhotoSearch and Python fragmented_photos recovery entrypoints, and default configuration (native opt-ins off). It is not a GUI, installed product, whole-device, or Rust throughput benchmark. Source hashes are checked before/after, engine-declared output categories are projected before scoring, and a blocked/limited stage is not a zero score.

## Actual synthetic controls

[Machine-readable scoped receipt](../../tests/benchmarks/nist-graphic-synthetic-control.json) records both pinned revisions, seven synthetic windows and their manifest/expected/export digests, with identical score objects across revisions.

| Control | Baseline 90b2594 | Reference e9e1cc7 |
|---|---:|---:|
| Independent generated contiguous JPEG | 1/1 exact | 1/1 exact |
| Generated missing-tail JPEG | 0/1 exact partial, 0 full candidates | Same |
| Generated JPEG with 4 KiB gap | 0/1 exact, 1 nonmatching structural candidate | Same |
| Adapter synthetic L0/L2/L4 | 4/4 exact full target occurrences | 4/4 |
| Adapter synthetic L3 | 0/1 exact partial, 0 full candidates | Same |
| Adapter synthetic complete-output precision (target scoped) | 4/5, 1 unexpected, 0 duplicates | Same |

On the independent gap control, the original is 2,356 bytes, while the managed contiguous stage outputs a 6,452-byte structural candidate containing the 4,096-byte gap; the report labels it byte-offset-structural, not an exact original. The independent scorer preserves the deficit rather than elevating the candidate. This negative outcome remains a separate future recovery problem; the engine was not tuned against this test. Synthetic L2 additionally produced a nonmatching contiguous candidate alongside the exact fragmented result. There is no competitor or full-product superiority claim.

## Results UI

Selection-count refresh no longer builds a catalog-sized HashSet for each single visible checkbox change. It retains two integers per filter snapshot, preserves hidden selections and distinct ordinal paths, and recalculates on filter/page/bulk changes. In a bounded .NET Framework x64 single-process control of 10,000 synthetic paths and 100 single-checkbox changes, cumulative allocations for the selection-count calculation after initial capture were 67,334,400 → 0 bytes; initial capture costs approximately 673 KB in both implementations. There are no retained path collections in the new snapshot. This is not a zero-allocation claim for grid controls or the entire application.

The standalone count/real never-shown form test passed 3,474 assertions covering 121 rows, two pages, hidden marks, all/clear, only-marked and filters. The application builds with warnings-as-errors. The existing preview-layout regression also passed its 28 assertions.

## PhotoRec completion and resume

The pinned TestDisk 7.2 source distinguishes ordinary recovered bodies (normal `f` names) from retained broken `b` files and extracted `t` thumbnails. A terminal successful-count declaration can no longer be supported solely by auxiliary, zero-length or arbitrary non-native files. The saved candidate inventory still includes them; nothing is silently deleted. This validates only native naming/count/nonempty evidence, not original content integrity.

A formerly misclassified saved pass is rechecked before reuse without starting a native worker. The existing actual-launch privilege check is retained. The session keeps the old verified artifact inventory and, on deliberate retry, archives the old output; malformed or changed evidence fails closed. Legacy report-only `skipped_requires_admin` state is normalized to incomplete, not to complete. Synthetic managed tests exercise 1,025 indexed artifacts and fail-closed preservation of changed evidence, old files, resume and deduplication. The existing RecoveryContinuity suite passed 108 checks across 16 methods, and six elevation-gate checks passed in a non-elevated fixture. No real elevated PhotoRec process or physical device was used. This is safe stage-level retry/reuse, not an in-flight native resume cursor.

## Offline controls and next steps

The offline corpus adapter (15 checks), independent scorer (14 applicable tests, one POSIX-only skip on Windows), and runner guard suite (9 checks) run without network or history-dependent downloads in CI. The paired benchmark is separate and requires local Git history, Windows build tools and Pillow. No generated corpus, recovered output, user data or executable is committed. Next: obtain authoritative inputs legitimately, record independently pinned hashes, measure real matched competitor exports, improve gap/partial recovery on separate development fixtures and validate full native process resume and whole-process-tree memory. A full NIST benchmark and a competitor comparison are still unmeasured.
