# USB Recovery — roadmap to a competitive recovery engine

Status: 2026-12-31, active development. This is a staged engineering and measurement plan, not a claim that the current application is better than every recovery product.

## Goal and scope

Deliver a portable Windows recovery product that preserves original data, recovers more exact files under difficult conditions, and uses less CPU, memory and temporary storage than comparable tools on the **same reproducible corpus**. Compare DMDE, R-Studio, UFS Explorer and PhotoRec/TestDisk with recorded editions, versions, settings and completed-export outcomes. A product winning a microbenchmark or generating previews is not proof of superior recovery.

Keep the readable C# Windows UI and stable recovery interfaces while replacing measured computational kernels with Rust in a versioned, dependency-light native engine. Do not rewrite hundreds of functions merely because another language is fashionable. During migration, preserve deterministic managed and C reference implementations and a safe fallback. Avoid native work in file/UI paths that do not dominate elapsed time.

## Performance and correctness gates (pre-register before testing)

| Metric | Proposed development gate |
|---|---|
| Source safety | No writes to original image/device; exact source hash before/after; separate destination; no automatic elevation or physical device access in CI |
| Exact recovery | Match length and SHA-256 per expected file, one export per reference occurrence; no regression on frozen baseline; report exact precision/recall and unknown |
| Partials and ambiguity | Explicit damaged/partial, unsupported and ambiguous outcomes; never fabricate bytes/paths; measure pixel/decoded-media equivalence separately |
| Throughput | Same input bytes, source and options, identical completed work; report wall time, CPU time, logical reads, time to first exact file; median and p95 of repetitions |
| Memory | Fixed-size chunk and match pages, explicit per-stage budgets; record peak working set and private bytes for process tree, 20 repeated scans/cancel-resume cycles, steady retained memory rather than single GC snapshot |
| Disk usage | Capped synthetic fixtures and new build output; no generated recovered data committed; no automatic pruning of user artifacts; verify free-space budget before a large run |
| Interruption | Cancel, process kill, short reads/writes, full output disk, corrupt checkpoint and changed source; resume must match uninterrupted output and not duplicate or silently drop files |
| UX | Keyboard navigation, 100/125/150/200% DPI, 1024×600 through QHD, long file names/Russian labels, accessible progress/errors and preview; no clipped necessary controls |
| Portability | Clean Windows build, optional Rust DLL version/architecture validation, missing DLL fallback, source/license bundle, offline package checks before release |

For competitive comparison, freeze at least one development corpus, one hidden/held-back corpus, and an independent score script. For files split across unavailable regions report truth rather than forcing a recovery. Report non-exportable trial results as not measurable, not losses. Claim a scoped advantage only if exact-recovery recall/precision is no lower on matched cases and at least one measured speed, memory or recovery metric is better with the others explicitly reported; publish failures and limits. Real hardware and paid tools require an authorized test setup; no covert purchases or license circumvention.

## Milestones

| ID | Priority | Scope | Deliverable / decision criterion | State |
|---|---|---|---|---|
| P0 | Critical | Establish baseline, independent test harness, source and space safeguards | Immutable fixture manifest, exact oracle, measured baseline, guarded CI, test logs | In progress; first native C scanner and regressions published; focused CI passed |
| P1 | Critical | Rust signature kernels | Versioned FFI (checked lengths/offsets), bounded pages, zero unbounded native heap; scalar/SIMD parity on both edge and dense cases; compare C# and C, opt-in until proven | Rust ABI tested (both variants); opt-in, C faster |
| P2 | Critical | Apply proven scanner to real recovery | Migrate ExtraPhotoSearch JPEG/PNG header candidate scan, retain existing validation, order, checkpoint and budgets; compare full stage exact outputs including short read/cancel | Implemented opt-in production header discovery; sparse/dense parity and resume |
| P3 | High | Optimize dominant decode/reconstruction paths | Profile actual helper and pipeline; reduce redundant scan/index/read amplification; Rust prototypes for entropy/marker iteration where profile shows time, independent oracle and ambiguity handling | Rust complete-baseline interval verifier opt-in; JPEG phase 4.22x on one paired synthetic case; lazy marker indexing implemented. Progressive and other media pending |
| P4 | Critical | Memory and fault isolation | Buffer reuse in SQLite/mapped file publisher; bounded queues, stage-specific quotas, no repeated large page allocations; cancellation and 20-cycle memory/handle/temp retention tests | SQLite, mapped publisher and PNG CRC allocations reduced; global repeated stress pending |
| P5 | High | Recovery quality across filesystems and media | Fragmented/sparse/deleted FAT/exFAT/NTFS, metadata loss, RAID/APFS/ext*/ReFS, ZIP, JPEG/PNG/HEIC/video/audio; extend independent exact-hash corpus, isolate validation, mark unsupported; regression on previous cases | Ongoing; staged JPEG controls, offline NIST CFReDS adapter and independent scorer; actual originals unavailable |
| P6 | High | Genuine resume and recovery pipeline | Preserve exact cursor/pass/active candidate at safe commit points. Native PhotoRec remains incomplete; implement versioned active-parser reconstruction and prove no loss/duplicate on process interruption. Compare full normal vs resumed export | Pending true cursor; PhotoRec completion, historic stage reuse, process lifetime and same-output race hardened |
| P7 | High | Professional interface | Responsive app layout, clear source/destination and warning, preview/table/filter, resilient long text, progress through runs with honest unknowns, keyboard/HiDPI and large result virtualization; off-screen tests, approved screenshot validation | Responsive main view and low-allocation selection tested; real OS DPI and other views pending |
| P8 | High | Competitive benchmark and release | Identical versioned corpus with independent scoring, reproducible resource and failure-injection tests; CI, license/source checks, offline portable and authorized physical media testing; publish evidence and honest comparison | Offline paired JPEG harness and synthetic controls added; real CFReDS inputs unavailable (HTTP 403); matched competitor exports pending |

## Backlog ranked by measured bottleneck, not language

- Signature scanning: C# managed baseline lost/duplicated boundary matches. C11 experiment improves CPU throughput; Rust must preserve exact paged ABI and be compared, not assumed faster.
- JPEG reconstruction: an 8 MiB synthetic case showed materially more time in reconstruction than index construction, with repeat logical reads. Profile restart paths, entropy reader and candidate marker index. Avoid costly full marker passes for candidates rejected by independent structural validation; preserve correct ambiguity rejection. Quantify time and logical reads before/after.
- SQLite/free pages: cumulative managed allocations reduced from 2,243,920 to 78,696 bytes on fixed synthetic case. Extend measurements to retained memory and large case before claiming global leak resolution.
- Mapped-file publisher: test buffer reuse across fragmented/sparse ranges and crash/continuation, verify logical zero fill, exact hashes and durable boundaries.
- PhotoRec: after process exit, bound descendant pipe-drain wait without false success; deeper native in-flight continuation is a separate larger change.
- Results selection: single-checkbox counter allocation reduced to zero after filter capture in a 10,000-path isolated control. Profile actual large-catalog rendering, export queues and hidden-preview work separately.
- JPEG benchmark: obtain independently authenticated CFReDS inputs and compare equivalent exact/partial results. The generated 4 KiB gap control exposes a nonmatching structural export; improve on separate development fixtures before validating on held-back data.

## Work rules

Run independent agents on separate file ownership; no staging other work or touching a dirty checkout. Limit local fixture sizes to a documented reasonable budget; do not generate or copy enormous release caches. Use synthetic or authorized licensed data only. Keep the public changelog grouped into meaningful features/fixes, not every commit. Each wave ships a testable branch and public evidence after checks; no automatic merge to main, release, disk operations, or reclassification of unstable experiments. Failing gates block promotion; preserve reproduction and negative results. Keep iterating through P0–P8, revisiting priorities with actual outcomes. Success claims are scoped to specified benchmark suite and tested editions.
