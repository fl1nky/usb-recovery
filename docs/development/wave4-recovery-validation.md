# Wave 4 вЂ” bounded recovery validation

This work improves several existing recovery paths, checkpoint acceptance and the results interface. The measurements below are bounded synthetic tests, not a physical-device recovery study, an installer release, a whole-application speed claim or proof of superiority over other products.

## Memory and verified output

The shared range publisher used by photo, container and user-signature recovery now grows one lazy scratch buffer per synchronous publisher (maximum 64 KiB), instead of allocating 64 KiB again for every plan, copy and verification. Every hash and write uses only the actual bytes read.

A regular 128 KiB synthetic source was used for 20 measured cycles after two warm-up cycles. Each cycle published 17 independent source ranges, including one 70,003-byte range crossing the buffer boundary, re-opened the publisher to verify existing output, and cancelled a separate publication. All 340 measured outputs (374 including warm-up) matched source-derived SHA-256 and exact lengths; no cancelled named output appeared. The source hash remained unchanged and its read lease could be released every cycle.

| Metric, single process | Before | After |
|---|---:|---:|
| Cumulative current-thread managed allocation per measured cycle | 4,332,928вЂ“4,333,944 B | 1,125,864вЂ“1,126,824 B |
| Post-collection managed heap sample after each measured cycle | 389,376вЂ“389,392 B | 389,272вЂ“389,312 B |
| Private bytes after measured cycles | 23,633,920 B | 20,185,088вЂ“20,193,280 B |
| Peak process working set | 29,782,016 B | 26,320,896 B |
| Process handles across measured cycles | 305 | 305 |

The measured allocation reduction is approximately **74%**. The baseline was already stable after warm-up; this demonstrates reduced allocation churn, not a previously proven memory leak. Managed samples force collection, private/working-set readings are process-specific, and no child process is launched by this path. These numbers do not characterize all application engines or native allocator retention. The maintained test runner also compiled and passed the independent allocation regression (795 checks); public PNG recovery passed 19 additional checks.

## Recovery correctness and continuation

- **Progressive JPEG:** AC refinement consumes correction bits in batches while retaining the scalar transitions, bit cursor, padding and failure semantics. The independent literal walk and optimized implementation agreed on 42,720 synthetic refinement cases (9,720 valid), including invalid runs, torn marker sequences and unstuffed bytes. Full generated-image recovery checks reported 22 passes, with one optional external corpus check not requested. Selected synthetic hot-path cases ran 2вЂ“6.4Г— faster; those are refinement microbenchmarks, not JPEG reconstruction or whole-application throughput. Progressive recovery still uses Python; it is not newly ported to Rust by this change.
- **Fragmented ZIP:** independently generated 372-byte ZIP32 content with identical local records had no exact match before and one exact match after when physically disjoint ranges made a valid placement possible. The selected bytes and source-map replay match exactly (SHA-256 `61271eb4050a745155838c974a7f9001fa7bb698bfdb2db8590ebe424ded5135`). The 35-check regression covers valid placement, impossible overlapping ranges, different raw candidates, exhausted placement budget, catalog and resume. Placement work is bounded and fails closed/limited on exhaustion. This addresses between-member fragmentation of complete local records, not split compressed bodies, descriptors or ZIP64.
- **PhotoRec:** the runner now requires a bounded terminal log verdict and a conservative lower-bound recovered-file count, with stronger stage acceptance and unchanged artifact verification. Count agreement is not a one-to-one inventory/content proof or a true resume cursor. Eleven synthetic stand-in verdict controls and a real session API lifecycle cover incomplete classification, rejection of a false resume, preserved archive on fresh retry, and rejection of changed output. The pinned real native executable was not run for these controls; there is no new in-method native cursor or guarantee of immediate continuation. No physical device or elevation was used.
- **Results UI:** a reachable preview toggle and F6 switch the narrow/wide results layout without losing the folder, filter, selection or export marks. Synthetic verified-picture tests retain the SHA-256 and dimensions through layout transitions. The 28-check new layout suite passed, with existing UX (56), results visualization (34) and folder-navigation (14) controls reported passing. This is not a full set of physical displays, accessibility tools or DPI configurations. Hiding the preview does not cancel already queued preview/hash work; that remains a possible optimization.

## Independent FAT16 benchmark

The [reproduction guide](fat-competitive-benchmark.md) and [machine-readable receipt](../../tests/benchmarks/fat-competitive-sample.json) describe historical `90b2594` versus `b9ac1f9` on two independently generated 8 MiB images, with three repeats per lane. Each version recovered 3/3 expected exact files from each image (six distinct targets, 64,130 bytes total), without extra or duplicate exports; output-map replay and the source digest were verified. Median stage times were 452в†’451 ms and 484в†’485 ms under concurrent development load. Timing is mixed and immaterial; this is a bounded compatibility control, not a speed improvement. A checksum-pinned local PhotoRec 7.2 launch was blocked by Windows elevation-required error 740. The executable did not run, no UAC override was attempted and no PhotoRec recovery score exists. The script is standalone rather than an expensive history-dependent benchmark on every CI invocation.

## Reproduction and limits

On the isolated Windows checkout:
- `./tests/run_test.ps1 RecoveryRangeAllocationTests`
- `python tests/JpegProgressiveRefinementBatchTests.py` (add `--benchmark` for illustrative hot-path timing)
- `./tests/run_test.ps1 FragmentedZipAliasPlacementTests`
- `./tests/run_test.ps1 PhotoRecCompletionBindingTests`
- `./tests/run_test.ps1 ResultsPreviewLayoutTests`
- `python tests/fat_competitive_benchmark.py --repeats 3` (requires the pinned historical commits locally; optional external PhotoRec is not part of the default run).

The focused CI workflow runs the new differential/regression checks; the existing helper build test list includes full generated progressive JPEG recovery. Passing local tests or CI is not evidence that all forms of corruption, fragmentation and memory growth are handled. No release artifact, real-device run or global competitor score is claimed.
