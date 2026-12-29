# Experimental Rust JPEG entropy verification

This wave targets measured CPU work in baseline JPEG restart reconstruction, not decoding the entire format or claiming a new recovery rate. The dependency-free Rust library `rust-jpeg-entropy` validates complete sequential Huffman intervals with canonical tables, exact MCU/block counts and all-one end padding. The input may contain stuffed FF00 bytes but must exclude restart/EOI markers. The caller still owns timing, logical read budgets, physical extents, restart sequence, ambiguity rejection, and final image decoding. No coefficient reconstruction, progressive JPEG, partial checkpoint state, disk or native allocation of variable-size workspaces are introduced.

The native ABI is opt-in. The Python bridge snapshots each frame's table plan once, accepts only supported canonical configurations, loads the exact library beside its own module with restricted dependencies, and falls back on missing/incompatible library or unsupported limits. It uses native validation only in the two existing complete-baseline-interval decision points. Default Python and all progressive/checkpoint paths remain unchanged.

## Reproduce

On Windows x64, with the existing official Rust GNU target, MinGW-w64 and Python/Pillow:

```powershell
.\scripts\test-rust-jpeg-entropy.ps1
.\scripts\test-rust-jpeg-entropy.ps1 -Benchmark
```

This runs Rust unit tests, 3904 differential cases against the original Python bit reader/block implementation, bridge parity, and the staged 19-case generated JPEG suite on both paths. No binary is installed or put in the source tree. Results can be inspected with:

```powershell
python tests/JpegEntropyPhotoReplay.py --dll .build/perf-jpeg-rust/x86_64-pc-windows-gnu/release/usb_recovery_jpeg_entropy.dll --repeats 3
```

The staged test copies the helper source and DLL into owned temporary fixtures and explicitly exercises opt-in `USB_RECOVERY_NATIVE_JPEG_ENTROPY=1`. Recovered output and tool reports are synthetic, source hashes and case evidence are checked.

## Measurements and limitations

- 3904 matched boolean outcomes, including 375 valid inputs and 267 generated stuffed-byte streams. Two Rust unit tests, malformed metadata, length/MCU/overflow checks. Bridge tests 2388 assertions; generated reconstruction suite 19/19 portable + 19/19 native, 116 accepted and 2852 rejected native interval calls, zero fallback in this particular suite.
- A kernel microbenchmark (7 measured medians, 3 repetitions per sample) gave 92.384 ms → 0.908 ms on 32768 zero-coded blocks (101.8×), and 63.543 → 0.692 ms on 2400 mixed blocks (91.8×); see [kernel sample](../../tests/benchmarks/jpeg-entropy-rust-parity-sample.json). This is only Huffman validation CPU time.
- Independent [four-case paired JPG-phase replay](../../tests/benchmarks/jpeg-entropy-photo-replay.json) (8 MiB inputs, three samples): split JPEG median 578 → 137 ms (4.22×), exact SHA and source extents agree; 526 native decisions, 25,271,698 logical read bytes unchanged. No EOI and ambiguous two-tail cases produce no result on either backend. Both lanes retain identical read counts, budgets and classifications. Runtime measured alongside development load; not a controlled disk or full-app speed benchmark.
- Lazy shared marker indexing means 64 malformed headers on an 8 MiB image no longer need an additional 8 MiB full pass: 16→8 MiB JPEG-phase logical reads. First global index remains unchanged.
- The C# embedded photo stage remains useful for finding candidates, not establishing original integrity. Metadata now clearly identifies marker/CRC validation bound to current candidate SHA and size, not original completeness. Legacy/unknown reports remain unverified; changed/damaged candidates do not claim intact provenance.
- PNG chunk CRC verification now reuses a single lazy working buffer per recovery. On 64 false synthetic headers, incremental cumulative managed allocations reduced from about 4.26–4.28 MB to 126–145 kB and two valid PNGs reconstructed byte-exact. This is not a full-app retained-memory warranty.
- PhotoRec now holds an OS-exclusive output-directory lease through preflight and final checks, preserving prior artifacts and preventing two direct runners from racing into one empty output; cancellation or process death releases the handle. Native inner-scan cursor continuation is still not implemented.

No full production-package release, real media, or competitor program ran in these tests. The next profile priorities are progressive/media reconstruction, repeat-read optimization, broader exact recovery corpus, and measured stability after many scan/resume cycles.
