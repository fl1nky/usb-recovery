# Experimental Rust signature engine

The dependency-free `usb-recovery-scan` crate implements the same ABI v1 as the C11 experimental scanner. Neither tool can open a drive or write files; the caller provides input/patterns and an output page. Checked lengths and uint64 offsets, a fixed 352-byte search plan, runtime-gated SSSE3 and scalar fallback preserve the C# contract. Unsafe Rust is limited to the validated FFI boundary and SIMD. The native runtime itself may allocate; the search plan does not require the heap.

## Build and validate on Windows x64

Use an existing official Rust toolchain with the `x86_64-pc-windows-gnu` target, plus MinGW-w64 GCC and Python. The dependency-free build is offline and locked. From a clean checkout:

```powershell
rustup target add x86_64-pc-windows-gnu
.\scripts\test-rust-signature-scan.ps1
```

The test builds under `.build/perf-rust`, exercises both Rust unit tests and the independent 960-case ABI suite for runtime-dispatched and forced-scalar versions, including a 96 MiB logical sparse input, malformed/overflow parameters, boundary matches and 262,144 dense hits. It also checks the actual managed/native dispatch and compares ordered matches against an independent byte-search oracle. The compatible library in `.build/perf-rust/abi/usb-recovery-scan.dll` is the SIMD-dispatched build. Do not copy it over a stable release; use an isolated experimental app directory next to the executable and set `USB_RECOVERY_NATIVE_SCAN=1` for that process only. With no DLL, an incompatible ABI or a rejected/too-dense page, the managed path remains usable.

## Measured comparison (not whole-recovery throughput)

Windows x64, same managed worker and identical 16 MiB input, one warmup, nine timed runs per backend, rotated lane order, full ordered exact parity and native dispatch checked. Local warm-cache run while unrelated development could be active:

| Workload | Corrected C# | C11 | Rust |
|---|---:|---:|---:|
| Random bytes | 313.16 MiB/s | 894.59 MiB/s | 836.37 MiB/s |
| Frequent false prefixes | 150.82 MiB/s | 450.93 MiB/s | 389.47 MiB/s |

Raw paired measurements: [sample JSON](../../tests/benchmarks/rust-signature-paired-sample.json). To repeat using both freshly built DLLs, run `python tests/rust_signature_paired_benchmark.py` (after both C and Rust build/test scripts); the repeat records hashes, parity and timings. The saved sample predates only a compile-time Rust plan-size assertion and the public runner formatting; final binaries passed the same ABI suite.

Rust is 2.67× / 2.58× faster than corrected C# in these workloads, but C remains faster (by about 6.5% / 13.6% measured as Rust's shortfall versus C). Therefore both are experimental: no Rust-by-language speed claim and no removal of a faster, correct fallback.

A separate **actual ExtraPhotoSearch** candidate-discovery microbenchmark on a sparse 16 MiB synthetic input compared the old direct managed loop (median 50.64 ms) with the revised managed implementation (15.76 ms) and the opt-in Rust library (7.61 ms). This is the header discovery phase, not JPEG/PNG validation, export or disk throughput. Dense 2 MiB stress: 6.62 / 7.69 / 7.25 ms; the adaptive native route avoids dense windows, and the extra cancellation/candidate overhead is visible. Five modes validated full synthetic JPEG/PNG extraction and resume, including Rust, C, missing/bad DLL and managed default. Output bytes and order are identical; no candidate is lost due to a capped native window.

Existing file validators still determine actual recovery quality. The C# marker/EOI path can produce a structurally plausible but non-exact file on fragmented input. See [bottleneck profile](recovery-bottleneck-profile.md) for what to improve next and [roadmap](competitive-recovery-roadmap.md) for proof gates. No physical devices, competitor runs or complete portable release were tested in this change.
