# Changelog

## Unreleased — 31 December 2026

### Recovery and performance
- Added an experimental native C11 signature scanner with runtime SSSE3 detection, a scalar fallback and a bounded paged ABI. On two repeatable warm-cache synthetic streaming cases, it measured 1.86× and 2.65× faster than the preceding managed scanner (2.54× and 3.03× faster than the corrected managed scanner). This is not a full recovery benchmark; the accelerator remains opt-in.
- Fixed missed matches on short stream reads and duplicate matches at block boundaries. Dense results respect the caller's cap.
- Recovered shifted baseline JPEG restart fragments byte-for-byte in 20/20 synthetic cases where the old method returned 0/20; preserved aligned cases and rejected ambiguous tails.
- Reduced cumulative managed allocations in a synthetic SQLite freelist scan by 96.5% (2,243,920 to 78,696 bytes), preserving recovered records. This does not claim zero memory leaks throughout the app.
- Prevented a finished PhotoRec process from hanging indefinitely on inherited output pipes; timeout is reported without false success, existing candidates and logs are retained.

### Verification
- Added bounded native/managed parity tests, memory and recovery regressions, and a focused CI workflow. See [evaluation and limitations](docs/development/native-performance-evaluation.md).
- No portable release or global competitor-superiority claim. Exact in-method PhotoRec cursor continuation remains future work; real-device and full-package tests are not included in this development preview.
### Rust, recovery quality and interface
- Added a dependency-free Rust implementation of the signature ABI (2.58–2.67× versus corrected C# in paired synthetic throughput tests; C remains faster). Applied the opt-in ABI to actual sparse JPEG/PNG header discovery; managed discovery also improved, with dense fallback and exact resume parity.
- Recovered markerless three-fragment JPEG layouts on 256 KiB and 64 MiB + 512 byte images, respecting ambiguity and work budgets.
- Reduced allocations of the mapped output publisher by 59.5% on a new copy and 62.2% on resume in bounded synthetic tests, keeping checkpoint and data hashes unchanged.
- Reworked adaptive recovery layout, method descriptions and status/log/result accessibility. New viewport tests and the existing UX suite pass; actual OS-level DPI testing remains pending.
- Published the measured bottleneck profile and the [competitive recovery roadmap](docs/development/competitive-recovery-roadmap.md). Added Rust and UI parity jobs; no full portable/device comparison or release yet.
### JPEG reconstruction and resource safety
- Added opt-in Rust baseline Huffman interval verification with Python fallback. The isolated kernel measured 92–102× faster than Python; a paired synthetic split-JPEG reconstruction phase improved 4.22× with identical output hashes, ranges, budgets and read counts. Progressive and partial-checkpoint verification still use Python.
- Build the shared JPEG marker index lazily: 16→8 MiB secondary reads for 64 malformed headers in an 8 MiB image, with the original initial index and viable candidates unchanged.
- Reuse one lazy PNG CRC buffer, cutting additional managed allocations on 64 false headers by about 97%; exact valid PNG output and corrupt/truncated rejection preserved.
- Bind marker/CRC-based embedded photo evidence to the observed candidate SHA and size, without suggesting proof of the original file.
- Prevent concurrent direct PhotoRec runs to the same output directory with an OS-exclusive lease through completion. Existing artifacts stay protected; cancellation/crash frees the handle. Exact native cursor continuation remains pending.
- Added Rust differential, managed/native generated-image recovery parity, file evidence, PNG allocation, lazy-index and PhotoRec isolation regressions; see [JPEG entropy and measurements](docs/development/rust-jpeg-entropy.md).
- Fixed an initial results-preview race before the window was ready to receive worker results. Verified image and Unicode text previews still require matching SHA256; regression tests also cover superseded selection and empty results.

### Recovery correctness and bounded memory
- Batch progressive JPEG AC-refinement checks with exact scalar parity; recover the tested disjoint ZIP member placement without inventing missing bytes.
- Reduce shared range-publication allocations by 74% across 20 synthetic cycles, with exact restored bytes and stable post-collection managed samples; this is not a global memory-leak warranty.
- Bind PhotoRec completion more strictly to observed output and make the results preview/list layout switchable without losing selection or export marks.
- Added independent FAT16 exact-recovery controls and focused regression coverage. See [Wave 4 measurements and limitations](docs/development/wave4-recovery-validation.md). No full competitor comparison or release is claimed.


### Independent verification and recovery safety
- Add an offline NIST CFReDS JPEG window adapter, independent SHA-256 scorer and paired benchmark. Seven generated controls report equal exact/partial results for both pinned revisions, exposing a structural gap candidate without claiming a public-corpus or competitor win.
- Remove repeated catalog-wide allocations on single-file selection changes (67 MB to zero for the isolated count computation over 100 toggles on 10,000 rows).
- Harden PhotoRec completion against auxiliary-only results and revalidate saved successful stages before reuse, retaining prior artifacts and the actual-launch privilege gate.
- See [Wave 5 measurements and limits](docs/development/wave5-recovery-validation.md); external CFReDS inputs, whole-device competition and genuine native cursor resume remain pending.
