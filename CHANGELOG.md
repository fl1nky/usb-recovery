# Changelog

## Unreleased — 29 December 2026

### Recovery and performance
- Added an experimental native C11 signature scanner with runtime SSSE3 detection, a scalar fallback and a bounded paged ABI. On two repeatable warm-cache synthetic streaming cases, it measured 1.86× and 2.65× faster than the preceding managed scanner (2.54× and 3.03× faster than the corrected managed scanner). This is not a full recovery benchmark; the accelerator remains opt-in.
- Fixed missed matches on short stream reads and duplicate matches at block boundaries. Dense results respect the caller's cap.
- Recovered shifted baseline JPEG restart fragments byte-for-byte in 20/20 synthetic cases where the old method returned 0/20; preserved aligned cases and rejected ambiguous tails.
- Reduced cumulative managed allocations in a synthetic SQLite freelist scan by 96.5% (2,243,920 to 78,696 bytes), preserving recovered records. This does not claim zero memory leaks throughout the app.
- Prevented a finished PhotoRec process from hanging indefinitely on inherited output pipes; timeout is reported without false success, existing candidates and logs are retained.

### Verification
- Added bounded native/managed parity tests, memory and recovery regressions, and a focused CI workflow. See [evaluation and limitations](docs/development/native-performance-evaluation.md).
- No portable release or global competitor-superiority claim. Exact in-method PhotoRec cursor continuation remains future work; real-device and full-package tests are not included in this development preview.
