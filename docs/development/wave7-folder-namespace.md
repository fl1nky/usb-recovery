# Wave 7 — folder export without merging distinct source directories

**Defect reproduced:** on the Wave 6 revision the real folder export maps verified source paths `/Case/Sub/a.txt` and `/case/Sub/b.txt` onto the same Windows directory. The old dictionary compares source prefixes case-insensitively. A filename collision suffix can save the bytes but cannot reconstruct the distinction between those directories. The new regression fails the unmodified exporter at that first directory assertion.

Source namespace identity is now independent of export spelling. Keep exact case-sensitive logical components, including APFS volume origin (source offset and textual volume ID) and snapshot/history scope. The name sanitizer is used only for the destination spelling. Actual target names are reserved together, in one case-insensitive occupied-path set: if an exported file or directory already occupies that spelling, a deterministic suffix is tried and collisions on generated suffixes are retried. Siblings with the same original logical prefix retain the same alias. Case-only original directories and literal names matching our sanitization aliases no longer merge. The export manifest retains the unchanged source metadata path and actual output path; payload SHA-256 and size are checked as before. Alias assignment is deterministic for the same selected order, not a promise of identical spellings under arbitrary reorderings. Unconfirmed paths still go to the existing fallback.

The target name allocator no longer searches every value of the directory map at each file. Occupied-name lookup is average constant time instead of linear in the number of already allocated directories. This is a data-structure improvement; no measured end-to-end throughput claim.

Run the standalone synthetic control:

~~~powershell
./tests/run_test.ps1 FolderNamespaceExportTests
~~~

143 checks: case-sensitive nested paths, identical-byte APFS aliases, distinct volume origins and snapshot IDs, literal/sanitized names, collision retries including already occupied generated suffixes, manifest/path fidelity, exact source and exported payload hashes, and deterministic replay. Existing FolderExportTests passed all 99 assertions (safe paths, duplicate aliases, file/directory conflicts, long paths, cancellation and flat export compatibility); the application compiled with warnings as errors. No device input, administrative privileges, or pre-existing recovery outputs were used. This confirms export namespace handling on generated metadata records; it does not measure our ability to reconstruct those records from damaged media or assert competitor superiority.
