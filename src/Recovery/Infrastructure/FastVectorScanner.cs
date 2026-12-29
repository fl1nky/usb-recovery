using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;

namespace UsbRecovery
{
    public sealed class SignatureMatch
    {
        public long Offset { get; private set; }
        public string Name { get; private set; }
        public byte[] Signature { get; private set; }

        public SignatureMatch(long offset, string name, byte[] signature)
        {
            Offset = offset;
            Name = name ?? String.Empty;
            Signature = signature;
        }
    }

    public sealed class TargetSignature
    {
        public string Name { get; private set; }
        public byte[] Pattern { get; private set; }
        public int Length { get { return Pattern.Length; } }

        public TargetSignature(string name, byte[] pattern)
        {
            if (pattern == null || pattern.Length == 0)
            {
                throw new ArgumentException("Signature pattern cannot be null or empty.", "pattern");
            }
            Name = name ?? String.Empty;
            Pattern = pattern;
        }
    }

    /// <summary>Exact signature matches in offset and registration order.</summary>
    public sealed class FastVectorScanner
    {
        private const int DefaultBufferSize = 65536;
        private readonly List<TargetSignature> signatures;
        private readonly bool[] firstByteLookup;
        private int maxSignatureLength;
        private int nativeWindowsScanned;
        // Developer diagnostic: successful native windows, not merely an enabled switch.
        internal int NativeWindowsScanned { get { return Volatile.Read(ref nativeWindowsScanned); } }

        public IReadOnlyList<TargetSignature> Signatures { get { return signatures; } }

        public FastVectorScanner()
        {
            this.signatures = new List<TargetSignature>();
            this.firstByteLookup = new bool[256];
            this.maxSignatureLength = 0;
        }

        public FastVectorScanner(IEnumerable<TargetSignature> targetSignatures) : this()
        {
            if (targetSignatures != null)
            {
                foreach (TargetSignature sig in targetSignatures)
                {
                    AddSignature(sig);
                }
            }
        }

        public void AddSignature(string name, byte[] pattern)
        {
            AddSignature(new TargetSignature(name, pattern));
        }

        public void AddSignature(TargetSignature sig)
        {
            if (sig == null) throw new ArgumentNullException("sig");
            signatures.Add(sig);
            firstByteLookup[sig.Pattern[0]] = true;
            if (sig.Length > maxSignatureLength) maxSignatureLength = sig.Length;
        }

        /// <summary>
        /// Registers standard forensic file headers (MFT, Registry REGF, SQLite, EVTX, PDF, ZIP, JPEG, PNG, E01, QCOW2).
        /// </summary>
        public static FastVectorScanner CreateForensicDefault()
        {
            FastVectorScanner scanner = new FastVectorScanner();
            scanner.AddSignature("NTFS_MFT_FILE", new byte[] { 0x46, 0x49, 0x4C, 0x45 }); // "FILE"
            scanner.AddSignature("REGISTRY_REGF", new byte[] { 0x72, 0x65, 0x67, 0x66 }); // "regf"
            scanner.AddSignature("SQLITE_DATABASE", new byte[] { 0x53, 0x51, 0x4C, 0x69, 0x74, 0x65, 0x20, 0x66 }); // "SQLite f"
            scanner.AddSignature("EVTX_LOG", new byte[] { 0x45, 0x6C, 0x66, 0x46, 0x69, 0x6C, 0x65, 0x00 }); // "ElfFile\0"
            scanner.AddSignature("PDF_DOCUMENT", new byte[] { 0x25, 0x50, 0x44, 0x46, 0x2D }); // "%PDF-"
            scanner.AddSignature("ZIP_ARCHIVE", new byte[] { 0x50, 0x4B, 0x03, 0x04 }); // "PK\x03\x04"
            scanner.AddSignature("JPEG_IMAGE", new byte[] { 0xFF, 0xD8, 0xFF }); // "\xFF\xD8\xFF"
            scanner.AddSignature("PNG_IMAGE", new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A }); // "\x89PNG\r\n\x1a\n"
            scanner.AddSignature("E01_IMAGE", new byte[] { 0x45, 0x56, 0x46, 0x09, 0x0D, 0x0A, 0xFF, 0x00 }); // "EVF\t\r\n\xff\x00"
            scanner.AddSignature("QCOW2_IMAGE", new byte[] { 0x51, 0x46, 0x49, 0xFB }); // "QFI\xfb"
            return scanner;
        }

        /// <summary>Scans a slice. baseFileOffset is the file position of buffer[offset].</summary>
        public List<SignatureMatch> ScanBuffer(byte[] buffer, int offset, int length, long baseFileOffset = 0)
        {
            var matches = new List<SignatureMatch>();
            if (buffer == null || length <= 0 || signatures.Count == 0) return matches;
            if (offset < 0 || length > buffer.Length || offset > buffer.Length - length)
                throw new ArgumentOutOfRangeException("offset", "The requested slice is outside the buffer.");
            if (baseFileOffset > Int64.MaxValue - (length - 1L))
                throw new ArgumentOutOfRangeException("baseFileOffset", "The last offset cannot be represented.");
            NativeSignatureScanV1 native = PrepareScan();
            ScanWindow(buffer, offset, length, length, baseFileOffset, matches, Int32.MaxValue,
                CancellationToken.None, ref native);
            return matches;
        }

        private NativeSignatureScanV1 PrepareScan()
        {
            // Pattern arrays are exposed by the existing API. Refresh the lookup for
            // edits made before this invocation, in both managed and opted-in modes.
            for (int i = 0; i < signatures.Count; i++) firstByteLookup[signatures[i].Pattern[0]] = true;
            return NativeSignatureScanV1.TryCreate(signatures);
        }

        private void ScanWindow(byte[] buffer, int start, int available, int starts, long fileBase,
            List<SignatureMatch> matches, int limit, CancellationToken token, ref NativeSignatureScanV1 native)
        {
            if (starts == 0 || matches.Count >= limit || token.IsCancellationRequested) return;
            if (native != null)
            {
                int before = matches.Count;
                if (native.TryScan(buffer, start, available, starts, fileBase, signatures, matches, limit, token))
                {
                    Interlocked.Increment(ref nativeWindowsScanned);
                    return;
                }
                matches.RemoveRange(before, matches.Count - before);
                native = null;
            }

            // Even dense hits go straight to the caller's capped list, never a
            // second, unbounded list of all matches in this window.
            int end = start + available, stop = start + starts;
            for (int pos = start; pos < stop; pos++)
            {
                if (((pos - start) & 1023) == 0 && token.IsCancellationRequested) return;
                byte first = buffer[pos];
                if (!firstByteLookup[first]) continue;
                for (int i = 0; i < signatures.Count; i++)
                {
                    TargetSignature sig = signatures[i];
                    byte[] s = sig.Pattern;
                    if (s[0] != first || s.Length > end - pos) continue;
                    int j = 1;
                    while (j < s.Length && buffer[pos + j] == s[j]) j++;
                    if (j != s.Length) continue;
                    matches.Add(new SignatureMatch(fileBase + (pos - start), sig.Name, s));
                    if (matches.Count == limit) return;
                }
            }
        }

        /// <summary>
        /// Retains only a read window, the longest signature's lookahead, and up to maxMatches results.
        /// Offsets are relative to the stream's initial read position; the caller owns the stream.
        /// </summary>
        public List<SignatureMatch> ScanStream(Stream stream, CancellationToken cancellationToken,
            Action<long, long> progressCallback = null, int maxMatches = 100000)
        {
            if (stream == null) throw new ArgumentNullException("stream");
            var matches = new List<SignatureMatch>();
            if (signatures.Count == 0 || maxMatches <= 0 || cancellationToken.IsCancellationRequested) return matches;
            int overlap = maxSignatureLength - 1;
            byte[] buffer = new byte[checked(DefaultBufferSize + overlap)];
            NativeSignatureScanV1 native = PrepareScan();
            long total = stream.CanSeek ? stream.Length : -1;
            long fileBase = 0, bytesRead = 0;
            int start = 0, end = 0;
            while (!cancellationToken.IsCancellationRequested && matches.Count < maxMatches)
            {
                // Compact only when full: repeated short reads do not repeatedly
                // copy the whole overlap. A positive short read is never EOF.
                if (end == buffer.Length)
                {
                    int held = end - start;
                    if (held != 0) Buffer.BlockCopy(buffer, start, buffer, 0, held);
                    start = 0;
                    end = held;
                }
                int read = stream.Read(buffer, end, Math.Min(DefaultBufferSize, buffer.Length - end));
                end += read;
                bytesRead = checked(bytesRead + read);
                int available = end - start;
                // Decide each start once. Keep enough lookahead to preserve both
                // longer signatures across reads and registration order for prefixes.
                int decidable = read == 0 ? available : Math.Max(0, available - overlap);
                ScanWindow(buffer, start, available, decidable, fileBase, matches, maxMatches, cancellationToken, ref native);
                start += decidable;
                fileBase = checked(fileBase + decidable);
                if (read == 0) break;
                if (progressCallback != null && total > 0) progressCallback(bytesRead, total);
            }
            return matches;
        }
    }
}
