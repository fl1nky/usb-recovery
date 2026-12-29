using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;

namespace UsbRecovery
{
    // Finds complete JPEG/PNG streams at arbitrary byte offsets, including embedded thumbnails.
    // It does not infer missing fragments or manufacture missing image content.
    public static class ExtraPhotoSearch
    {
        const long MaximumPhoto = 128L * 1024 * 1024;
        static readonly byte[] PngSignature = { 137, 80, 78, 71, 13, 10, 26, 10 };
        static readonly uint[] CrcTable = CreateCrcTable();

        // Only candidate discovery is replaceable. The exact parser, record order,
        // output budget and 4 MiB checkpoint remain authoritative in Recover.
        // Each native batch owns starts in [start, start + count), but can see
        // seven more bytes for a signature spanning the batch/scan boundary.
        internal sealed class PhotoCandidateScanner
        {
            internal const int WindowStarts = 32 * 1024;
            const int NativeMatchBudget = 256;
            static readonly byte[] JpegSignature = { 255, 216, 255 };
            readonly List<TargetSignature> signatures = new List<TargetSignature> {
                new TargetSignature(".jpg", JpegSignature), new TargetSignature(".png", PngSignature)
            };
            readonly List<SignatureMatch> matches = new List<SignatureMatch>();
            NativeSignatureScanV1 native;
            internal int NativeWindowsScanned { get; private set; }
            internal int DenseWindowsManaged { get; private set; }

            internal PhotoCandidateScanner()
            {
                native = NativeSignatureScanV1.TryCreate(signatures);
            }

            internal void Visit(byte[] block, int length, int limit, CancellationToken cancel, Action<int, bool> visitor)
            {
                // Preserve the straight managed loop when the DLL is disabled or absent:
                // no native-page bookkeeping, per-byte iterator, or intermediate hit list.
                for (int start = 0; start < limit;)
                {
                    cancel.ThrowIfCancellationRequested();
                    if (native == null)
                    {
                        VisitManaged(block, length, start, limit, cancel, visitor);
                        return;
                    }
                    int count = Math.Min(WindowStarts, limit - start);
                    int available = Math.Min(length - start, count + PngSignature.Length - 1);
                    matches.Clear();
                    // Dense headers are cheaper to visit directly than to allocate
                    // managed match objects for them. This is only a routing heuristic:
                    // the hard native match budget below protects even unsampled density.
                    int leading = 0;
                    for (int i = start; i < start + Math.Min(count, 256) && leading < 16; ++i)
                        if (block[i] == 255 || block[i] == 137) leading++;
                    bool dense = leading == 16;
                    if (!dense)
                    {
                        bool accepted = native.TryScan(block, start, available, count, start,
                            signatures, matches, NativeMatchBudget, cancel);
                        cancel.ThrowIfCancellationRequested();
                        if (!accepted) native = null;
                        else if (matches.Count == NativeMatchBudget) dense = true;
                        else
                        {
                            int previous = start - 1;
                            foreach (var hit in matches)
                            {
                                // Validate the entire bounded result before visiting.
                                // A failed final page cannot leak duplicate or spurious hits.
                                if (hit.Offset <= previous || hit.Offset >= start + count)
                                {
                                    accepted = false; break;
                                }
                                int i = (int)hit.Offset;
                                if (!(hit.Name == ".jpg" && IsJpeg(block, length, i)) &&
                                    !(hit.Name == ".png" && i + 7 < length && IsPng(block, i)))
                                {
                                    accepted = false; break;
                                }
                                previous = i;
                            }
                            if (accepted)
                            {
                                NativeWindowsScanned++;
                                foreach (var hit in matches)
                                {
                                    cancel.ThrowIfCancellationRequested();
                                    visitor((int)hit.Offset, hit.Name == ".jpg");
                                }
                                start += count;
                                continue;
                            }
                            native = null;
                        }
                    }
                    // If the budget is reached, abandon the entire batch and retry
                    // every owned start in managed code; no loss and no duplicates.
                    if (dense) DenseWindowsManaged++;
                    matches.Clear();
                    VisitManaged(block, length, start, start + count, cancel, visitor);
                    start += count;
                }
            }

            static void VisitManaged(byte[] block, int length, int start, int end, CancellationToken cancel,
                Action<int, bool> visitor)
            {
                for (int i = start; i < end; i++)
                {
                    if ((i & 65535) == 0) cancel.ThrowIfCancellationRequested();
                    byte first = block[i];
                    if (first == 255 && IsJpeg(block, length, i)) { cancel.ThrowIfCancellationRequested(); visitor(i, true); }
                    else if (first == 137 && i + 7 < length && IsPng(block, i)) { cancel.ThrowIfCancellationRequested(); visitor(i, false); }
                }
            }

            static bool IsJpeg(byte[] block, int length, int i)
            {
                return i + 2 < length && block[i] == 255 && block[i + 1] == 216 && block[i + 2] == 255;
            }
        }

        public static int Recover(string image, string runDirectory, CancellationToken cancel, Action<long, long> progress)
        {
            return Recover(image, runDirectory, cancel, progress, null);
        }
        internal static int Recover(string image, string runDirectory, CancellationToken cancel,
            Action<long, long> progress, RecoveryCheckpointContext checkpoint)
        {
            cancel.ThrowIfCancellationRequested();
            if (image.StartsWith(@"\\.\") || image.StartsWith(@"\\?\") || !File.Exists(image)) throw new IOException("Дополнительный поиск работает только с обычным файлом копии.");
            const int blockBytes = 4 * 1024 * 1024;
            string reportPath = RecoveryCatalog.SafeFile(runDirectory, "extra-photo-search.json");
            if (String.Equals(Path.GetFullPath(image), reportPath, StringComparison.OrdinalIgnoreCase))
                throw new IOException("Исходный образ не может быть отчётом поиска.");
            var journal = new RecoveryMethodJournal<RecoveryRangeScanState>(image,
                new RecoveryRangeScanState(), checkpoint, cancel);
            var state = journal.Payload;
            var ledger = new RecoveryOutputLedger<RecoveryRangeRecord>(checkpoint, state.Output, 100000, cancel);
            using (var scan = new FileStream(image, FileMode.Open, FileAccess.Read, FileShare.Read, 4 * 1024 * 1024))
            using (var parser = new FileStream(image, FileMode.Open, FileAccess.Read, FileShare.Read, 64 * 1024))
            {
                if (state.Position < 0 || state.Position > scan.Length || state.SkipUntil != 0 || state.Probes != 0 ||
                    state.Complete && state.Position != scan.Length || state.Complete && state.Limited ||
                    !state.Complete && !state.Limited && state.Position % blockBytes != 0 ||
                    ledger.Records.Any(r => r.Format != ".jpg" && r.Format != ".png"))
                    throw new IOException("PHOTO_SCAN_CHECKPOINT_INVALID");
                var output = new RecoveryRangeOutput(runDirectory, "extra-photos", parser, MaximumPhoto, cancel);
                output.RestoreAll(ledger.Records, state.Position);
                if (state.Limited) throw new IOException("Дополнительный поиск ранее достиг ограничения. Найденные файлы проверены; начни отдельный поиск с меньшей областью.");
                if (journal.Resumed && progress != null) progress(state.Position, scan.Length);
                if (journal.Enabled && !journal.Resumed) journal.Save(state);
                byte[] block = new byte[blockBytes + 7];
                var candidates = new PhotoCandidateScanner();
                PngScratch pngScratch = null;
                while (!state.Complete && state.Position < scan.Length)
                {
                    cancel.ThrowIfCancellationRequested();
                    scan.Position = state.Position;
                    int length = (int)Math.Min(block.Length, scan.Length - state.Position);
                    if (!ReadExact(scan, block, length)) throw new IOException("PHOTO_SOURCE_TRUNCATED");
                    int limit = (int)Math.Min(blockBytes, scan.Length - state.Position);
                    var pending = new List<RecoveryRangeRecord>();
                    candidates.Visit(block, length, limit, cancel, (i, jpeg) =>
                    {
                        long offset = state.Position + i;
                        // Candidates are visited synchronously. Keep PNG scratch local
                        // to this recovery invocation; no shared state across workers.
                        long end;
                        if (jpeg) end = JpegEnd(parser, offset, cancel);
                        else {
                            if (pngScratch == null) pngScratch = new PngScratch();
                            end = PngEnd(parser, offset, cancel, pngScratch);
                        }
                        if (end <= offset) return;
                        if (ledger.Records.Count + pending.Count >= 100000)
                        {
                            state.Position += i;
                            state.Limited = true;
                            state.Output = ledger.Append(state.Output, pending);
                            journal.Save(state);
                            ledger.Accept(pending);
                            foreach (var record in pending) output.Restore(record);
                            SaveReport(reportPath, ledger.Records, "limited", journal.Resumed);
                            throw new IOException("Дополнительный поиск достиг ограничения 100 000 изображений. Уже подтверждённые файлы сохранены.");
                        }
                        pending.Add(output.Plan(offset, end - offset, jpeg ? ".jpg" : ".png"));
                    });
                    cancel.ThrowIfCancellationRequested();
                    state.Position += limit;
                    state.Complete = state.Position == scan.Length;
                    state.Output = ledger.Append(state.Output, pending);
                    journal.Save(state); // The parent acknowledges every range before its named output.
                    ledger.Accept(pending);
                    foreach (var record in pending) output.Restore(record);
                    if (progress != null) progress(state.Position, scan.Length);
                }
                if (!state.Complete) { state.Complete = true; journal.Save(state); }
            }
            cancel.ThrowIfCancellationRequested();
            SaveReport(reportPath, ledger.Records, "complete", journal.Resumed);
            return ledger.Records.Count;
        }
        static void SaveReport(string path, IList<RecoveryRangeRecord> records, string status, bool resumed)
        {
            RecoveryCore.SaveJson(path, new { status = status, candidates = records.Count,
                maximumFileBytes = MaximumPhoto, resumedFromCheckpoint = resumed,
                files = records.Select(r => new { path = r.Path, offset = r.Offset, size = r.Bytes,
                    sha256 = r.Sha256, method = "byte-offset-structural",
                    check = r.Format == ".jpg" ? "JPEG markers and EOI" : "PNG chunks and CRC32" }).ToList() });
        }

        static bool IsPng(byte[] data, int index)
        {
            for (int j = 0; j < PngSignature.Length; j++) if (data[index + j] != PngSignature[j]) return false;
            return true;
        }

        static long JpegEnd(FileStream stream, long start, CancellationToken cancel)
        {
            stream.Position = start + 2;
            long limit = Math.Min(stream.Length, start + MaximumPhoto);
            bool frame = false, scan = false;
            int pending = -1, markers = 0;
            while (stream.Position < limit && markers++ < 10000)
            {
                cancel.ThrowIfCancellationRequested();
                int marker;
                if (pending >= 0) { marker = pending; pending = -1; }
                else
                {
                    if (stream.ReadByte() != 255) return -1;
                    do { marker = stream.ReadByte(); } while (marker == 255 && stream.Position < limit);
                }
                if (marker < 0 || marker == 0 || marker == 216) return -1;
                if (marker == 217) return frame && scan ? stream.Position : -1;
                if (marker == 1 || (marker >= 208 && marker <= 215)) continue;
                if (marker < 192 || marker > 254) return -1;
                int high = stream.ReadByte(), low = stream.ReadByte();
                if (high < 0 || low < 0) return -1;
                int size = (high << 8) | low;
                if (size < 2 || stream.Position + size - 2 > limit) return -1;
                long next = stream.Position + size - 2;
                if (IsFrame(marker))
                {
                    if (size < 8) return -1;
                    int precision = stream.ReadByte(); int height = ReadBig16(stream), width = ReadBig16(stream);
                    if (precision <= 0 || precision > 16 || width <= 0 || height <= 0 || (long)width * height > 100000000L) return -1;
                    frame = true;
                }
                stream.Position = next;
                if (marker != 218) continue;
                if (!frame || size < 6) return -1;
                scan = true;
                while (stream.Position < limit)
                {
                    if ((stream.Position & 65535) == 0) cancel.ThrowIfCancellationRequested();
                    if (stream.ReadByte() != 255) continue;
                    int value;
                    do { value = stream.ReadByte(); } while (value == 255 && stream.Position < limit);
                    if (value < 0) return -1;
                    if (value == 0 || (value >= 208 && value <= 215)) continue;
                    if (value == 217) return stream.Position;
                    pending = value; break;
                }
                if (pending < 0) return -1;
            }
            return -1;
        }

        static bool IsFrame(int marker) { return marker >= 192 && marker <= 207 && marker != 196 && marker != 200 && marker != 204; }
        static int ReadBig16(Stream stream) { int a = stream.ReadByte(), b = stream.ReadByte(); return a < 0 || b < 0 ? -1 : (a << 8) | b; }
        static uint ReadBig32(byte[] bytes, int offset) { return ((uint)bytes[offset] << 24) | ((uint)bytes[offset + 1] << 16) | ((uint)bytes[offset + 2] << 8) | bytes[offset + 3]; }

        sealed class PngScratch
        {
            internal readonly byte[] Header = new byte[8], Expected = new byte[4];
            byte[] chunk;
            internal byte[] Chunk
            {
                get { if (chunk == null) chunk = new byte[65536]; return chunk; }
            }
        }

        static long PngEnd(FileStream stream, long start, CancellationToken cancel, PngScratch scratch)
        {
            stream.Position = start + 8;
            long limit = Math.Min(stream.Length, start + MaximumPhoto);
            byte[] header = scratch.Header, expected = scratch.Expected;
            bool first = true, data = false;
            int chunks = 0;
            while (stream.Position + 12 <= limit && chunks++ < 100000)
            {
                cancel.ThrowIfCancellationRequested();
                if (!ReadExact(stream, header, 8)) return -1;
                uint length = ReadBig32(header, 0);
                if (length > MaximumPhoto || stream.Position + length + 4 > limit) return -1;
                for (int i = 4; i < 8; i++) if (!((header[i] >= 65 && header[i] <= 90) || (header[i] >= 97 && header[i] <= 122))) return -1;
                string type = Encoding.ASCII.GetString(header, 4, 4);
                if (first && (type != "IHDR" || length != 13)) return -1;
                if (!first && type == "IHDR") return -1;
                uint crc = 0xffffffff;
                for (int i = 4; i < 8; i++) crc = CrcTable[(crc ^ header[i]) & 255] ^ (crc >> 8);
                uint remaining = length;
                while (remaining > 0)
                {
                    cancel.ThrowIfCancellationRequested();
                    // Only allocate the body scratch after validating the chunk
                    // header. ReadExact replaces every byte that the CRC consumes.
                    byte[] chunk = scratch.Chunk;
                    int count = (int)Math.Min((uint)chunk.Length, remaining);
                    if (!ReadExact(stream, chunk, count)) return -1;
                    if (first)
                    {
                        uint width = ReadBig32(chunk, 0), height = ReadBig32(chunk, 4);
                        if (width == 0 || height == 0 || (ulong)width * height > 100000000UL) return -1;
                    }
                    for (int i = 0; i < count; i++) crc = CrcTable[(crc ^ chunk[i]) & 255] ^ (crc >> 8);
                    remaining -= (uint)count;
                }
                if (!ReadExact(stream, expected, 4) || (crc ^ 0xffffffff) != ReadBig32(expected, 0)) return -1;
                first = false;
                if (type == "IDAT") data = true;
                if (type == "IEND") return length == 0 && data ? stream.Position : -1;
            }
            return -1;
        }

        static bool ReadExact(Stream stream, byte[] buffer, int length)
        {
            int total = 0;
            while (total < length) { int read = stream.Read(buffer, total, length - total); if (read == 0) return false; total += read; }
            return true;
        }
        static uint[] CreateCrcTable()
        {
            var table = new uint[256];
            for (uint n = 0; n < 256; n++) { uint c = n; for (int bit = 0; bit < 8; bit++) c = (c & 1) != 0 ? 0xedb88320 ^ (c >> 1) : c >> 1; table[n] = c; }
            return table;
        }
    }
}
