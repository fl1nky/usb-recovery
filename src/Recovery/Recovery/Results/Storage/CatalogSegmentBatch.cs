using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Threading;

namespace UsbRecovery
{
    // Provisional, single-owner staging only. No path, disk write, parser cursor, resume or
    // publishing. Supply only callbacks from CatalogJsonReader on the held catalogue stream.
    // Seal freezes a batch; it does NOT make a parser callback or its data trustworthy.
    internal sealed class CatalogSegmentBatch
    {
        internal const int MaximumRows = CatalogSegmentManifest.MaximumSegmentRows;
        internal const int MaximumPayloadBytes = CatalogSegmentManifest.MaximumPayloadBytes;
        const int BufferBytes = 64 * 1024;
        static readonly byte[] Empty = new byte[0];

        sealed class Row
        {
            internal readonly long Start, End;
            internal readonly byte[] Payload;
            internal Row(long start, long end, byte[] payload)
            {
                Start = start; End = end;
                Payload = (byte[])payload.Clone();
            }
        }

        readonly Row[] rows = new Row[MaximumRows];
        readonly long jsonBytes;
        internal int FirstOrdinal { get; private set; }
        internal int Count { get; private set; }
        internal long PayloadBytes { get; private set; }
        bool frozen;
        internal long FirstStart { get { RequireRows(); return rows[0].Start; } }
        internal long LastEnd { get { RequireRows(); return rows[Count - 1].End; } }

        internal CatalogSegmentBatch(int firstOrdinal, long jsonBytes)
        {
            if (firstOrdinal < 0 || firstOrdinal >= CatalogJsonReader.MaximumCandidates)
                throw new ArgumentOutOfRangeException("firstOrdinal");
            if (jsonBytes <= 0 || jsonBytes > CatalogJsonReader.MaximumInputBytes)
                throw new ArgumentOutOfRangeException("jsonBytes");
            FirstOrdinal = firstOrdinal;
            this.jsonBytes = jsonBytes;
        }

        // False ONLY means a valid next row must start a fresh segment. A rejection/false
        // changes nothing. Even before the first retained row, each preceding candidate needs
        // at least two braces and a separator. These bounds do not prove JSON grammar.
        internal bool TryAdd(int ordinal, long start, long end, byte[] payload)
        {
            if (frozen) throw new InvalidOperationException("The provisional batch is sealed.");
            if (ordinal != FirstOrdinal + Count || ordinal >= CatalogJsonReader.MaximumCandidates)
                throw new InvalidDataException("Expected the next contiguous candidate ordinal.");
            if (start < 3L * ordinal || end <= start || end > jsonBytes || end - start < 2 ||
                end - start > CatalogRowStore.MaximumRowBytes || (Count != 0 && start <= LastEnd))
                throw new InvalidDataException("Invalid raw candidate span or missing separator space.");
            if (payload == null || payload.Length == 0 || payload.Length > CatalogRowStore.MaximumRowBytes)
                throw new InvalidDataException("Invalid encoded candidate size.");
            if (Count == MaximumRows || PayloadBytes + payload.Length > MaximumPayloadBytes)
                return false;

            rows[Count] = new Row(start, end, payload);
            ++Count;
            PayloadBytes += payload.Length;
            return true;
        }

        void RequireRows()
        {
            if (Count == 0) throw new InvalidOperationException("Empty batch has no segment.");
        }

        void RequireSealed()
        {
            if (!frozen) throw new InvalidOperationException("Seal the nonempty batch first.");
        }

        internal void Seal() { RequireRows(); frozen = true; }

        // A caller can supply this to a verifier or a staging RowStore. Mutable arrays
        // are never shared with the batch; enumeration clones one bounded row at a time.
        internal IEnumerable<byte[]> CopyRows() { RequireSealed(); return CopyCore(); }
        IEnumerable<byte[]> CopyCore()
        {
            for (int i = 0; i < Count; ++i) yield return (byte[])rows[i].Payload.Clone();
        }

        static void AppendLE(SHA256 sha, long value, byte[] scratch, int size)
        {
            for (int i = 0; i < size; ++i) { scratch[i] = (byte)(value & 255); value >>= 8; }
            sha.TransformBlock(scratch, 0, size, scratch, 0);
        }

        static string Finish(SHA256 sha, CancellationToken cancel)
        {
            cancel.ThrowIfCancellationRequested();
            sha.TransformFinalBlock(Empty, 0, 0);
            cancel.ThrowIfCancellationRequested();
            return BitConverter.ToString(sha.Hash).Replace("-", "").ToLowerInvariant();
        }

        // v1 TypedRowsSha256: SHA-256(concat(LE32(length), encoded row)), in ordinal order.
        internal string ComputeTypedRowsSha256(CancellationToken cancel)
        {
            RequireSealed(); cancel.ThrowIfCancellationRequested();
            using (SHA256 sha = SHA256.Create())
            {
                byte[] scratch = new byte[4];
                for (int i = 0; i < Count; ++i)
                {
                    cancel.ThrowIfCancellationRequested();
                    byte[] data = rows[i].Payload;
                    AppendLE(sha, data.Length, scratch, 4);
                    sha.TransformBlock(data, 0, data.Length, data, 0);
                }
                return Finish(sha, cancel);
            }
        }

        // v1 RawSpanSha256: SHA-256(concat(LE64(start), LE64(end), exact source[start:end])),
        // in ordinal order. Requires the SAME held, stable, read-only seekable source used
        // for full parsing. Call AFTER the reader returns, never inside its callback. On
        // success restore its position; on failure leave it open with unspecified position.
        // This digest excludes gaps/envelope and does not verify typed bytes or provenance.
        // For prefix verification a caller must independently reparse FROM ZERO, compare every
        // row's ordinal, physical span and encoded bytes / both segment hashes to the stored
        // prefix, finish the aggregate + EOF checks and reverify the original full-file
        // CatalogImportBinding. A partial batch or digest cannot authorize resume/activation.
        internal string ComputeRawSpanSha256(Stream source, CancellationToken cancel)
        {
            RequireSealed(); cancel.ThrowIfCancellationRequested();
            if (source == null) throw new ArgumentNullException("source");
            if (!source.CanRead || !source.CanSeek || source.CanWrite)
                throw new ArgumentException("Expected a held, read-only, seekable catalogue.", "source");
            if (source.Length != jsonBytes)
                throw new InvalidDataException("Catalogue length differs from the declared generation.");
            long previousPosition = source.Position;
            using (SHA256 sha = SHA256.Create())
            {
                byte[] header = new byte[8], buffer = new byte[BufferBytes];
                for (int i = 0; i < Count; ++i)
                {
                    cancel.ThrowIfCancellationRequested();
                    Row row = rows[i];
                    AppendLE(sha, row.Start, header, 8);
                    AppendLE(sha, row.End, header, 8);
                    if (source.Seek(row.Start, SeekOrigin.Begin) != row.Start)
                        throw new IOException("Cannot seek to the candidate start.");
                    long length = row.End - row.Start, remaining = length;
                    while (remaining > 0)
                    {
                        cancel.ThrowIfCancellationRequested();
                        int requested = (int)Math.Min(remaining, buffer.Length);
                        int received = source.Read(buffer, 0, requested);
                        cancel.ThrowIfCancellationRequested();
                        if (received <= 0 || received > requested)
                            throw new InvalidDataException("Could not read the entire candidate.");
                        if ((remaining == length && buffer[0] != (byte)'{') ||
                            (remaining == received && buffer[received - 1] != (byte)'}'))
                            throw new InvalidDataException("Candidate span does not start/end with braces.");
                        sha.TransformBlock(buffer, 0, received, buffer, 0);
                        remaining -= received;
                    }
                    if (source.Position != row.End) throw new IOException("Incorrect candidate end position.");
                }
                if (source.Length != jsonBytes) throw new InvalidDataException("Catalogue length changed.");
                string digest = Finish(sha, cancel);
                if (source.Seek(previousPosition, SeekOrigin.Begin) != previousPosition)
                    throw new IOException("Cannot restore catalogue position.");
                cancel.ThrowIfCancellationRequested();
                return digest;
            }
        }
    }
}
