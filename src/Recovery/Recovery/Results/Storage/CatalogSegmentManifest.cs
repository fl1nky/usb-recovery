using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace UsbRecovery
{
    // Experimental phase-A manifest. A fixed record has no paths or parser
    // cursor. Digests bind claims but are not authenticators: independently
    // verify the generation, segment bytes, row spans, typed rows and terminal
    // manifest hash. Call ValidateNext from genesis for each link in order.
    // RawSpan SHA feeds LE64(start)+LE64(end)+exact raw bytes [start,end)
    // for every row in ordinal order; TypedRows SHA feeds LE32(length) then
    // the encoded row bytes. A separate verified batch computes these values.
    // Nothing here opens a file, publishes an active head or resumes a scan.
    internal sealed class CatalogSegmentManifest
    {
        internal const int Version = 1, MaximumSegments = 8192, RecordBytes = 236;
        internal const int MaximumSegmentRows = 256, MaximumPayloadBytes = 4 * 1024 * 1024;
        const int StoreHeaderBytes = 160, StoreEntryBytes = 48;
        static readonly byte[] Magic = Encoding.ASCII.GetBytes("URCATSEG");
        static readonly string GenesisDigest = new string('0', 64);

        internal readonly int Sequence, FirstOrdinal, Count, CumulativeRows;
        internal readonly long FirstStart, LastEnd, PayloadBytes, SegmentFileBytes;
        internal readonly long CumulativePayloadBytes, CumulativeSegmentFileBytes;
        internal readonly string GenerationSha256, SegmentFileSha256, RawSpanSha256;
        internal readonly string TypedRowsSha256, PreviousManifestSha256;
        internal string ManifestSha256 { get; private set; }

        CatalogSegmentManifest(string generation, int sequence, int firstOrdinal, int count,
            long firstStart, long lastEnd, long payloadBytes, long segmentFileBytes,
            string segmentFile, string rawSpan, string typedRows, string previous,
            int cumulativeRows, long cumulativePayload, long cumulativeFiles)
        {
            GenerationSha256 = generation;
            Sequence = sequence; FirstOrdinal = firstOrdinal; Count = count;
            FirstStart = firstStart; LastEnd = lastEnd;
            PayloadBytes = payloadBytes; SegmentFileBytes = segmentFileBytes;
            SegmentFileSha256 = segmentFile; RawSpanSha256 = rawSpan;
            TypedRowsSha256 = typedRows; PreviousManifestSha256 = previous;
            CumulativeRows = cumulativeRows; CumulativePayloadBytes = cumulativePayload;
            CumulativeSegmentFileBytes = cumulativeFiles;
            ValidateRecord();
            using (SHA256 sha = SHA256.Create()) ManifestSha256 = Hex(sha.ComputeHash(Serialize()));
        }

        static int Nibble(char c)
        {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        }

        static byte[] Digest(string text, string name)
        {
            if (text == null || text.Length != 64) throw new ArgumentException("Expected 64 hexadecimal SHA-256 digits.", name);
            byte[] result = new byte[32];
            for (int i = 0; i < result.Length; ++i)
            {
                int high = Nibble(text[2*i]), low = Nibble(text[2*i+1]);
                if (high < 0 || low < 0) throw new ArgumentException("Invalid SHA-256 digit.", name);
                result[i] = (byte)((high << 4) | low);
            }
            return result;
        }

        static string Hex(byte[] value) { return BitConverter.ToString(value).Replace("-", "").ToLowerInvariant(); }
        static string Canonical(string text, string name) { return Hex(Digest(text, name)); }

        static void Require(bool condition, string message)
        {
            if (!condition) throw new InvalidDataException(message);
        }

        static void ValidateBounds(int sequence, int firstOrdinal, int count, long firstStart,
            long lastEnd, long payloadBytes, long segmentFileBytes)
        {
            Require(sequence >= 0 && sequence < MaximumSegments, "Segment sequence outside bounds.");
            Require(firstOrdinal >= sequence && firstOrdinal <= sequence * MaximumSegmentRows && count > 0 && count <= MaximumSegmentRows &&
                firstOrdinal <= CatalogJsonReader.MaximumCandidates - count, "Segment ordinal/count outside importer bounds.");
            Require(firstStart >= 3L * firstOrdinal && lastEnd > firstStart &&
                lastEnd <= CatalogJsonReader.MaximumInputBytes && lastEnd - firstStart >= 3L * count - 1 &&
                (count != 1 || lastEnd - firstStart <= CatalogRowStore.MaximumRowBytes),
                "Segment raw row envelope outside input bounds.");
            Require(payloadBytes >= count && payloadBytes <= MaximumPayloadBytes &&
                payloadBytes <= (long)count * CatalogRowStore.MaximumRowBytes, "Segment typed payload outside bounds.");
            Require(segmentFileBytes == StoreHeaderBytes + StoreEntryBytes * (long)count + payloadBytes,
                "Segment file length disagrees with v1 row store overhead.");
        }

        void ValidateRecord()
        {
            ValidateBounds(Sequence, FirstOrdinal, Count, FirstStart, LastEnd, PayloadBytes, SegmentFileBytes);
            Require(CumulativeRows == FirstOrdinal + Count, "Cumulative row count mismatch.");

            // Validate prior counters by bounded subtraction, not unchecked
            // arithmetic on untrusted signed header fields. Every prior row
            // has positive payload; each segment and row had an upper bound.
            Require(CumulativePayloadBytes >= PayloadBytes &&
                CumulativePayloadBytes <= CatalogRowStore.MaximumStoreBytes,
                "Cumulative payload outside bounds.");
            long previousPayload = CumulativePayloadBytes - PayloadBytes;
            Require(previousPayload >= FirstOrdinal &&
                previousPayload <= (long)Sequence * MaximumPayloadBytes &&
                previousPayload <= (long)FirstOrdinal * CatalogRowStore.MaximumRowBytes,
                "Cumulative payload disagrees with prior segment/row counts.");
            long compactedBytes = StoreHeaderBytes + (long)StoreEntryBytes * CumulativeRows + CumulativePayloadBytes;
            Require(compactedBytes <= CatalogRowStore.MaximumStoreBytes, "Cumulative payload/index exceed final store limit.");
            Require(CumulativeSegmentFileBytes == compactedBytes + (long)StoreHeaderBytes * Sequence,
                "Cumulative segment file bytes mismatch.");

            if (Sequence == 0)
                Require(FirstOrdinal == 0 && PreviousManifestSha256 == GenesisDigest,
                    "Genesis must have zero ordinal and previous digest.");
            else
                Require(PreviousManifestSha256 != GenesisDigest, "Non-genesis segment cannot omit previous digest.");
        }

        internal static CatalogSegmentManifest Create(string generationSha256, int sequence, int firstOrdinal,
            int count, long firstStart, long lastEnd, long payloadBytes, long segmentFileBytes,
            string segmentFileSha256, string rawSpanSha256, string typedRowsSha256, CatalogSegmentManifest previous)
        {
            ValidateBounds(sequence, firstOrdinal, count, firstStart, lastEnd, payloadBytes, segmentFileBytes);
            var next = new CatalogSegmentManifest(Canonical(generationSha256, "generationSha256"),
                sequence, firstOrdinal, count, firstStart, lastEnd, payloadBytes, segmentFileBytes,
                Canonical(segmentFileSha256, "segmentFileSha256"), Canonical(rawSpanSha256, "rawSpanSha256"),
                Canonical(typedRowsSha256, "typedRowsSha256"), previous == null ? GenesisDigest : previous.ManifestSha256,
                firstOrdinal + count, (previous == null ? 0 : previous.CumulativePayloadBytes) + payloadBytes,
                (previous == null ? 0 : previous.CumulativeSegmentFileBytes) + segmentFileBytes);
            // Create can check absolute maximum; callers must ALSO validate
            // against the independently measured exact JSON length.
            ValidateNext(generationSha256, CatalogJsonReader.MaximumInputBytes, previous, next);
            return next;
        }

        // Canonical fixed layout. BinaryWriter uses little-endian primitives,
        // digest fields are raw 32-byte values, no strings, padding or suffix.
        internal byte[] Serialize()
        {
            using (var buffer = new MemoryStream(RecordBytes))
            using (var writer = new BinaryWriter(buffer))
            {
                writer.Write(Magic); writer.Write(Version); writer.Write(Sequence);
                writer.Write(FirstOrdinal); writer.Write(Count);
                writer.Write(FirstStart); writer.Write(LastEnd); writer.Write(PayloadBytes); writer.Write(SegmentFileBytes);
                writer.Write(CumulativeRows); writer.Write(CumulativePayloadBytes); writer.Write(CumulativeSegmentFileBytes);
                writer.Write(Digest(GenerationSha256, "GenerationSha256"));
                writer.Write(Digest(SegmentFileSha256, "SegmentFileSha256"));
                writer.Write(Digest(RawSpanSha256, "RawSpanSha256"));
                writer.Write(Digest(TypedRowsSha256, "TypedRowsSha256"));
                writer.Write(Digest(PreviousManifestSha256, "PreviousManifestSha256"));
                writer.Flush();
                Require(buffer.Length == RecordBytes, "Unexpected manifest record length.");
                return buffer.ToArray();
            }
        }

        internal static CatalogSegmentManifest Deserialize(byte[] bytes)
        {
            if (bytes == null) throw new ArgumentNullException("bytes");
            Require(bytes.Length == RecordBytes, "Invalid manifest record length.");
            // Bounded defensive copy so later caller mutations cannot change the manifest.
            using (var buffer = new MemoryStream((byte[])bytes.Clone(), false))
            using (var reader = new BinaryReader(buffer))
            {
                for (int i = 0; i < Magic.Length; ++i)
                    Require(reader.ReadByte() == Magic[i], "Invalid manifest magic.");
                Require(reader.ReadInt32() == Version, "Unsupported manifest version.");
                int sequence = reader.ReadInt32(), ordinal = reader.ReadInt32(), count = reader.ReadInt32();
                long first = reader.ReadInt64(), last = reader.ReadInt64(), payload = reader.ReadInt64(), fileBytes = reader.ReadInt64();
                int cumulativeRows = reader.ReadInt32();
                long cumulativePayload = reader.ReadInt64(), cumulativeFiles = reader.ReadInt64();
                string generation = Hex(reader.ReadBytes(32)), file = Hex(reader.ReadBytes(32)),
                    span = Hex(reader.ReadBytes(32)), typed = Hex(reader.ReadBytes(32)), previous = Hex(reader.ReadBytes(32));
                Require(buffer.Position == RecordBytes, "Unexpected trailing bytes.");
                return new CatalogSegmentManifest(generation, sequence, ordinal, count, first, last, payload, fileBytes,
                    file, span, typed, previous, cumulativeRows, cumulativePayload, cumulativeFiles);
            }
        }

        // Validate against independent expectations. This checks ONE link
        // only; a chain verifier starts with null and checks every link. A
        // geometrically valid envelope does not claim that raw bytes within
        // it are all rows: separator/whitespace gaps are intentionally legal.
        internal static void ValidateNext(string expectedGenerationSha256, long jsonBytes,
            CatalogSegmentManifest previous, CatalogSegmentManifest next)
        {
            string expected = Canonical(expectedGenerationSha256, "expectedGenerationSha256");
            if (next == null) throw new ArgumentNullException("next");
            Require(jsonBytes > 0 && jsonBytes <= CatalogJsonReader.MaximumInputBytes, "Invalid independently verified JSON length.");
            Require(next.GenerationSha256 == expected && next.LastEnd <= jsonBytes,
                "Manifest generation/input length does not match independent binding.");
            if (previous == null)
            {
                Require(next.Sequence == 0 && next.FirstOrdinal == 0 && next.PreviousManifestSha256 == GenesisDigest,
                    "Chain must start with genesis.");
                Require(next.CumulativeRows == next.Count && next.CumulativePayloadBytes == next.PayloadBytes &&
                    next.CumulativeSegmentFileBytes == next.SegmentFileBytes, "Genesis cumulative counters mismatch.");
                return;
            }

            Require(previous.GenerationSha256 == expected, "Previous segment belongs to a different generation.");
            Require(next.Sequence == previous.Sequence + 1 && next.FirstOrdinal == previous.CumulativeRows &&
                next.PreviousManifestSha256 == previous.ManifestSha256,
                "Previous digest, segment sequence or row continuity mismatch.");
            Require(next.FirstStart > previous.LastEnd, "Adjacent/overlapping raw row envelopes leave no separator gap.");
            Require(next.CumulativeRows == previous.CumulativeRows + next.Count &&
                next.CumulativePayloadBytes == previous.CumulativePayloadBytes + next.PayloadBytes &&
                next.CumulativeSegmentFileBytes == previous.CumulativeSegmentFileBytes + next.SegmentFileBytes,
                "Manifest cumulative counters do not extend preceding segment.");
        }
    }
}
