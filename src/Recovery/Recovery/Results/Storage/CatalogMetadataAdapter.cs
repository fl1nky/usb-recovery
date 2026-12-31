using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace UsbRecovery
{
    // Typed immutable metadata adapter. The caller supplies independent source,
    // settings and evidence manifest digests; neither these digests nor row
    // checksums authenticate the original content or its recovery evidence.
    // This adapter is not yet a production import, query provider or UI.
    internal sealed class CatalogMetadataAdapter : IDisposable
    {
        internal const int SchemaVersion = 1;
        internal const int MaximumStringBytes = 64 * 1024, MaximumListEntries = 100000;
        static readonly byte[] Magic = Encoding.ASCII.GetBytes("URCATMD1");
        static readonly byte[] BindingDomain = Encoding.ASCII.GetBytes("USBRecovery/CatalogMetadataAdapter/v1\0");
        static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);
        readonly CatalogRowStore store;

        CatalogMetadataAdapter(CatalogRowStore value) { store = value; }
        internal int Count { get { return store.Count; } }

        static InvalidDataException Bad(string reason)
        { return new InvalidDataException("Catalogue metadata v1: " + reason); }
        static int Hex(char c)
        {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        }
        static bool IsHash(string value)
        {
            if (value == null || value.Length != 64) return false;
            foreach (char c in value) if (Hex(c) < 0) return false;
            return true;
        }

        // Fixed-length binary inputs and a distinct schema domain prevent
        // concatenation ambiguity and accidental use of the raw-row binding.
        internal static string ComputeBinding(string sourceSha256,string settingsSha256,string evidenceSha256)
        {
            var values = new [] { sourceSha256, settingsSha256, evidenceSha256 };
            var bytes = new byte[BindingDomain.Length + 96];
            Buffer.BlockCopy(BindingDomain, 0, bytes, 0, BindingDomain.Length);
            for (int n = 0; n < values.Length; n++)
            {
                if (!IsHash(values[n])) throw new ArgumentException("Expected SHA-256 source, settings and evidence digests.");
                for (int i = 0; i < 32; i++)
                    bytes[BindingDomain.Length + n * 32 + i] = (byte)(Hex(values[n][2*i])*16 + Hex(values[n][2*i+1]));
            }
            using (var sha = SHA256.Create())
                return BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-", "").ToLowerInvariant();
        }

        static void ValidateCount<T>(List<T> list, bool nullable)
        {
            if ((list == null && !nullable) || (list != null && list.Count > MaximumListEntries))
                throw Bad("missing or oversized list");
        }
        static void Nonnegative(long? value)
        { if (value.HasValue && value.Value < 0) throw Bad("negative numeric field"); }

        // Candidate paths are relative archive references, not filesystem
        // instructions. Preserve exact Unicode/letter case/separators; validate
        // Windows syntax without reading or resolving anything on disk.
        static string CandidateKey(string value)
        {
            if (String.IsNullOrEmpty(value) || value.Length > 32768) throw Bad("missing or oversized candidate path");
            string normalized = value.Replace('\\', '/');
            foreach (string part in normalized.Split('/'))
            {
                if (part.Length == 0 || part == "." || part == ".." ||
                    part.EndsWith(".", StringComparison.Ordinal) || part.EndsWith(" ", StringComparison.Ordinal))
                    throw Bad("unsafe candidate path component");
                foreach (char c in part)
                    if (c < 32 || "<>:\"|?*".IndexOf(c) >= 0) throw Bad("unsafe candidate path character");
                string stem = part.Split('.')[0].TrimEnd(' ').ToUpperInvariant();
                if (stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL" ||
                    stem == "CONIN$" || stem == "CONOUT$" ||
                    stem.Length == 4 && (stem.StartsWith("COM",StringComparison.Ordinal) || stem.StartsWith("LPT",StringComparison.Ordinal)) &&
                    "123456789¹²³".IndexOf(stem[3]) >= 0)
                    throw Bad("reserved candidate path component");
            }
            return normalized;
        }

        static void Reference(string value, HashSet<string> candidates, bool optional)
        {
            if (value == null && optional) return;
            if (!candidates.Contains(CandidateKey(value))) throw Bad("candidate reference absent from row");
        }
        static void Extents(List<FileExtent> ranges,long? sourceBytes,bool complete,long itemBytes)
        {
            ValidateCount(ranges,false);
            if (complete && ranges.Count == 0) throw Bad("empty complete map");
            long total = 0;
            foreach (var range in ranges)
            {
                if (range == null || range.Offset < 0 || range.Length <= 0 ||
                    range.Offset > Int64.MaxValue - range.Length ||
                    sourceBytes.HasValue && range.Offset > sourceBytes.Value - range.Length)
                    throw Bad("invalid extent");
                if (complete)
                {
                    if (range.Length > itemBytes - total) throw Bad("complete map exceeds row bytes");
                    total += range.Length;
                }
            }
            if (complete)
            {
                if (total != itemBytes) throw Bad("incomplete complete-map length");
                // The caller's logical ordering is kept. Use a temporary sorted
                // copy only for the same non-overlap check FileEvidence uses.
                var sorted = ranges.ToArray();
                Array.Sort(sorted, (a,b) => a.Offset.CompareTo(b.Offset));
                long end = -1;
                foreach (var extent in sorted)
                {
                    if (extent.Offset < end) throw Bad("overlapping complete-map extents");
                    end = extent.Offset + extent.Length;
                }
            }
        }
        static void Validate(RecoveredItem row)
        {
            if (row == null || String.IsNullOrEmpty(row.Name) || !IsHash(row.Sha256))
                throw Bad("missing row identity or invalid SHA-256");
            Nonnegative(row.Bytes); Nonnegative(row.SourceOffset); Nonnegative(row.UnreadBytes);
            Nonnegative(row.SourceVolumeOffset); Nonnegative(row.SourceMapGroupsOmitted);
            if (row.UnreadBytes > row.Bytes || row.SourceMapGroupsLimited != (row.SourceMapGroupsOmitted > 0))
                throw Bad("inconsistent unread/omitted metadata");
            ValidateCount(row.Copies,false);
            var candidates = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { CandidateKey(row.Path) };
            foreach (string copy in row.Copies) candidates.Add(CandidateKey(copy));
            Reference(row.SourceCandidatePath,candidates,true);
            ValidateCount(row.OriginalLocations,false);
            foreach (var location in row.OriginalLocations)
            {
                if (location == null) throw Bad("missing original-location record");
                Nonnegative(location.VolumeOffset); Reference(location.CandidatePath,candidates,false);
                ValidateCount(location.Components,true);
                // Original paths and components are evidence-only text.
                // No normalization or conversion into candidate paths.
            }
            Extents(row.SourceRanges,null,false,row.Bytes);
            ValidateCount(row.SourceRangeAlternatives,false);
            foreach (var map in row.SourceRangeAlternatives) Extents(map,null,false,row.Bytes);
            ValidateCount(row.SourceMapGroups,false);
            foreach (var group in row.SourceMapGroups)
            {
                if (group == null) throw Bad("missing source-map group");
                Reference(group.SourceCandidatePath,candidates,false); Nonnegative(group.SourceBytes);
                if (group.SourceSha256 != null && !IsHash(group.SourceSha256) ||
                    group.SourceScopeVerified && (!IsHash(group.SourceSha256) || !group.SourceBytes.HasValue || group.SourceBytes.Value <= 0))
                    throw Bad("invalid source map identity");
                ValidateCount(group.Maps,false);
                if (group.Maps.Count == 0) throw Bad("missing source-map ranges");
                foreach (var map in group.Maps)
                {
                    // Incomplete or unverified maps are evidence too, and may
                    // carry a reported but unverified source size. Do not treat
                    // that size as independently established.
                    if (map == null || map.Count == 0) throw Bad("empty source-map ranges");
                    Extents(map, group.SourceScopeVerified || group.MappingComplete ? group.SourceBytes : null,
                        group.MappingComplete, row.Bytes);
                }
            }
        }

        sealed class Writer : IDisposable
        {
            readonly MemoryStream stream = new MemoryStream();
            readonly BinaryWriter writer;
            internal Writer() { writer = new BinaryWriter(stream,Utf8); }
            void Reserve(int size)
            {
                if (size < 0 || stream.Length > CatalogRowStore.MaximumRowBytes - size)
                    throw Bad("row byte bound exceeded");
            }
            internal void Raw(byte[] value) { Reserve(value.Length); writer.Write(value); }
            internal void Int(int value) { Reserve(4); writer.Write(value); }
            internal void Long(long value) { Reserve(8); writer.Write(value); }
            internal void Bool(bool value) { Reserve(1); writer.Write((byte)(value ? 1 : 0)); }
            internal void NullableLong(long? value) { Bool(value.HasValue); if (value.HasValue) Long(value.Value); }
            internal void String(string value)
            {
                if (value == null) { Int(-1); return; }
                if (value.Length > MaximumStringBytes) throw Bad("text byte bound exceeded");
                int size;
                try { size = Utf8.GetByteCount(value); }
                catch (EncoderFallbackException) { throw Bad("invalid Unicode"); }
                if (size > MaximumStringBytes) throw Bad("text byte bound exceeded");
                Reserve(4+size); Int(size); if (size > 0) Raw(Utf8.GetBytes(value));
            }
            internal void List<T>(List<T> values,Action<T> encode,bool nullable)
            {
                ValidateCount(values,nullable);
                if (values == null) { Int(-1); return; }
                Int(values.Count); foreach (T value in values) encode(value);
            }
            internal byte[] Finish() { writer.Flush(); return stream.ToArray(); }
            public void Dispose() { writer.Dispose(); }
        }

        sealed class Reader : IDisposable
        {
            readonly MemoryStream stream;
            readonly BinaryReader reader;
            internal Reader(byte[] value)
            { stream = new MemoryStream(value,false); reader = new BinaryReader(stream,Utf8); }
            long Remaining { get { return stream.Length - stream.Position; } }
            void Require(int bytes)
            { if (bytes < 0 || bytes > Remaining) throw Bad("truncated field"); }
            internal void Header()
            {
                Require(Magic.Length+4);
                foreach (byte value in Magic) if (reader.ReadByte() != value) throw Bad("unknown row marker");
                if (Int() != SchemaVersion) throw Bad("unknown schema version");
            }
            internal int Int() { Require(4); return reader.ReadInt32(); }
            internal long Long() { Require(8); return reader.ReadInt64(); }
            internal bool Bool()
            {
                Require(1); byte value = reader.ReadByte(); if (value > 1) throw Bad("invalid boolean tag"); return value == 1;
            }
            internal long? NullableLong() { return Bool() ? (long?)Long() : null; }
            internal string String()
            {
                int size = Int(); if (size == -1) return null;
                if (size > MaximumStringBytes) throw Bad("text byte bound exceeded");
                Require(size);
                try { return Utf8.GetString(reader.ReadBytes(size)); }
                catch (DecoderFallbackException) { throw Bad("invalid UTF-8"); }
            }
            internal List<T> List<T>(Func<T> decode,int minimumBytes,bool nullable)
            {
                int count = Int();
                if (count == -1 && nullable) return null;
                if (count < 0 || count > MaximumListEntries || count > Remaining/minimumBytes)
                    throw Bad("invalid list count");
                var values = new List<T>(count);
                for (int i = 0; i < count; i++) values.Add(decode());
                return values;
            }
            internal void Finish() { if (Remaining != 0) throw Bad("unexpected trailing data"); }
            public void Dispose() { reader.Dispose(); }
        }

        static void WriteExtents(Writer w,List<FileExtent> list)
        { w.List(list,x=>{if(x==null)throw Bad("missing extent");w.Long(x.Offset);w.Long(x.Length);},false); }
        static List<FileExtent> ReadExtents(Reader r)
        { return r.List(()=>new FileExtent{Offset=r.Long(),Length=r.Long()},16,false); }
        static void WriteMaps(Writer w,List<List<FileExtent>> maps)
        { w.List(maps,x=>WriteExtents(w,x),false); }
        static List<List<FileExtent>> ReadMaps(Reader r)
        { return r.List(()=>ReadExtents(r),4,false); }

        internal static byte[] Encode(RecoveredItem item)
        {
            if (item == null) throw Bad("missing row");
            using (var w = new Writer())
            {
                w.Raw(Magic); w.Int(SchemaVersion);
                w.String(item.Name); w.String(item.Path); w.String(item.Extension); w.String(item.Category);
                w.String(item.Method); w.String(item.Status); w.String(item.Sha256); w.String(item.Note);
                w.String(item.Quality); w.String(item.QualityLabel); w.String(item.IntegrityDetail);
                w.String(item.OriginalPath); w.String(item.OriginalPathStatus); w.String(item.OriginalPathEvidence);
                w.String(item.SourceCandidatePath); w.NullableLong(item.SourceVolumeOffset);
                w.List(item.OriginalLocations,x=>{
                    if (x==null) throw Bad("missing original-location record");
                    w.String(x.Path);w.String(x.Status);w.String(x.Evidence);w.String(x.CandidatePath);
                    w.String(x.FileSystem);w.String(x.VolumeId);w.String(x.SnapshotId);w.String(x.CheckpointId);
                    w.NullableLong(x.VolumeOffset);w.List(x.Components,w.String,true);
                },false);
                w.NullableLong(item.SourceOffset); w.NullableLong(item.UnreadBytes);
                WriteExtents(w,item.SourceRanges); WriteMaps(w,item.SourceRangeAlternatives);
                w.List(item.SourceMapGroups,x=>{
                    if (x==null) throw Bad("missing source-map group");
                    w.String(x.SourceCandidatePath);w.String(x.SourceSha256);w.String(x.VerificationStatus);w.String(x.Note);
                    w.NullableLong(x.SourceBytes);w.Bool(x.SourceScopeVerified);w.Bool(x.MappingComplete);WriteMaps(w,x.Maps);
                },false);
                w.Bool(item.SourceMapGroupsLimited); w.Int(item.SourceMapGroupsOmitted);
                w.Long(item.Bytes); w.List(item.Copies,w.String,false);
                Validate(item); // Structural work is now bounded by the serialized row.
                return w.Finish();
            }
        }

        internal static RecoveredItem Decode(byte[] row)
        {
            if (row == null || row.Length == 0 || row.Length > CatalogRowStore.MaximumRowBytes)
                throw Bad("invalid row byte length");
            using (var r = new Reader(row))
            {
                r.Header();
                var item = new RecoveredItem {
                    Name=r.String(),Path=r.String(),Extension=r.String(),Category=r.String(),
                    Method=r.String(),Status=r.String(),Sha256=r.String(),Note=r.String(),
                    Quality=r.String(),QualityLabel=r.String(),IntegrityDetail=r.String(),
                    OriginalPath=r.String(),OriginalPathStatus=r.String(),OriginalPathEvidence=r.String(),
                    SourceCandidatePath=r.String(),SourceVolumeOffset=r.NullableLong(),
                    OriginalLocations=r.List(()=>new OriginalLocation {
                        Path=r.String(),Status=r.String(),Evidence=r.String(),CandidatePath=r.String(),
                        FileSystem=r.String(),VolumeId=r.String(),SnapshotId=r.String(),CheckpointId=r.String(),
                        VolumeOffset=r.NullableLong(),Components=r.List(r.String,4,true)
                    },37,false),
                    SourceOffset=r.NullableLong(),UnreadBytes=r.NullableLong(),
                    SourceRanges=ReadExtents(r),SourceRangeAlternatives=ReadMaps(r),
                    SourceMapGroups=r.List(()=>new SourceMapGroup {
                        SourceCandidatePath=r.String(),SourceSha256=r.String(),VerificationStatus=r.String(),Note=r.String(),
                        SourceBytes=r.NullableLong(),SourceScopeVerified=r.Bool(),MappingComplete=r.Bool(),Maps=ReadMaps(r)
                    },23,false),
                    SourceMapGroupsLimited=r.Bool(),SourceMapGroupsOmitted=r.Int(),Bytes=r.Long(),
                    Copies=r.List(r.String,4,false)
                };
                r.Finish(); Validate(item); return item;
            }
        }

        static IEnumerable<byte[]> EncodeRows(IEnumerable<RecoveredItem> rows,CancellationToken cancel)
        {
            foreach (var row in rows) { cancel.ThrowIfCancellationRequested(); yield return Encode(row); }
        }
        internal static void WriteNew(string directory,string sourceSha256,string settingsSha256,string evidenceSha256,
            IEnumerable<RecoveredItem> rows,CancellationToken cancel)
        {
            if (rows == null) throw new ArgumentNullException("rows");
            cancel.ThrowIfCancellationRequested();
            CatalogRowStore.WriteNew(directory,ComputeBinding(sourceSha256,settingsSha256,evidenceSha256),EncodeRows(rows,cancel),cancel);
        }
        internal static CatalogMetadataAdapter Open(string directory,string sourceSha256,string settingsSha256,string evidenceSha256,CancellationToken cancel)
        {
            return new CatalogMetadataAdapter(CatalogRowStore.Open(directory,ComputeBinding(sourceSha256,settingsSha256,evidenceSha256),cancel));
        }
        internal RecoveredItem[] ReadPage(int start,int count,CancellationToken cancel)
        {
            byte[][] rows = store.ReadPage(start,count,cancel);
            var result = new RecoveredItem[rows.Length];
            for (int i = 0; i < rows.Length; i++) { cancel.ThrowIfCancellationRequested(); result[i] = Decode(rows[i]); }
            cancel.ThrowIfCancellationRequested();
            return result;
        }
        public void Dispose() { store.Dispose(); }
    }
}
