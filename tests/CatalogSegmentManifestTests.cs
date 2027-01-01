using System;
using System.IO;
using UsbRecovery;

internal static class CatalogSegmentManifestTests
{
    static readonly string Generation = new string('A', 64), FileDigest = new string('b', 64),
        SpanDigest = new string('c', 64), TypedDigest = new string('d', 64);
    static int checks;
    static void Check(bool ok, string name)
    { if (!ok) throw new Exception("FAIL: " + name); ++checks; }
    static void Reject(Action action, string name)
    {
        try { action(); }
        catch (InvalidDataException) { ++checks; return; }
        throw new Exception("Accepted invalid input: " + name);
    }
    static CatalogSegmentManifest Make(int sequence, int ordinal, int count,
        long first, long last, long payload, CatalogSegmentManifest previous)
    {
        return CatalogSegmentManifest.Create(Generation, sequence, ordinal, count, first, last,
            payload, 160 + 48L * count + payload, FileDigest, SpanDigest, TypedDigest, previous);
    }
    static byte[] ReplaceInt32(CatalogSegmentManifest m, int offset, int value)
    { byte[] b = m.Serialize(); Array.Copy(BitConverter.GetBytes(value), 0, b, offset, 4); return b; }
    static byte[] ReplaceInt64(CatalogSegmentManifest m, int offset, long value)
    { byte[] b = m.Serialize(); Array.Copy(BitConverter.GetBytes(value), 0, b, offset, 8); return b; }
    static void Main()
    {
        var a = Make(0, 0, 2, 10, 30, 5, null);
        Check(a.Serialize().Length == 236, "record length");
        Check(a.ManifestSha256 == "606d1582689cd3d29c5ef49573a14c17314ce850eb42fe251eff35c9d5d4abba",
            "canonical independent little-endian fixture");
        Check(a.GenerationSha256 == Generation.ToLowerInvariant(), "canonical lowercase generation");
        byte[] source = a.Serialize();
        var parsed = CatalogSegmentManifest.Deserialize(source);
        source[0] = 0;
        Check(parsed.ManifestSha256 == a.ManifestSha256, "defensive byte ownership");
        CatalogSegmentManifest.ValidateNext(Generation, 80, null, parsed);
        ++checks;
        var b = Make(1, 2, 1, 37, 45, 1, parsed);
        CatalogSegmentManifest.ValidateNext(Generation, 80, a, b);
        ++checks;
        Check(b.CumulativeRows == 3 && b.CumulativePayloadBytes == 6 &&
            b.CumulativeSegmentFileBytes == 470 && b.PreviousManifestSha256 == a.ManifestSha256,
            "separator gap and cumulative counters");
        Check(CatalogSegmentManifest.Deserialize(b.Serialize()).ManifestSha256 == b.ManifestSha256,
            "non-genesis roundtrip");
        Reject(delegate { CatalogSegmentManifest.ValidateNext(Generation, 29, null, a); }, "actual input length");
        Reject(delegate { CatalogSegmentManifest.ValidateNext(new string('e',64), 100, a, b); }, "other binding");
        Reject(delegate { CatalogSegmentManifest.ValidateNext(Generation, 100, null, b); }, "not genesis");
        Reject(delegate { CatalogSegmentManifest.ValidateNext(Generation, 100, a, a); }, "duplicate link");
        Reject(delegate { Make(1, 2, 1, 29, 45, 1, a); }, "overlap");
        Reject(delegate { Make(1, 2, 1, 30, 45, 1, a); }, "adjacent spans lack a separator");
        Reject(delegate { Make(0, 0, 1, 10, 11, 1, null); }, "missing closing brace");
        Reject(delegate { Make(0, 0, 2, 10, 14, 2, null); }, "impossible raw envelope");
        Reject(delegate { Make(0, 0, 1, 10, 1048587, 1, null); }, "oversized raw single row");
        Reject(delegate { Make(2, 2, 1, 31, 45, 1, a); }, "sequence gap");
        Reject(delegate { Make(1, 3, 1, 30, 45, 1, a); }, "ordinal gap");
        Reject(delegate { Make(0, 0, 257, 0, 300, 257, null); }, "row count cap");
        Reject(delegate { Make(0, 0, 1, 0, 2, 1048577, null); }, "single-row payload cap");
        Reject(delegate { Make(0, 0, 5, 0, 50, 4194305, null); }, "segment payload cap");
        Reject(delegate { CatalogSegmentManifest.Deserialize(new byte[235]); }, "truncated record");
        Reject(delegate { CatalogSegmentManifest.Deserialize(new byte[237]); }, "record suffix");
        Reject(delegate { CatalogSegmentManifest.Deserialize(source); }, "bad magic");
        Reject(delegate { CatalogSegmentManifest.Deserialize(ReplaceInt32(a, 8, 2)); }, "unsupported version");
        Reject(delegate { CatalogSegmentManifest.Deserialize(ReplaceInt32(a, 12, 8192)); }, "sequence saturation");
        Reject(delegate { CatalogSegmentManifest.Deserialize(ReplaceInt32(a, 16, Int32.MaxValue)); }, "ordinal overflow");
        Reject(delegate { CatalogSegmentManifest.Deserialize(ReplaceInt64(a, 24, Int64.MinValue)); }, "negative first span");
        Reject(delegate { CatalogSegmentManifest.Deserialize(ReplaceInt64(a, 32, Int64.MaxValue)); }, "end overflow");
        Reject(delegate { CatalogSegmentManifest.Deserialize(ReplaceInt64(a, 40, Int64.MaxValue)); }, "payload overflow");
        Reject(delegate { CatalogSegmentManifest.Deserialize(ReplaceInt64(a, 48, 260)); }, "file bytes off by one");
        Reject(delegate { CatalogSegmentManifest.Deserialize(ReplaceInt32(a, 56, 1)); }, "row counter");
        Reject(delegate { CatalogSegmentManifest.Deserialize(ReplaceInt64(a, 60, Int64.MaxValue)); }, "cumulative payload");
        Reject(delegate { CatalogSegmentManifest.Deserialize(ReplaceInt64(a, 68, 0)); }, "cumulative file bytes");
        byte[] tampered = b.Serialize(); tampered[204] ^= 1;
        var unlinked = CatalogSegmentManifest.Deserialize(tampered);
        Reject(delegate { CatalogSegmentManifest.ValidateNext(Generation, 100, a, unlinked); }, "tampered previous digest");
        byte[] plausible = ReplaceInt64(b, 60, b.CumulativePayloadBytes + 1);
        Array.Copy(BitConverter.GetBytes(b.CumulativeSegmentFileBytes + 1), 0, plausible, 68, 8);
        var plausibleCounters = CatalogSegmentManifest.Deserialize(plausible);
        Reject(delegate { CatalogSegmentManifest.ValidateNext(Generation, 100, a, plausibleCounters); }, "plausible but inconsistent prefix");

        // Pure metadata chains test cumulative bounds without constructing huge
        // arrays, claiming source bytes or creating fake recovery evidence.
        CatalogSegmentManifest cursor = null;
        for (int i = 0; i < 8192; ++i)
            cursor = Make(i, i, 1, 3L*i, 3L*i+2, 1, cursor);
        Check(cursor.CumulativeRows == 8192 && cursor.CumulativeSegmentFileBytes == 8192L * 209L,
            "maximum number of segments accepted");
        Reject(delegate { Make(8192, 8192, 1, 24576, 24578, 1, cursor); }, "segment count cap");

        cursor = null;
        for (int i = 0; i < 127; ++i)
            cursor = Make(i, i*4, 4, i*13, i*13+11, 4194304, cursor);
        Reject(delegate { Make(127, 508, 4, 1651, 1662, 4194304, cursor); },
            "compacted length exceeds 512 MiB including index");
        Console.WriteLine("PASS: " + checks + " manifest record/chain tests (including 8192-segment synthetic metadata chain)");
    }
}
