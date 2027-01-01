// Synthetic memory-only tests; no user data, drives, devices or catalogue writes.
using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using UsbRecovery;

static class CatalogSegmentBatchTests
{
    static readonly CancellationToken None = CancellationToken.None;
    static readonly byte[] One = { 7 };
    static int checks;
    static void Check(bool yes, string why)
    {
        if (!yes) throw new Exception(why); ++checks;
    }
    static void Reject<T>(Action body, string why) where T : Exception
    {
        try { body(); }
        catch (T) { ++checks; return; }
        throw new Exception("Expected " + typeof(T).Name + ": " + why);
    }
    static byte[] Ascii(string text) { return Encoding.ASCII.GetBytes(text); }
    static string Hash(byte[] bytes)
    {
        using (var h = SHA256.Create())
            return BitConverter.ToString(h.ComputeHash(bytes)).Replace("-", "").ToLowerInvariant();
    }

    // Only the intended ranges may be requested; can force positive short reads,
    // a mid-read cancellation, misleading length or failed positioning.
    sealed class Pieces : Stream
    {
        readonly byte[] bytes;
        readonly int chunk;
        long pos;
        internal Action ReadHook;
        internal int Calls, BytesRead, Largest;
        internal bool CanSeekHere = true, CanReadHere = true, FailSeek, FailRestore, Oversized, ChangedLength;
        internal long StopAt = Int64.MaxValue, RestoreAt = -1;
        internal Pieces(byte[] data, int max) { bytes = data; chunk = max; }
        public override bool CanRead { get { return CanReadHere; } }
        public override bool CanSeek { get { return CanSeekHere; } }
        public override bool CanWrite { get { return false; } }
        public override long Length { get { return bytes.Length + (ChangedLength && Calls > 0 ? 1 : 0); } }
        public override long Position { get { return pos; } set { pos = value; } }
        public override long Seek(long x, SeekOrigin origin)
        {
            if (origin != SeekOrigin.Begin) throw new Exception("not absolute");
            pos = x;
            return (FailSeek || (FailRestore && x == RestoreAt)) ? pos + 1 : pos;
        }
        public override int Read(byte[] dst, int offset, int wanted)
        {
            ++Calls; Largest = Math.Max(Largest, wanted);
            if (Oversized) return wanted + 1;
            int n = (int)Math.Max(0, Math.Min(Math.Min(wanted, chunk), Math.Min(bytes.Length, StopAt) - pos));
            if (n > 0) Buffer.BlockCopy(bytes, (int)pos, dst, offset, n);
            pos += n; BytesRead += n;
            if (ReadHook != null) ReadHook();
            return n;
        }
        public override void Flush() { throw new NotSupportedException(); }
        public override void SetLength(long x) { throw new NotSupportedException(); }
        public override void Write(byte[] x, int y, int z) { throw new NotSupportedException(); }
    }

    static void Boundaries()
    {
        const int M = 1024 * 1024;
        Check(CatalogSegmentBatch.MaximumRows == 256 && CatalogSegmentBatch.MaximumPayloadBytes == 4 * M, "v1 limits");
        Reject<ArgumentOutOfRangeException>(() => new CatalogSegmentBatch(-1, 50), "negative ordinal");
        Reject<ArgumentOutOfRangeException>(() => new CatalogSegmentBatch(100000, 50), "candidate cap");
        Reject<ArgumentOutOfRangeException>(() => new CatalogSegmentBatch(0, 0), "empty source");
        Reject<ArgumentOutOfRangeException>(() => new CatalogSegmentBatch(0, 256L * M + 1), "source cap");
        var b = new CatalogSegmentBatch(7, 256L * M);
        Reject<InvalidOperationException>(() => b.Seal(), "empty seal");
        Reject<InvalidOperationException>(() => { long unused = b.FirstStart; }, "empty first start");
        Reject<InvalidOperationException>(() => { long unused = b.LastEnd; }, "empty last end");
        Reject<InvalidOperationException>(() => b.CopyRows(), "unsealed rows");
        Reject<InvalidOperationException>(() => b.ComputeTypedRowsSha256(None), "unsealed typed hash");
        Reject<InvalidOperationException>(() => b.ComputeRawSpanSha256(null, None), "unsealed raw hash");
        Reject<InvalidDataException>(() => b.TryAdd(6, 100, 102, One), "ordinal before");
        Reject<InvalidDataException>(() => b.TryAdd(8, 100, 102, One), "ordinal skip");
        Reject<InvalidDataException>(() => b.TryAdd(7, -1, 3, One), "negative offset");
        Reject<InvalidDataException>(() => b.TryAdd(7, 20, 25, One), "physically impossible prefix");
        Reject<InvalidDataException>(() => b.TryAdd(7, 24, 23, One), "reversed span");
        Reject<InvalidDataException>(() => b.TryAdd(7, 24, 24, One), "empty span");
        Reject<InvalidDataException>(() => b.TryAdd(7, 24, 25, One), "missing brace");
        Reject<InvalidDataException>(() => b.TryAdd(7, 24, 25 + M, One), "raw row cap");
        Reject<InvalidDataException>(() => b.TryAdd(7, 24, Int64.MaxValue, One), "end outside source");
        Reject<InvalidDataException>(() => b.TryAdd(7, 24, 26, null), "null payload");
        Reject<InvalidDataException>(() => b.TryAdd(7, 24, 26, new byte[0]), "empty payload");
        Reject<InvalidDataException>(() => b.TryAdd(7, 24, 26, new byte[M + 1]), "row cap");
        Check(b.Count == 0 && b.PayloadBytes == 0, "failure never accepts a row");
        Check(b.TryAdd(7, 24, 27, One), "admit first");
        Reject<InvalidDataException>(() => b.TryAdd(8, 25, 30, One), "overlap");
        Reject<InvalidDataException>(() => b.TryAdd(8, 27, 30, One), "touch, no comma possible");
        Reject<InvalidDataException>(() => b.TryAdd(7, 100, 102, One), "duplicate ordinal");
        Check(b.TryAdd(8, 28, 30, One), "minimum legal separator gap");
        Check(b.FirstOrdinal == 7 && b.FirstStart == 24 && b.LastEnd == 30 && b.Count == 2 && b.PayloadBytes == 2, "span metadata");
        b.Seal(); b.Seal();
        Reject<InvalidOperationException>(() => b.TryAdd(9, 33, 35, One), "seal prevents append");
        var atEnd = new CatalogSegmentBatch(99999, 256L * M);
        Check(atEnd.TryAdd(99999, 256L * M - 2, 256L * M, One), "max ordinal + exact source end");
        Reject<InvalidDataException>(() => atEnd.TryAdd(100000, 256L * M + 1, 256L * M + 3, One), "no ordinal at cap");
        var byCount = new CatalogSegmentBatch(0, 1024);
        for (int i = 0; i < 256; ++i) Check(byCount.TryAdd(i, 3*i, 3*i + 2, One), "row fits count cap");
        Reject<InvalidDataException>(() => byCount.TryAdd(257, 800, 802, One), "full batch still validates input");
        Check(!byCount.TryAdd(256, 800, 802, One) && byCount.Count == 256 && byCount.PayloadBytes == 256 && byCount.LastEnd == 767, "clean count rollover");
        var byBytes = new CatalogSegmentBatch(0, 128);
        var big = new byte[M];
        for (int i = 0; i < 4; ++i) Check(byBytes.TryAdd(i, 3*i, 3*i + 2, big), "exact 1 MiB rows");
        Check(!byBytes.TryAdd(4, 12, 14, One) && byBytes.Count == 4 && byBytes.PayloadBytes == 4 * M && byBytes.LastEnd == 11, "clean 4 MiB rollover");
        var next = new CatalogSegmentBatch(4, 128);
        Check(next.TryAdd(4, 12, 14, One) && next.Count == 1, "retry row at rollover");
    }

    static void DigestsAndIsolation()
    {
        // Independent expected bytes: Python stdlib struct.pack('<QQ',s,e), struct.pack('<I',n),
        // hashlib.sha256; source X{"v":1} , {}Z, ranges [1,8) and [11,13), typed 00aaff + 616263.
        const string typed = "db7621ae484d596e722e19d113bf714a55f39e1bf9ec454e78412635e8c95ed4";
        const string raw = "9d0da05004b947e99be53df141b85b37110802694aa94dee267fb0fc2a6b0d17";
        const string sourceHash = "d700ac4f6609f40ac31d85aad94615985c73316e1352859651f011cd5d34a578";
        byte[] fixture = Ascii("X{\"v\":1} , {}Z");
        var first = new byte[] { 0, 0xaa, 0xff };
        var second = Ascii("abc");
        var b = new CatalogSegmentBatch(0, fixture.Length);
        Check(b.TryAdd(0, 1, 8, first) && b.TryAdd(1, 11, 13, second), "two rows");
        first[0] = 155; second[2] = 111;
        b.Seal();
        byte[][] copies = b.CopyRows().ToArray();
        Check(copies.Length == 2 && copies[0][0] == 0 && copies[1][2] == 99, "append cloned");
        copies[0][0] = 22; copies[1] = One;
        Check(b.CopyRows().First()[0] == 0 && b.ComputeTypedRowsSha256(None) == typed, "no mutable reference escapes; typed vector");
        var pieces = new Pieces(fixture, 1) { Position = 14 };
        Check(b.ComputeRawSpanSha256(pieces, None) == raw, "independent raw vector");
        Check(pieces.Position == 14 && pieces.Calls == 9 && pieces.BytesRead == 9, "exact read intervals; EOF position restored");
        Check(Hash(fixture) == sourceHash, "synthetic input unchanged");
        // Out-of-span changes are invisible to this digest, and MUST be detected by the
        // full generation binding. These deliberately opaque synthetic bytes are not JSON evidence.
        string id = new string('a', 64);
        var cap = CatalogImportBinding.Capture(new MemoryStream(fixture, false), 32, id, id, id, None);
        var outside = (byte[])fixture.Clone(); outside[0] ^= 1;
        Check(b.ComputeRawSpanSha256(new MemoryStream(outside, false), None) == raw, "envelope outside selected raw spans");
        Reject<InvalidDataException>(() => CatalogImportBinding.Verify(new MemoryStream(outside, false), 32, id, id, id, cap.GenerationSha256, None), "fresh full binding rejects outside change");
        var inside = (byte[])fixture.Clone(); inside[6]++;
        Check(b.ComputeRawSpanSha256(new MemoryStream(inside, false), None) != raw, "in-span change changes raw digest");
        var shift = (byte[])fixture.Clone(); Array.Copy(fixture, 1, shift, 2, 7);
        var moved = new CatalogSegmentBatch(0, fixture.Length);
        Check(moved.TryAdd(0, 2, 9, new byte[]{0,0xaa,0xff}) && moved.TryAdd(1, 11, 13, Ascii("abc")), "same rows shifted");
        moved.Seal();
        Check(moved.ComputeRawSpanSha256(new MemoryStream(shift, false), None) != raw && moved.ComputeTypedRowsSha256(None) == typed, "offsets framed independent of typed rows");
        var split = new CatalogSegmentBatch(0, fixture.Length);
        Check(split.TryAdd(0, 1, 8, new byte[]{0,0xaa}) && split.TryAdd(1, 11, 13, new byte[]{0xff,97,98,99}), "same total payload repartitioned");
        split.Seal();
        Check(split.ComputeTypedRowsSha256(None) != typed && split.ComputeRawSpanSha256(new MemoryStream(fixture,false),None) == raw, "typed lengths framed independent of raw rows");
        Reject<ArgumentNullException>(() => b.ComputeRawSpanSha256(null, None), "null stream");
        Reject<ArgumentException>(() => b.ComputeRawSpanSha256(new MemoryStream(fixture, true), None), "writable source");
        Reject<ArgumentException>(() => b.ComputeRawSpanSha256(new Pieces(fixture, 1){CanSeekHere=false}, None), "unseekable");
        Reject<ArgumentException>(() => b.ComputeRawSpanSha256(new Pieces(fixture, 1){CanReadHere=false}, None), "unreadable");
        Reject<InvalidDataException>(() => b.ComputeRawSpanSha256(new MemoryStream(new byte[13], false), None), "size mismatch");
        Reject<IOException>(() => b.ComputeRawSpanSha256(new Pieces(fixture, 1){FailSeek=true}, None), "failed seek");
        Reject<IOException>(() => b.ComputeRawSpanSha256(new Pieces(fixture, 1){Position=14,RestoreAt=14,FailRestore=true}, None), "failed restore");
        Reject<InvalidDataException>(() => b.ComputeRawSpanSha256(new Pieces(fixture,1){StopAt=6}, None), "early zero while declared full");
        Reject<InvalidDataException>(() => b.ComputeRawSpanSha256(new Pieces(fixture,1){Oversized=true}, None), "overlong read count");
        Reject<InvalidDataException>(() => b.ComputeRawSpanSha256(new Pieces(fixture,1){ChangedLength=true}, None), "length changed");
        foreach (int i in new int[]{1,7,11,12})
        {
            var broken = (byte[])fixture.Clone(); broken[i] = 32;
            Reject<InvalidDataException>(() => b.ComputeRawSpanSha256(new Pieces(broken,1), None), "boundary brace "+i);
        }
        var stopped = new CancellationToken(true);
        var neverRead = new Pieces(fixture, 1);
        Reject<OperationCanceledException>(() => b.ComputeRawSpanSha256(neverRead, stopped), "before read");
        Reject<OperationCanceledException>(() => b.ComputeTypedRowsSha256(stopped), "before typed hash");
        Check(neverRead.Calls == 0, "pre-cancel avoids any input");
        using (var t = new CancellationTokenSource())
        {
            var mid = new Pieces(fixture, 1); mid.ReadHook = t.Cancel;
            Reject<OperationCanceledException>(() => b.ComputeRawSpanSha256(mid, t.Token), "cancel after partial read");
            Check(mid.Calls == 1 && mid.BytesRead == 1, "no further input after cancellation");
        }
        Check(Hash(fixture) == sourceHash, "all synthetic read failures left input unchanged");
    }

    static void BoundedRawReads()
    {
        byte[] body = new byte[1024*1024];
        body[0] = (byte)'{'; body[body.Length-1] = (byte)'}';
        string before = Hash(body);
        var b = new CatalogSegmentBatch(0, body.Length);
        Check(b.TryAdd(0, 0, body.Length, One), "largest raw span"); b.Seal();
        var full = new Pieces(body, 65536) { Position=17 };
        var fragments = new Pieces(body, 997) { Position=17 };
        string x = b.ComputeRawSpanSha256(full, None), y = b.ComputeRawSpanSha256(fragments, None);
        Check(x == y && full.Position == 17 && fragments.Position == 17, "fragmentation-independent");
        Check(full.BytesRead == body.Length && fragments.BytesRead == body.Length && full.Largest <= 65536 && fragments.Largest <= 65536, "bounded read requests");
        Check(Hash(body) == before, "source unchanged after maximum-size span");
    }

    static int Main()
    {
        try
        {
            Boundaries(); DigestsAndIsolation(); BoundedRawReads();
            Console.WriteLine("CatalogSegmentBatch: PASS {0} checks; synthetic only; no resume/publish.", checks);
            return 0;
        }
        catch(Exception e) { Console.Error.WriteLine("FAILED after {0} checks: {1}",checks,e); return 1; }
    }
}
