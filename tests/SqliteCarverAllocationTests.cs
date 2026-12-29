using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using UsbRecovery;

// Build as a standalone test with SqliteCarver.cs, on .NET Framework 4.8 or later.
// All workloads are synthetic. Bytes allocated = this thread's cumulative managed
// allocations during the call, not retained heap size, RSS, or a leak detector.
public static class SqliteCarverAllocationTests
{
    const int Page = 4096;
    const int Leaves = 512;
    const int AttemptCount = 256;
    static int errors;
    static readonly byte[] left = { 2, 21, 65, 66, 67, 68 };
    static readonly byte[] right = { 2, 20, 0xFE, 0xCC, 0xBE, 0xEF };
    static void Check(bool ok, string detail)
    {
        if (!ok) { errors++; Console.Error.WriteLine("FAIL: " + detail); }
    }

    static void Write32(byte[] b, int p, int n)
    {
        b[p] = (byte)(n >> 24); b[p + 1] = (byte)(n >> 16);
        b[p + 2] = (byte)(n >> 8); b[p + 3] = (byte)n;
    }

    static bool Equal(byte[] a, byte[] b)
    {
        if (a == null || b == null || a.Length != b.Length) return false;
        for (int i = 0; i < a.Length; i++) if (a[i] != b[i]) return false;
        return true;
    }

    static byte[] Database()
    {
        byte[] db = new byte[(2 + Leaves) * Page];
        Encoding.ASCII.GetBytes("SQLite format 3\0").CopyTo(db, 0);
        db[16] = (byte)(Page >> 8); db[18] = db[19] = 1;
        db[21] = 64; db[22] = db[23] = 32;
        Write32(db, 28, Leaves + 2); Write32(db, 32, 2); Write32(db, 36, Leaves + 1);
        Write32(db, 56, 1);
        // Page one is an empty leaf; page two is the freelist trunk.
        db[100] = 0x0d;
        db[105] = (byte)(Page >> 8);
        Write32(db, Page + 4, Leaves);
        for (int i = 0; i < Leaves; i++) Write32(db, Page + 8 + 4 * i, 3 + i);
        Array.Copy(left, 0, db, 2 * Page + 128, left.Length);
        Array.Copy(right, 0, db, (Leaves + 1) * Page + 128, right.Length);
        return db;
    }

    static void VerifyRecords(List<CarvedSqliteRecord> rows)
    {
        var found = rows.FindAll(delegate(CarvedSqliteRecord r) { return r.Origin == CarvedRecordOrigin.FreelistLeaf; });
        Check(found.Count == 2, "two synthetic freelist rows, no others");
        if (found.Count != 2) return;
        Check(found[0].PageNumber == 3 && found[0].AbsoluteOffset == 2 * Page + 128 &&
              Equal(found[0].RawPayload, left) && found[0].Columns.Count == 1 &&
              "ABCD".Equals(found[0].Columns[0].Value), "earliest row independent from reused page data");
        Check(found[1].PageNumber == Leaves + 2 && found[1].AbsoluteOffset == (Leaves + 1) * Page + 128 &&
              Equal(found[1].RawPayload, right) && found[1].Columns.Count == 1 &&
              Equal(found[1].Columns[0].RawBytes, new byte[] { 0xFE, 0xCC, 0xBE, 0xEF }), "last row blob and exact source offset");
    }

    static bool Parse(byte[] b, int limit, out List<SqliteColumnValue> columns, out int used)
    {
        int header;
        return SqliteCarver.TryParseRecord(b, 0, limit, out columns, out header, out used);
    }

    static void HeaderLimits()
    {
        // A 302-byte header occupies a two-byte varint plus 300 NULL types.
        var maxAccepted = new byte[302]; maxAccepted[0] = 0x82; maxAccepted[1] = 0x2e;
        // A real, wide (1,024-column) all-NULL record, beyond this carver's existing 300-column policy.
        var tooWide = new byte[1026]; tooWide[0] = 0x88; tooWide[1] = 0x02;
        List<SqliteColumnValue> cols; int used;
        Check(Parse(maxAccepted, maxAccepted.Length, out cols, out used) && cols.Count == 300 && used == 302,
            "existing 300-column policy still allows its boundary");
        Check(!Parse(tooWide, tooWide.Length, out cols, out used) && cols == null && used == 0,
            "too-wide record rejected");
        for (int run = 1; run <= 3; run++)
        {
            long start = GC.GetAllocatedBytesForCurrentThread();
            int accepted = 0;
            for (int i = 0; i < AttemptCount; i++) if (Parse(tooWide, tooWide.Length, out cols, out used)) accepted++;
            long allocated = GC.GetAllocatedBytesForCurrentThread() - start;
            Console.WriteLine("wide-record run {0}: {1:N0} bytes allocated for {2} rejected records", run, allocated, AttemptCount);
            Check(accepted == 0 && allocated < 16384, "rejected headers allocate no per-candidate type arrays");
        }
        Check(!Parse(new byte[] { 2, 0x81, 0, 0 }, 3, out cols, out used),
            "type varint may not cross end of record header");
        Check(!Parse(new byte[] { 2, 23, 65, 66, 67, 68, 69 }, 4, out cols, out used),
            "body may not cross caller-provided extent");
        Check(!Parse(new byte[] { 2, 1 }, int.MaxValue, out cols, out used) && cols == null,
            "a claimed extent cannot extend past the actual buffer");
        Check(Parse(new byte[] { 2, 1, 42 }, int.MaxValue, out cols, out used) && used == 3 && cols[0].AsLong(-1) == 42,
            "complete record still accepted with oversized caller extent");
    }

    sealed class InterruptedRead : MemoryStream
    {
        public InterruptedRead(byte[] source) : base(source, false) {}
        public override int Read(byte[] buffer, int offset, int count)
        {
            if (Position >= 4 * Page) throw new OperationCanceledException("Synthetic caller interruption");
            return base.Read(buffer, offset, count);
        }
    }

    public static int Main()
    {
        byte[] db = Database();
        byte[] original = (byte[])db.Clone();
        HeaderLimits();
        using (var stream = new MemoryStream(db, false))
        {
            VerifyRecords(SqliteCarver.CarveDatabase(stream)); // warm-up
            for (int i = 1; i <= 3; i++)
            {
                stream.Position = 0;
                long start = GC.GetAllocatedBytesForCurrentThread();
                var result = SqliteCarver.CarveDatabase(stream);
                long allocated = GC.GetAllocatedBytesForCurrentThread() - start;
                Console.WriteLine("freelist run {0}: {1:N0} bytes allocated; {2} leaf pages; {3:N0}-byte input; {4} total hits", i, allocated, Leaves, db.Length, result.Count);
                VerifyRecords(result);
                // Even with the public result list, scratch must not include a new 4 KiB array per leaf.
                Check(allocated < db.Length / 2, "512 pages should not require 512 extra page arrays");
            }
            Check(stream.CanRead, "caller retains stream ownership after success");
        }
        using (var stream = new InterruptedRead(db))
        {
            bool interrupted = false;
            try { SqliteCarver.CarveDatabase(stream); }
            catch (OperationCanceledException) { interrupted = true; }
            Check(interrupted && stream.CanRead, "interrupt propagates without closing caller's stream");
        }
        Check(Equal(db, original), "forensic source is unmodified");
        Console.WriteLine(errors == 0 ? "PASS SqliteCarverAllocationTests" : "FAIL SqliteCarverAllocationTests: " + errors);
        return errors == 0 ? 0 : 1;
    }
}
