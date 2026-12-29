// SPDX-License-Identifier: AGPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using UsbRecovery;

// In-memory fixtures only; see scripts/test-native-signature-integration.ps1 for
// the real DLL, absent DLL, wrong ABI and interrupted-page modes.
public static class NativeSignatureIntegrationTests
{
    private static int checks;
    private static void Check(bool ok, string description)
    {
        checks++;
        if (!ok) throw new Exception(description);
    }

    private sealed class ShortReads : MemoryStream
    {
        public ShortReads(byte[] data) : base(data, false) { }
        public override bool CanSeek { get { return false; } }
        public override long Length { get { throw new NotSupportedException(); } }
        public override int Read(byte[] data, int offset, int count) { return base.Read(data, offset, Math.Min(1, count)); }
    }

    private static void AssertMatches(IReadOnlyList<TargetSignature> sigs, byte[] input, int at, int n,
        long fileBase, int limit, List<SignatureMatch> result, string test)
    {
        int k = 0;
        for (int i = 0; i < n && k < limit; i++)
            for (int j = 0; j < sigs.Count && k < limit; j++)
            {
                byte[] p = sigs[j].Pattern;
                if (p.Length > n - i) continue;
                int t = 0;
                while (t < p.Length && input[at + i + t] == p[t]) t++;
                if (t != p.Length) continue;
                if (k >= result.Count || result[k].Offset != fileBase + i || result[k].Name != sigs[j].Name ||
                    !Object.ReferenceEquals(result[k].Signature, p))
                    throw new Exception(test + ": wrong hit " + k + " at " + i + " for " + sigs[j].Name);
                k++;
            }
        Check(result.Count == k, test + ": unexpected extras");
    }

    public static void Main(string[] args)
    {
        string mode = args.Length == 1 ? args[0] : "auto";
        bool? expectNative = mode == "native" ? true :
            (mode == "managed" || mode == "missing" || mode == "incompatible" ? (bool?)false : null);
        var sigs = new List<TargetSignature> {
            new TargetSignature("A", new byte[] { 0x41 }),
            new TargetSignature("AB-A", new byte[] { 0x41, 0x42, 0x41 }),
            new TargetSignature("A-duplicate", new byte[] { 0x41 }),
            new TargetSignature("AB", new byte[] { 0x41, 0x42 }),
            new TargetSignature("Z", new byte[] { 0x5a })
        };
        var scanner = new FastVectorScanner(sigs);
        if (mode == "rollback")
        {
            Check(NativeSignatureScanV1.TryCreate(sigs) != null, "partial-page stub was not loaded");
            byte[] tiny = new byte[] { 0x41, 0x42, 0x41, 0x5a, 0x41 };
            AssertMatches(sigs, tiny, 0, tiny.Length, 0, 100,
                scanner.ScanBuffer(tiny, 0, tiny.Length), "rollback after an already published page");
            Check(scanner.NativeWindowsScanned == 0, "failed native page sequence must not be reported as successful");
            Console.WriteLine("PASS native integration [{0}]: {1} checks", mode, checks);
            return;
        }

        // Dense enough to paginate; include identical/prefix patterns, lookahead at 64 KiB
        // and a short match at EOF which must not be lost or emitted twice.
        byte[] fixture = new byte[65536 * 2 + 11];
        for (int i = 380; i < 980; i += 2) { fixture[i] = 0x41; fixture[i+1] = 0x42; }
        fixture[65534] = 0x41; fixture[65535] = 0x42; fixture[65536] = 0x41;
        fixture[131070] = 0x5a; fixture[fixture.Length-1] = 0x41;
        const long largeBase = (1L << 33) + 31;
        AssertMatches(sigs, fixture, 13, fixture.Length - 13, largeBase, Int32.MaxValue,
            scanner.ScanBuffer(fixture, 13, fixture.Length-13, largeBase), "offset slice/paged results");
        using (var stream = new MemoryStream(fixture))
            AssertMatches(sigs, fixture, 0, fixture.Length, 0, Int32.MaxValue,
                scanner.ScanStream(stream, CancellationToken.None), "64 KiB boundary and final tail");
        using (var stream = new MemoryStream(fixture))
            AssertMatches(sigs, fixture, 0, fixture.Length, 0, 257,
                scanner.ScanStream(stream, CancellationToken.None, null, 257), "hit limit in middle of page");
        byte[] tinyStream = new byte[] { 0x41, 0x42, 0x41, 0x5a, 0x41 };
        using (var stream = new ShortReads(tinyStream))
            AssertMatches(sigs, tinyStream, 0, tinyStream.Length, 0, 100,
                scanner.ScanStream(stream, CancellationToken.None), "non-seekable single-byte reads");
        Check(!expectNative.HasValue || (scanner.NativeWindowsScanned > 0) == expectNative.Value, "wrong backend: " + mode);

        int windows = scanner.NativeWindowsScanned;
        AssertMatches(sigs, tinyStream, 0, 2, -17, 100, scanner.ScanBuffer(tinyStream, 0, 2, -17), "signed base fallback");
        Check(scanner.NativeWindowsScanned == windows, "negative base must not be cast to uint64");
        AssertMatches(sigs, tinyStream, 0, 1, Int64.MaxValue, 100,
            scanner.ScanBuffer(tinyStream, 0, 1, Int64.MaxValue), "last representable offset");
        bool overflow = false;
        try { scanner.ScanBuffer(tinyStream, 0, 2, Int64.MaxValue); }
        catch (ArgumentOutOfRangeException) { overflow = true; }
        Check(overflow, "unrepresentable absolute offsets must fail without wrapping");

        var many = new FastVectorScanner();
        for (int i = 0; i < 65; i++) many.AddSignature(i.ToString(), new byte[] { 0x41 });
        Check(many.ScanBuffer(tinyStream, 0, 1).Count == 65 && many.NativeWindowsScanned == 0,
            "more than 64 registrations must fall back, not truncate");
        var longer = new FastVectorScanner();
        longer.AddSignature("long", new byte[4097]);
        Check(longer.ScanBuffer(new byte[4097], 0, 4097).Count == 1 && longer.NativeWindowsScanned == 0,
            "long signatures must use the managed implementation");
        using (var cts = new CancellationTokenSource())
        using (var stream = new MemoryStream(fixture))
        {
            cts.Cancel();
            Check(scanner.ScanStream(stream, cts.Token).Count == 0 && stream.Position == 0, "cancel before read");
        }
        Console.WriteLine("PASS native integration [{0}]: {1} checks, {2} successful native windows",
            mode, checks, scanner.NativeWindowsScanned);
    }
}
