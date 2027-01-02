// Windows process-death test, not a power-cut simulation. The parent starts its own
// compiled executable, retains its process handle, and kills only that exact child
// after it identifies itself at the specified write boundary. No disk/device input.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using UsbRecovery;

internal static class CatalogSegmentStagingCrashTests
{
    static readonly string[] Edges = { "segment-ready", "segment-published", "manifest-ready", "manifest-published", "head-ready", "head-published" };
    static readonly CancellationToken None = CancellationToken.None;
    static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);
    static readonly string Scratch = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "synthetic");
    static readonly string InputPath = Path.Combine(Scratch, "files-index.json");
    static readonly string SourcePath = Path.Combine(Scratch, "source.bin");
    static readonly string Settings = Hash(Utf8.GetBytes("fresh crash-test settings"));
    static readonly string Evidence = Hash(Utf8.GetBytes("synthetic evidence only"));
    const int RowsPerSegment = 2;
    static int checks, kills, staleRefusals;

    static void Check(bool ok, string why) { if (!ok) throw new InvalidOperationException("TEST: " + why); ++checks; }
    static string Hash(byte[] bytes) { using (var h = SHA256.Create()) return BitConverter.ToString(h.ComputeHash(bytes)).Replace("-", "").ToLowerInvariant(); }
    static void Write(Stream s, byte[] bytes) { s.Write(bytes, 0, bytes.Length); }
    static void WriteNew(string path, byte[] bytes)
    {
        SourcePaths.NoLinks(path);
        using (var s = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None)) { Write(s, bytes); s.Flush(true); }
    }
    static FileStream Open(string path) { SourcePaths.NoLinks(path); return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read); }
    // Refuse a wrong length before allocating; only read a tiny, known fixture size.
    static byte[] ReadFixed(string path, int expected)
    {
        using (var s = Open(path))
        {
            if (s.Length != expected) throw new InvalidDataException("Unexpected fixed fixture length: " + Path.GetFileName(path));
            var data = new byte[expected];
            for (int p = 0; p < data.Length; )
            {
                int n = s.Read(data, p, data.Length-p);
                if (n == 0) throw new EndOfStreamException();
                p += n;
            }
            return data;
        }
    }

    sealed class Fixture
    {
        internal readonly byte[] Source = Enumerable.Range(0, 2048).Select(i => (byte)(13 * i + 37)).ToArray();
        internal readonly byte[][] Typed = new byte[4][], Raw = new byte[4][];
        internal readonly long[] Starts = new long[4], Ends = new long[4];
        internal readonly byte[] Json;
        internal readonly string SourceHash, JsonHash;
        internal Fixture()
        {
            var json = new JavaScriptSerializer();
            using (var s = new MemoryStream())
            {
                Write(s, Utf8.GetBytes("{\"Items\":[\n"));
                for (int i = 0; i != 4; ++i)
                {
                    if (i != 0) Write(s, Utf8.GetBytes(",\r\n "));
                    var it = new RecoveredItem { Name="sample-" + i + ".bin", Path="demo/"+i+".bin", Extension=".bin",
                        Category="fixture", Method="test", Status="candidate", Bytes=31+i, SourceOffset=96*i,
                        Sha256=Hash(Source.Skip(96*i).Take(31+i).ToArray()),
                        Note="separate ordinal " + i + " \u03bb" };
                    Typed[i] = CatalogMetadataAdapter.Encode(it);
                    Raw[i] = Utf8.GetBytes(json.Serialize(it)); Starts[i] = s.Position;
                    Write(s, Raw[i]); Ends[i] = s.Position;
                }
                Write(s, Utf8.GetBytes("],\"Candidates\":4}\n"));
                Json = s.ToArray();
            }
            JsonHash = Hash(Json); SourceHash = Hash(Source);
        }
        internal void CheckInputs()
        {
            Check(Hash(ReadFixed(SourcePath, Source.Length)) == SourceHash, "synthetic source image SHA changed");
            Check(Hash(ReadFixed(InputPath, Json.Length)) == JsonHash, "completed input JSON SHA changed");
        }
        internal CatalogImportBinding Capture()
        {
            using (var input = Open(InputPath))
                return CatalogImportBinding.Capture(input, Source.LongLength, SourceHash, Settings, Evidence, None);
        }
        internal CatalogSegmentBatch Batch(int segment)
        {
            var b = new CatalogSegmentBatch(segment * RowsPerSegment, Json.LongLength);
            using (var input = Open(InputPath))
            {
                int n = CatalogJsonReader.Read(input, delegate(int ord, long lo, long hi, byte[] typed) {
                    Check(ord < 4 && lo == Starts[ord] && hi == Ends[ord] && typed.SequenceEqual(Typed[ord]), "synthetic parser fixture mismatch");
                    if (ord / RowsPerSegment == segment)
                        Check(b.TryAdd(ord, lo, hi, typed), "bounded two-row append");
                }, None);
                Check(n == 4 && b.Count == RowsPerSegment, "complete JSON with all candidates");
            }
            b.Seal(); return b;
        }
        internal string Digest(int segment, bool raw)
        {
            // Derive both digests from the original in-memory generator, not the staging writer.
            using (var s = new MemoryStream())
            using (var w = new BinaryWriter(s))
            {
                for (int i = segment * RowsPerSegment; i < (segment + 1) * RowsPerSegment; ++i)
                    if (raw) { w.Write(Starts[i]); w.Write(Ends[i]); w.Write(Raw[i]); }
                    else { w.Write(Typed[i].Length); w.Write(Typed[i]); }
                w.Flush(); return Hash(s.ToArray());
            }
        }
        internal CatalogSegmentManifest Append(string stage, int segment, CatalogSegmentManifest previous, Action<string> boundary)
        {
            return CatalogSegmentStaging.Append(stage, InputPath, Source.LongLength, SourceHash, Settings, Evidence,
                Capture(), previous, Batch(segment), None, boundary);
        }
    }

    sealed class Oracle
    {
        internal readonly CatalogSegmentManifest[] M = new CatalogSegmentManifest[2];
        internal readonly byte[][] Store = new byte[2][];
        internal Oracle(Fixture f)
        {
            // Existing row-store codec only: the new staging writer is NOT used to generate expectations.
            string gen = f.Capture().GenerationSha256;
            for (int i = 0; i < M.Length; ++i)
            {
                int start = i * RowsPerSegment;
                var rows = f.Typed.Skip(start).Take(RowsPerSegment).ToArray();
                string dir = Path.Combine(Scratch, "oracle" + i);
                Directory.CreateDirectory(dir);
                CatalogRowStore.WriteNew(dir, gen, rows, None);
                Store[i] = ReadFixed(Path.Combine(dir, CatalogRowStore.FileName), 160 + 48*RowsPerSegment + rows.Sum(b => b.Length));
                using (var rs = CatalogRowStore.Open(dir, gen, None))
                {
                    var page = rs.ReadPage(0, RowsPerSegment, None);
                    Check(rs.Count == RowsPerSegment && page.Length == rows.Length &&
                        page.Zip(rows, (a, b) => a.SequenceEqual(b)).All(x => x), "oracle row-store payload");
                }
                M[i] = CatalogSegmentManifest.Create(gen, i, start, RowsPerSegment, f.Starts[start], f.Ends[start + RowsPerSegment - 1],
                    rows.Sum(b => b.LongLength), Store[i].LongLength, Hash(Store[i]), f.Digest(i, true), f.Digest(i, false), i == 0 ? null : M[i-1]);
                CatalogSegmentManifest.ValidateNext(gen, f.Json.LongLength, i == 0 ? null : M[i-1], M[i]);
            }
        }
        internal void CheckStage(string stage, int segments, int manifests, int headIndex)
        {
            string hp = Path.Combine(stage, "head.v1");
            if (headIndex < 0) Check(!File.Exists(hp) && !Directory.Exists(hp), "no head before first publication");
            else
            {
                if (!File.Exists(hp)) throw new InvalidDataException("Expected head sequence "+headIndex+
                    " in "+Path.GetFileName(stage)+"; actual stage entries: "+
                    String.Join(", ", Directory.GetFileSystemEntries(stage).Select(Path.GetFileName)));
                var head = ReadFixed(hp, CatalogSegmentManifest.RecordBytes);
                Check(head.SequenceEqual(M[headIndex].Serialize()), "head must be the exact expected committed prefix");
                var m = CatalogSegmentManifest.Deserialize(head);
                Check(m.CumulativeRows == (headIndex + 1) * RowsPerSegment && m.ManifestSha256 == M[headIndex].ManifestSha256,
                      "no missing/duplicate row in published prefix");
            }
            Check(Directory.GetFiles(stage, "segment-*.v1").Length == segments, "immutable segment count");
            Check(Directory.GetFiles(stage, "manifest-*.v1").Length == manifests, "immutable manifest count");
            for (int i = 0; i < segments; ++i)
            {
                string p = Path.Combine(stage, "segment-" + M[i].SegmentFileSha256 + ".v1");
                Check(ReadFixed(p, Store[i].Length).SequenceEqual(Store[i]), "published row store bytes match independent codec/rows");
            }
            for (int i = 0; i < manifests; ++i)
            {
                string p = Path.Combine(stage, "manifest-" + M[i].ManifestSha256 + ".v1");
                Check(ReadFixed(p, CatalogSegmentManifest.RecordBytes).SequenceEqual(M[i].Serialize()), "published manifest matches source/typed digests and previous link");
            }
        }
    }

    static string Stage(int segment, int edge) { return Path.Combine(Scratch, "s" + segment + "-" + edge); }
    static string Marker(string nonce, int pid, int segment, int edge)
    { return String.Join(" ", "READY", nonce, pid.ToString(CultureInfo.InvariantCulture), segment.ToString(CultureInfo.InvariantCulture), Edges[edge]); }

    static int Child(string[] args)
    {
        Guid token;
        int segment, edge;
        if (args.Length != 4 || !Guid.TryParseExact(args[1], "N", out token) ||
            !Int32.TryParse(args[2], out segment) || segment < 0 || segment > 1 ||
            !Int32.TryParse(args[3], out edge) || edge < 0 || edge >= Edges.Length)
            throw new InvalidOperationException("Invalid child invocation.");
        var f = new Fixture(); f.CheckInputs();
        string stage = Stage(segment, edge);
        SourcePaths.NoLinks(stage);
        var previous = segment == 0 ? null : CatalogSegmentManifest.Deserialize(ReadFixed(Path.Combine(stage, "head.v1"), CatalogSegmentManifest.RecordBytes));
        f.Append(stage, segment, previous, delegate(string point) {
            if (point != Edges[edge]) return;
            using (var self = Process.GetCurrentProcess()) Console.WriteLine(Marker(args[1], self.Id, segment, edge));
            Console.Out.Flush();
            // The test kills the process while its normal finally blocks/lock are still active.
            Thread.Sleep(60000); // orphan watchdog, never intentionally released during a passing run
            throw new TimeoutException("Owner did not terminate this child.");
        });
        throw new InvalidOperationException("Publication finished without requested boundary.");
    }

    static void KillAt(int segment, int edge)
    {
        string nonce = Guid.NewGuid().ToString("N");
        string exe = Assembly.GetExecutingAssembly().Location;
        var startInfo = new ProcessStartInfo(exe, "--child " + nonce + " " + segment + " " + edge) {
            UseShellExecute=false, CreateNoWindow=true, RedirectStandardOutput=true
        };
        // Never GetProcessesByName/attach/PID input. Holding this handle identifies just our own child.
        using (var p = Process.Start(startInfo))
        {
            try
            {
                int ownPid = p.Id;
                Check(p.Handle != IntPtr.Zero, "pinned launched child handle");
                var line = p.StandardOutput.ReadLineAsync();
                Check(line.Wait(30000) && line.Result == Marker(nonce, ownPid, segment, edge), "timeout/mismatched private child handshake at " + Edges[edge]);
                Check(!p.HasExited, "child alive and suspended inside boundary hook");
                p.Kill();
                Check(p.WaitForExit(10000) && p.ExitCode != 0, "observed non-normal exit at selected boundary");
                ++kills;
            }
            finally
            {
                if (!p.HasExited) { p.Kill(); if (!p.WaitForExit(10000)) throw new TimeoutException("Owned child did not exit."); }
            }
        }
    }

    static void CheckStale(Fixture f, string stage, int seq, CatalogSegmentManifest prev, Oracle o)
    {
        // The API contract is explicit stale rejection. A generic I/O error (e.g. a
        // sharing violation from a forbidden rewrite of our pinned immutable) is NOT a pass.
        bool refused = false;
        try { f.Append(stage, seq, prev, null); }
        catch (InvalidDataException) { refused = true; }
        Check(refused, "stale retry must fail explicitly without another immutable or head");
        ++staleRefusals;
        o.CheckStage(stage, seq+1, seq+1, seq);
    }

    static void Scenario(Fixture f, Oracle o, int seq, int edge)
    {
        string stage = Stage(seq, edge);
        CatalogSegmentStaging.CreatePrivate(stage);
        if (seq != 0) Check(f.Append(stage, 0, null, null).ManifestSha256 == o.M[0].ManifestSha256, "committed baseline genesis");
        o.CheckStage(stage, seq, seq, seq-1);
        KillAt(seq, edge);
        bool headCommitted = Edges[edge] == "head-published";
        int segments = seq + (edge >= 1 ? 1 : 0), manifests = seq + (edge >= 3 ? 1 : 0);
        o.CheckStage(stage, segments, manifests, headCommitted ? seq : seq-1);
        f.CheckInputs();
        var prev = seq == 0 ? null : o.M[0];
        // Deny replacement or rewriting of committed/orphan immutable objects while retrying:
        // byte-identical tests alone could hide a delete-and-recreate implementation.
        var pins = new List<FileStream>();
        try
        {
            foreach (string p in Directory.GetFiles(stage, "segment-*.v1").Concat(Directory.GetFiles(stage, "manifest-*.v1")))
                pins.Add(Open(p));
            if (!headCommitted)
                Check(f.Append(stage, seq, prev, null).ManifestSha256 == o.M[seq].ManifestSha256, "retry publishes exactly intended batch");
            CheckStale(f, stage, seq, prev, o);
        }
        finally { foreach (var pin in pins) pin.Dispose(); }
        if (seq == 0)
            Check(f.Append(stage, 1, o.M[0], null).ManifestSha256 == o.M[1].ManifestSha256, "actual successor remains appendable after genesis fault");
        o.CheckStage(stage, 2, 2, 1);
        f.CheckInputs();
        Console.WriteLine("PASS exact child kill: {0} / {1}; head after termination={2}", seq == 0 ? "genesis" : "successor",
            Edges[edge], headCommitted ? seq.ToString() : (seq == 0 ? "none" : "0"));
    }

    static int Main(string[] args)
    {
        try
        {
            if (args.Length != 0 && args[0] == "--child") return Child(args);
            if (args.Length != 0) throw new ArgumentException("No external paths, processes or devices accepted.");
            SourcePaths.NoLinks(Scratch);
            if (Directory.Exists(Scratch) || File.Exists(Scratch)) throw new IOException("Fresh synthetic test run required.");
            Directory.CreateDirectory(Scratch);
            var f = new Fixture(); WriteNew(SourcePath, f.Source); WriteNew(InputPath, f.Json); f.CheckInputs();
            var o = new Oracle(f);
            for (int seq = 0; seq < 2; ++seq)
                for (int edge = 0; edge < Edges.Length; ++edge) Scenario(f,o,seq,edge);
            Check(kills == 12 && staleRefusals == 12, "complete real process kill/retry matrix");
            Console.WriteLine("PASS: {0} exact child process kills; {1} parent checks; {2} stale retries explicitly refused.",
                kills, checks, staleRefusals);
            Console.WriteLine("Unchanged source SHA-256={0}; input JSON SHA-256={1}.", f.SourceHash, f.JsonHash);
            Console.WriteLine("Tests process termination on Windows at named boundaries, not sudden power loss or production import/resume.");
            return 0;
        }
        catch (Exception e) { Console.Error.WriteLine(e); return 1; }
    }
}
