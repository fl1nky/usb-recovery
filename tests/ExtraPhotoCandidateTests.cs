// SPDX-License-Identifier: AGPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Linq;
using System.Threading;
using System.Web.Script.Serialization;
using UsbRecovery;

// Synthetic-only production integration. The optional second argument "native"
// requires an ABI v1 DLL staged beside this executable. "fallback" expects
// native rejection (missing DLL, wrong ABI or deliberately invalid response).
public static class ExtraPhotoCandidateTests
{
    const int Block = 4 * 1024 * 1024;
    static readonly byte[] Jpeg = { 255, 216, 255 };
    static readonly byte[] Png = { 137, 80, 78, 71, 13, 10, 26, 10 };
    static void Check(bool ok, string why) { if (!ok) throw new Exception(why); }
    static void Put(byte[] bytes, int offset, byte[] value)
    { Buffer.BlockCopy(value, 0, bytes, offset, value.Length); }
    static bool Matches(byte[] bytes, int at, int end, byte[] pattern)
    {
        if (pattern.Length > end - at) return false;
        for (int j = 0; j < pattern.Length; ++j) if (bytes[at + j] != pattern[j]) return false;
        return true;
    }
    static IEnumerable<int> Oracle(byte[] bytes, int length, int limit)
    {
        for (int i = 0; i < limit; ++i)
            if (Matches(bytes, i, length, Jpeg) || Matches(bytes, i, length, Png)) yield return i;
    }
    static void AssertCandidates(byte[] bytes, int length, int limit, bool native, bool dense = false)
    {
        var finder = new ExtraPhotoSearch.PhotoCandidateScanner();
        int count = 0;
        using (var expected = Oracle(bytes, length, limit).GetEnumerator())
        {
            finder.Visit(bytes, length, limit, CancellationToken.None, (i, jpeg) => {
                Check(expected.MoveNext() && expected.Current == i, "Missing, duplicate or reordered candidate " + i);
                Check(jpeg == (bytes[i] == 255), "Wrong signature classification");
                count++;
            });
            Check(!expected.MoveNext(), "Missing final candidate");
        }
        Check(native ? (dense ? finder.DenseWindowsManaged > 0 : finder.NativeWindowsScanned > 0)
                     : finder.NativeWindowsScanned == 0, "Requested native/fallback backend not exercised");
        Console.WriteLine("PASS owned starts {0}, exact candidates {1}, native windows {2}, dense reroutes {3}",
            limit, count, finder.NativeWindowsScanned, finder.DenseWindowsManaged);
    }
    static void Boundaries(bool native, bool cancel)
    {
        int w = ExtraPhotoSearch.PhotoCandidateScanner.WindowStarts;
        byte[] bytes = new byte[3 * w + 7];
        var random = new Random(1007); random.NextBytes(bytes);
        Put(bytes, 0, Jpeg);
        Put(bytes, w - 3, Png);        // crosses native window
        Put(bytes, 2 * w - 1, Jpeg);   // crosses next native window
        Put(bytes, 3 * w - 1, Png);    // crosses outer owned region
        AssertCandidates(bytes, bytes.Length, 3 * w, native); // PNG begins at the final owned start
        Put(bytes, 3 * w + 3, Jpeg);    // starts in lookahead; previous PNG is now intentionally damaged
        AssertCandidates(bytes, bytes.Length, 3 * w, native);
        var dense = new byte[w * 2 + 7];
        for (int i = 0; i < dense.Length; ++i) dense[i] = (byte)((i & 1) == 0 ? 255 : 216);
        AssertCandidates(dense, dense.Length, 2 * w, native, true);
        AssertCandidates(dense, w + 1, w + 1, native, true); // final truncated JPEG
        // Sparse pre-sample then thousands of hits: native reaches its exact
        // allocation budget; every start must still be visited once by fallback.
        Array.Clear(dense, 0, 256);
        AssertCandidates(dense, dense.Length, 2 * w, native, true);
        if (cancel)
        {
            var finder = new ExtraPhotoSearch.PhotoCandidateScanner();
            using (var stop = new CancellationTokenSource())
            {
                bool ended = false;
                int n = 0;
                try
                {
                    finder.Visit(dense, dense.Length, 2 * w, stop.Token, (i, jpeg) => {
                        n++; if (n == 20) stop.Cancel();
                    });
                }
                catch (OperationCanceledException) { ended = true; }
                Check(ended && n <= w, "Cancellation ignored past one bounded batch");
            }
        }
    }

    static byte[] Photo(ImageFormat format)
    {
        using (var bitmap = new Bitmap(24, 16))
        using (var data = new MemoryStream())
        {
            for (int x = 0; x < bitmap.Width; ++x)
                for (int y = 0; y < bitmap.Height; ++y)
                    bitmap.SetPixel(x, y, Color.FromArgb(x * 9, y * 13, (x * y * 7) % 256));
            bitmap.Save(data, format); return data.ToArray();
        }
    }
    static string Hash(string path)
    { return RecoveryCore.HashFile(path, CancellationToken.None, (done, total) => { }).ToLowerInvariant(); }
    static Dictionary<long, string> Payload(string root)
    {
        var result = new Dictionary<long, string>();
        foreach (string file in Directory.EnumerateFiles(Path.Combine(root, "extra-photos")))
        {
            string name = Path.GetFileNameWithoutExtension(file);
            Check(name.StartsWith("offset-", StringComparison.Ordinal), "Invalid output name");
            result.Add(Int64.Parse(name.Substring(7)), file);
        }
        return result;
    }
    static RecoveryCheckpointContext Context(string root, string hash, RecoveryMethodCheckpoint resume,
        Action<RecoveryMethodCheckpoint> commit)
    {
        return new RecoveryCheckpointContext { Directory = root, Method = "photos",
            SourceSha256 = hash, Settings = "extra-photo-candidate-test", Resume = resume, Commit = commit };
    }
    static void Recovery(string root, string backend)
    {
        byte[] jpeg = Photo(ImageFormat.Jpeg), png = Photo(ImageFormat.Png);
        byte[] data = new byte[2 * Block + 4096];
        var expected = new Dictionary<long, byte[]> {
            { ExtraPhotoSearch.PhotoCandidateScanner.WindowStarts - 3, png },
            { Block - 1, jpeg }, { Block + 131071, png },
            { data.Length - jpeg.Length, jpeg }
        };
        foreach (var item in expected) Put(data, (int)item.Key, item.Value);
        Put(data, 13, new byte[] { 255, 216, 255, 217 });  // incomplete JPEG
        byte[] damaged = (byte[])png.Clone(); damaged[31] ^= 1;
        Put(data, Block + 8192, damaged); // bad PNG CRC
        string image = Path.Combine(root, "synthetic.dd");
        File.WriteAllBytes(image, data);
        string hash = Hash(image);
        string whole = Directory.CreateDirectory(Path.Combine(root, "whole")).FullName;
        string resumed = Directory.CreateDirectory(Path.Combine(root, "resumed")).FullName;
        Environment.SetEnvironmentVariable("USB_RECOVERY_NATIVE_SCAN", "0");
        Check(ExtraPhotoSearch.Recover(image, whole, CancellationToken.None, null) == expected.Count,
            "Managed baseline count");

        // Start on the requested backend, then use managed for continuation (or
        // vice versa). Backend choice must not become checkpoint state.
        RecoveryMethodCheckpoint anchor = null;
        Environment.SetEnvironmentVariable("USB_RECOVERY_NATIVE_SCAN", backend == "managed" ? "0" : "1");
        using (var stop = new CancellationTokenSource())
        {
            bool cancelled = false;
            try
            {
                ExtraPhotoSearch.Recover(image, resumed, stop.Token,
                    (done, total) => { if (done == Block) stop.Cancel(); },
                    Context(resumed, hash, null, p => anchor = p));
            }
            catch (OperationCanceledException) { cancelled = true; }
            Check(cancelled && anchor != null && anchor.Sequence == 2, "Expected durable first 4 MiB checkpoint");
        }
        Check(Payload(resumed).Count == 2, "Cross-boundary photo must be present in first committed block");
        Environment.SetEnvironmentVariable("USB_RECOVERY_NATIVE_SCAN", backend == "managed" ? "1" : "0");
        long first = -1;
        Check(ExtraPhotoSearch.Recover(image, resumed, CancellationToken.None,
            (done, total) => { if (first < 0) first = done; },
            Context(resumed, hash, anchor, p => anchor = p)) == expected.Count, "Resumed count");
        Check(first == Block, "Resumed from an incorrect outer-block cursor");
        var a = Payload(whole); var b = Payload(resumed);
        Check(a.Count == expected.Count && b.Count == expected.Count, "Unexpected output files");
        foreach (var e in expected)
            Check(a.ContainsKey(e.Key) && b.ContainsKey(e.Key) &&
                File.ReadAllBytes(a[e.Key]).SequenceEqual(e.Value) &&
                File.ReadAllBytes(b[e.Key]).SequenceEqual(e.Value),
                "Incorrect structural recovery at " + e.Key);
        Check(Hash(image) == hash, "Source image changed");
        // Compare order and every report row, not just filenames.
        var json = new JavaScriptSerializer();
        var reportA = json.Deserialize<Dictionary<string, object>>(File.ReadAllText(Path.Combine(whole, "extra-photo-search.json")));
        var reportB = json.Deserialize<Dictionary<string, object>>(File.ReadAllText(Path.Combine(resumed, "extra-photo-search.json")));
        Check((bool)reportB["resumedFromCheckpoint"] && (string)reportB["status"] == "complete", "Resume report");
        Check(json.Serialize(reportA["files"]) == json.Serialize(reportB["files"]), "Report rows changed after continuation");
        Console.WriteLine("PASS managed and {0} recovery + checkpoint parity: {1} exact output files", backend, expected.Count);
    }

    public static int Main(string[] args)
    {
        try
        {
            string backend = args.Length > 1 ? args[1] : "managed";
            Check(backend == "managed" || backend == "native" || backend == "fallback", "Unknown backend");
            string root = Directory.CreateDirectory(Path.Combine(Path.GetFullPath(args[0]), ".build",
                "perf-resume", "candidate-" + Guid.NewGuid().ToString("N"))).FullName;
            Environment.SetEnvironmentVariable("USB_RECOVERY_NATIVE_SCAN", backend == "managed" ? "0" : "1");
            Boundaries(backend == "native", true);
            if (args.Length < 3 || args[2] != "candidates-only") Recovery(root, backend);
            return 0;
        }
        catch (Exception error) { Console.Error.WriteLine(error); return 1; }
    }
}
