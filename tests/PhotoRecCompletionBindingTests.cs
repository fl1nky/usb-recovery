// SPDX-License-Identifier: AGPL-3.0-or-later
using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using UsbRecovery;

// Fault injection through the real managed recovery entry, with a scanner
// stand-in and generated image only. No raw device or real user output.
public static class PhotoRecCompletionBindingTests
{
    const string Pass = "Pass 1 (blocksize=512) STATUS_EXT2_OFF\n";
    const string End = "PhotoRec exited normally.\n";
    static string Self { get { return Assembly.GetExecutingAssembly().Location; } }
    static void Check(bool success, string why) { if (!success) throw new Exception(why); }
    static byte[] Source() { byte[] image = new byte[512]; image[12] = 45; return image; }
    static void Candidate(string file) { File.WriteAllText(Path.Combine("files.1", file), "owned:" + file); }
    static string CandidateHash(string file)
    {
        using (var sha = SHA256.Create())
            return BitConverter.ToString(sha.ComputeHash(Encoding.UTF8.GetBytes("owned:" + file))).Replace("-", "").ToLowerInvariant();
    }

    static int Scanner()
    {
        string mode = new DirectoryInfo(Environment.CurrentDirectory).Name;
        Directory.CreateDirectory("files.1");
        // PhotoRec's report is not a recovered candidate.
        Candidate("report.xml");
        string total = "Total: 1 file found\n", prefix = "";
        switch (mode)
        {
            case "zero": total = "Total: 0 files found\n"; break;
            case "only-aux-zero":
                total = "Total: 0 files found\n"; Candidate("b0000001.jpg"); Candidate("t0000001.jpg"); break;
            case "only-broken": Candidate("b0000001.jpg"); break;
            case "only-thumbnail": Candidate("t0000001.jpg"); break;
            case "only-empty": File.WriteAllBytes(Path.Combine("files.1", "f0000001.jpg"), new byte[0]); break;
            case "only-unrelated": Candidate("notes.txt"); break;
            case "short-stem": Candidate("f123456.pdf"); break;
            case "bad-stem-suffix": Candidate("f1234567other.pdf"); break;
            case "nested-only":
                Directory.CreateDirectory(Path.Combine("files.1", "sub")); Candidate(Path.Combine("sub", "f0000001.jpg")); break;
            case "wrong-directory":
                Directory.CreateDirectory("files.old"); File.WriteAllText(Path.Combine("files.old", "f0000001.jpg"), "outside native scope"); break;
            case "native-title": Candidate("f00167410_Title of Document.pdf"); break;
            case "native-no-extension": Candidate("f0016741"); break;
            case "mixed-short":
                total = "Total: 2 files found\n"; Candidate("f0000001.jpg"); Candidate("b0000002.jpg"); Candidate("t0000001.jpg"); break;
            case "missing": break;
            default: Candidate("f0000001.jpg"); break;
        }
        if (mode == "extra") Candidate("b0000002.jpg"); // saved broken files need not be in the successful total
        if (mode == "too-few") total = "Total: 2 files found\n";
        if (mode == "pipeline-bad")
        {
            // The first worker left a primary file plus a broken fragment;
            // the retry emits the same primary and a different, new file.
            Candidate(File.Exists("retry-ok") ? "f0000003.jpg" : "b0000002.jpg");
            total = "Total: 2 files found\n";
        }
        if (mode == "session-directory") Directory.CreateDirectory("photorec.ses");
        if (mode == "session-file") File.WriteAllText("photorec.ses", "interrupted");
        if (mode == "giant-log") prefix = new string('x', 2 * 1024 * 1024) + "\n";
        if (mode == "overflow-total") total = "Total: 4294967296 files found\n";
        if (mode == "last-pass-short")
            total = "Total: 1 file found\nPass 2 (blocksize=512) STATUS_EXT2_OFF_BF\nTotal: 2 files found\n";
        if (mode == "partial-only")
        {
            total = "Total: 2 files found\n"; Candidate("unfinished.jpg.partial");
        }
        File.WriteAllText("photorec.log", prefix + Pass + total + End, new UTF8Encoding(false));
        return 0;
    }
    static void Scenario(string runtime, string mode, int expected)
    {
        string image = Path.Combine(runtime, "synthetic.dd");
        string output = Directory.CreateDirectory(Path.Combine(runtime, mode)).FullName;
        int result = -1;
        bool refused = false;
        using (var watchdog = new CancellationTokenSource(15000))
        {
            try { result = RecoveryCore.Recover(image, output, watchdog.Token, null); }
            catch (IOException) { refused = true; }
        }
        Check(expected < 0 ? refused : !refused && result == expected,
            mode + ": incorrect completion verdict, candidates=" + result);
        string log = Path.Combine(output, "photorec.log");
        Check(File.Exists(log), mode + ": output not retained");
        byte[] beforeLog = File.ReadAllBytes(log);
        var candidates = Directory.GetDirectories(output, "files.*")
            .SelectMany(d => Directory.GetFiles(d, "*", SearchOption.AllDirectories))
            .ToDictionary(p => p, File.ReadAllBytes);
        // Existing native artifacts must not be mixed into another attempt,
        // whether previous completion was confirmed or rejected.
        bool retryRefused = false;
        try { RecoveryCore.Recover(image, output, CancellationToken.None, null); }
        catch (IOException) { retryRefused = true; }
        Check(retryRefused && File.ReadAllBytes(log).SequenceEqual(beforeLog),
            mode + ": retry changed prior log");
        foreach (var file in candidates)
            Check(File.ReadAllBytes(file.Key).SequenceEqual(file.Value), mode + ": retry changed candidate");
        Check(File.ReadAllBytes(image).SequenceEqual(Source()), mode + ": source changed");
        Console.WriteLine("PASS " + mode);
    }

    static void Verify(string runtime)
    {
        Scenario(runtime, "zero", 0);
        foreach (var mode in new[] { "normal", "native-no-extension", "native-title" }) Scenario(runtime, mode, 1);
        foreach (var mode in new[] { "extra", "only-aux-zero" }) Scenario(runtime, mode, 2);
        foreach (var mode in new[] { "only-broken", "only-thumbnail", "only-empty", "only-unrelated", "short-stem",
            "bad-stem-suffix", "nested-only", "wrong-directory", "mixed-short", "missing", "too-few", "session-directory", "session-file",
            "giant-log", "overflow-total", "last-pass-short", "partial-only" })
            Scenario(runtime, mode, -1);
        SessionEvidence(runtime);
        LegacyResume(runtime);
    }

    static void LegacyResume(string runtime)
    {
        const string key = "photorec";
        string image = Path.Combine(runtime, "synthetic.dd");
        string output = Directory.CreateDirectory(Path.Combine(runtime, "legacy-marked-complete")).FullName;
        string digest = RecoveryCore.HashFile(image, CancellationToken.None, (done, total) => { });
        var options = new RecoveryOptions { FatMetadata = false, NtfsMetadata = false, LostPartitions = false,
            Signatures = true, EmbeddedPhotos = false, Containers = false };
        var old = RecoverySession.Start(output, image, digest, options, CancellationToken.None);
        old.Begin(key);
        string files = Directory.CreateDirectory(Path.Combine(output, "files.1")).FullName;
        // Just beyond the 1,024-item inline boundary (log is an artifact).
        // Identical 1-byte bodies keep the catalog workload small.
        for (int i = 1; i <= 1024; i++)
            File.WriteAllBytes(Path.Combine(files, "b" + i.ToString("D7") + ".bin"), new byte[] { 7 });
        string log = Path.Combine(output, "photorec.log");
        File.WriteAllText(log, Pass + "Total: 1 file found\n" + End);
        old.Finish(key, 1024, false, CancellationToken.None); // emulate the old verdict
        old.Status("finished");
        string savedLog = File.ReadAllText(log), one = Path.Combine(files, "b0000001.bin");
        Check(RecoverySession.Read(output).Stages.Single().ArtifactIndex.Count == 1025, "Old paged inventory missing");

        var previousProbe = Elevation.Probe;
        Elevation.Probe = () => false; // never authorize a native launch
        try
        {
            var skipped = RecoveryPipeline.Resume(output, CancellationToken.None, null);
            var rejected = RecoverySession.Read(output).Stages.Single();
            Check(skipped.ResumedStages == 0 && rejected.Status == "incomplete" && rejected.ArtifactIndex.Count == 1025 &&
                rejected.Artifacts.Count == 1025 && !Directory.Exists(Path.Combine(output, "attempt-history")) &&
                File.ReadAllText(log) == savedLog && File.ReadAllBytes(one).SequenceEqual(new byte[] { 7 }),
                "Old missing-primary session was reused, damaged, archived too soon or lost its paged hashes");
            Check(File.ReadAllText(Path.Combine(output, "scan-stages.json")).Contains("skipped_requires_admin"),
                "Invalid old native attempt bypassed the launch gate");
            // Emulate the older report-only status accidentally saved by some
            // non-elevated builds. The reader must validate the pinned inventory.
            old = RecoverySession.Open(output, image, options, CancellationToken.None, null);
            old.Fail(key, "skipped_requires_admin", "older format");
            string manifest = Path.Combine(output, RecoverySession.FileName);
            byte[] baseline = File.ReadAllBytes(manifest);
            File.WriteAllBytes(one, new byte[] { 8 });
            bool refused = false;
            try { RecoverySession.Open(output, image, options, CancellationToken.None, null); }
            catch (IOException) { refused = true; }
            Check(refused && File.ReadAllBytes(manifest).SequenceEqual(baseline) && File.ReadAllBytes(one)[0] == 8,
                "Invalidated native inventory accepted changed data or rewrote rejected evidence");
            File.WriteAllBytes(one, new byte[] { 7 }); // restore our injected fixture change
            old = RecoverySession.Open(output, image, options, CancellationToken.None, null);
            Check(old.State.Stages.Single().Status == "incomplete" && !File.ReadAllText(manifest).Contains("skipped_requires_admin"),
                "Old durable skip marker did not normalize after successful validation");
            // Direct stage APIs + our scanner stand-in, never the actual privileged binary.
            Check(String.Equals(Path.GetFullPath(RecoveryCore.ToolPath), Path.Combine(runtime, "tools", "testdisk-7.2", "photorec_win.exe"),
                StringComparison.OrdinalIgnoreCase), "Wrong scanner for fixture");
            old.Begin(key, false);
            int count = RecoveryCore.Recover(image, output, CancellationToken.None, null);
            old.Finish(key, count, false, CancellationToken.None);
            old.Status("finished");
            var reused = RecoveryPipeline.Resume(output, CancellationToken.None, null);
            string history = Directory.GetDirectories(Path.Combine(output, "attempt-history")).Single();
            Check(count == 1 && reused.ResumedStages == 1 && reused.UniqueFiles == 2 &&
                File.ReadAllText(Path.Combine(history, "photorec.log")) == savedLog &&
                Directory.GetFiles(Path.Combine(history, "files.1")).Length == 1024 &&
                File.ReadAllBytes(Path.Combine(history, "files.1", "b0000001.bin"))[0] == 7 &&
                File.ReadAllBytes(image).SequenceEqual(Source()), "Valid retry, historical files or immutable source lost on reuse");
            Console.WriteLine("PASS legacy 1025-artifact index: downgrade, deny changed data, keep old files, validate/reuse fresh result without launch");
        }
        finally { Elevation.Probe = previousProbe; }
    }

    // The UI pipeline deliberately skips native launches for non-admin users; do not
    // bypass its privilege check. Exercise its real stage APIs together with
    // the public scanner entry, using a fixture worker at ordinary privileges.
    static void SessionEvidence(string runtime)
    {
        string image = Path.Combine(runtime, "synthetic.dd");
        string output = Directory.CreateDirectory(Path.Combine(runtime, "pipeline-bad")).FullName;
        string digest = RecoveryCore.HashFile(image, CancellationToken.None, (done, total) => { });
        File.WriteAllText(image + ".sha256", digest);
        var options = new RecoveryOptions {
            FatMetadata = false, NtfsMetadata = false, LostPartitions = false,
            Signatures = true, EmbeddedPhotos = false, Containers = false
        };
        var initial = RecoverySession.Start(output, image, digest, options, CancellationToken.None);
        initial.Begin("photorec");
        bool refused = false;
        try
        {
            int count = RecoveryCore.Recover(image, output, CancellationToken.None, null);
            initial.Finish("photorec", count, false, CancellationToken.None);
        }
        catch (IOException error) { refused = true; initial.Fail("photorec", "incomplete", error.Message); initial.Status("error"); }
        var failed = RecoverySession.Read(output).Stages.Single(s => s.Key == "photorec");
        Check(refused && failed.Status == "incomplete" && failed.CheckpointPath == null &&
            !File.Exists(Path.Combine(output, "files-index.json")), "Bad native evidence was marked complete");
        string log = Path.Combine(output, "photorec.log");
        byte[] previous = File.ReadAllBytes(log);
        var reopened = RecoverySession.Open(output, image, options, CancellationToken.None, null);
        byte[] session = File.ReadAllBytes(Path.Combine(output, RecoverySession.FileName));
        refused = false;
        try { reopened.Begin("photorec", true); }
        catch (IOException) { refused = true; }
        Check(refused && File.ReadAllBytes(Path.Combine(output, RecoverySession.FileName)).SequenceEqual(session) &&
            File.ReadAllBytes(log).SequenceEqual(previous), "Unsupported native cursor resume changed evidence");
        // Correct the synthetic worker on the next *separate* attempt. This is
        // deliberately a whole-method retry, not an asserted native continuation.
        File.WriteAllText(Path.Combine(output, "retry-ok"), "");
        reopened.Begin("photorec", false);
        int result = RecoveryCore.Recover(image, output, CancellationToken.None, null);
        reopened.Finish("photorec", result, false, CancellationToken.None);
        reopened.Status("finished");
        var complete = RecoverySession.Read(output).Stages.Single(s => s.Key == "photorec");
        string history = Directory.EnumerateDirectories(Path.Combine(output, "attempt-history")).Single();
        Check(complete.Status == "complete" && complete.CheckpointPath == null &&
            result == 2 && File.ReadAllBytes(Path.Combine(history, "photorec.log")).SequenceEqual(previous),
            "Retry did not archive rejected evidence or was mislabeled as continuation");
        // User-visible union, not the native successful count: one preserved
        // prior-only fragment, one shared result (two paths), one new result.
        var catalog = RecoveryCatalog.Build(output, CancellationToken.None, null);
        string[] names = { "f0000001.jpg", "b0000002.jpg", "f0000003.jpg" };
        var expectedHashes = names.Select(CandidateHash).OrderBy(h => h);
        Check(catalog.Candidates == 4 && catalog.Items.Count == 3 &&
            catalog.Items.Select(item => item.Sha256).OrderBy(h => h).SequenceEqual(expectedHashes),
            "Retry catalog is missing fixture bytes or counted a retained duplicate as unique");
        var common = catalog.Items.Single(item => item.Sha256 == CandidateHash(names[0]));
        var retained = catalog.Items.Single(item => item.Sha256 == CandidateHash(names[1]));
        var added = catalog.Items.Single(item => item.Sha256 == CandidateHash(names[2]));
        Check(common.Path == "files.1/" + names[0] && common.Copies.Count == 1 &&
            common.Copies[0] == "attempt-history/" + Path.GetFileName(history) + "/files.1/" + names[0] &&
            retained.Path == "attempt-history/" + Path.GetFileName(history) + "/files.1/" + names[1] &&
            retained.Copies.Count == 0 && added.Path == "files.1/" + names[2] && added.Copies.Count == 0,
            "Retry lost active/archive provenance or a prior-only fragment");
        // The parent must still refuse reuse of changed output with a once-valid
        // log, even if its length and filename remain unchanged.
        string candidate = Path.Combine(output, "files.1", "f0000001.jpg");
        byte[] original = File.ReadAllBytes(candidate);
        byte[] changed = (byte[])original.Clone(); changed[0] ^= 1;
        File.WriteAllBytes(candidate, changed);
        session = File.ReadAllBytes(Path.Combine(output, RecoverySession.FileName));
        refused = false;
        try { RecoverySession.Open(output, image, options, CancellationToken.None, null); }
        catch (IOException) { refused = true; }
        Check(refused && File.ReadAllBytes(candidate).SequenceEqual(changed) &&
            File.ReadAllBytes(Path.Combine(output, RecoverySession.FileName)).SequenceEqual(session) &&
            File.ReadAllBytes(image).SequenceEqual(Source()), "Modified completed output was silently reused");
        Console.WriteLine("PASS rejected native cursor, archive + whole-stage replay: 4 paths / 3 exact unique hashes; source and reused output checks");
    }

    public static int Main(string[] args)
    {
        try
        {
            if (args[0] == "/log") return Scanner();
            if (args[0] == "verify") { Verify(Environment.CurrentDirectory); return 0; }
            string runtime = Directory.CreateDirectory(Path.Combine(Path.GetFullPath(args[0]), ".build",
                "perf-resume-wave4", Guid.NewGuid().ToString("N"))).FullName;
            string host = Path.Combine(runtime, "host.exe");
            string worker = Path.Combine(runtime, "tools/testdisk-7.2/photorec_win.exe");
            Directory.CreateDirectory(Path.GetDirectoryName(worker));
            File.Copy(Self, host); File.Copy(Self, worker);
            File.WriteAllBytes(Path.Combine(runtime, "synthetic.dd"), Source());
            using (var process = Process.Start(new ProcessStartInfo(host, "verify") {
                WorkingDirectory = runtime, UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardOutput = true, RedirectStandardError = true }))
            {
                var stdout = process.StandardOutput.ReadToEndAsync();
                var stderr = process.StandardError.ReadToEndAsync();
                if (!process.WaitForExit(90000))
                {
                    process.Kill(); process.WaitForExit();
                    throw new Exception("Test host timed out");
                }
                Console.Write(stdout.Result); Console.Error.Write(stderr.Result);
                return process.ExitCode;
            }
        }
        catch (Exception error) { Console.Error.WriteLine(error); return 1; }
    }
}
