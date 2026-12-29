// SPDX-License-Identifier: AGPL-3.0-or-later
using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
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

    static int Scanner()
    {
        string mode = new DirectoryInfo(Environment.CurrentDirectory).Name;
        Directory.CreateDirectory("files.1");
        // PhotoRec's report is not a recovered candidate.
        Candidate("report.xml");
        string total = "Total: 1 file found\n", prefix = "";
        if (mode == "zero") total = "Total: 0 files found\n";
        else if (mode != "missing") Candidate("f0000001.jpg");
        if (mode == "extra") Candidate("b0000002.jpg"); // saved broken files need not be in the successful total
        if (mode == "too-few" || mode == "pipeline-bad" && !File.Exists("retry-ok")) total = "Total: 2 files found\n";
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
        var candidates = Directory.GetFiles(Path.Combine(output, "files.1"))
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
        foreach (var mode in new[] { "zero", "normal", "extra" })
            Scenario(runtime, mode, mode == "zero" ? 0 : mode == "normal" ? 1 : 2);
        foreach (var mode in new[] { "missing", "too-few", "session-directory", "session-file",
            "giant-log", "overflow-total", "last-pass-short", "partial-only" })
            Scenario(runtime, mode, -1);
        SessionEvidence(runtime);
    }

    // The UI pipeline deliberately skips PhotoRec for non-admin users; do not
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
            result == 1 && File.ReadAllBytes(Path.Combine(history, "photorec.log")).SequenceEqual(previous),
            "Retry did not archive rejected evidence or was mislabeled as continuation");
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
        Console.WriteLine("PASS session incomplete verdict, rejected cursor, preserved archive retry, hash-bound output");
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
                if (!process.WaitForExit(45000))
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
