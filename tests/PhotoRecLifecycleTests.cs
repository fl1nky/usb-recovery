using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading;
using UsbRecovery;

// No external PhotoRec, devices or privileges: this assembly acts as the host,
// scanner and (only when started by the scanner) a pipe-holding descendant.
public static class PhotoRecLifecycleTests
{
    const string ValidLog = "Pass 1 (blocksize=512) STATUS_EXT2_OFF\nTotal: 1 file found\nPhotoRec exited normally.\n";
    static string Self { get { return Assembly.GetExecutingAssembly().Location; } }

    static byte[] SyntheticImage()
    {
        var image = new byte[512]; image[0] = 0x5A; return image;
    }

    static void Check(bool value, string error)
    {
        if (!value) throw new Exception(error);
    }

    static void WaitForMarker(string path)
    {
        var clock = Stopwatch.StartNew();
        while (!File.Exists(path) && clock.ElapsedMilliseconds < 10000) Thread.Sleep(20);
        Check(File.Exists(path), "Missing marker: " + path);
    }

    static int Scanner()
    {
        string mode = new DirectoryInfo(Environment.CurrentDirectory).Name;
        Directory.CreateDirectory("files.1");
        File.WriteAllText(Path.Combine("files.1", "f0000001.txt"), "retained bytes");
        if (mode == "normal")
        {
            string block = new string('x', 8192);
            for (int i = 0; i < 16; ++i) { Console.Write(block); Console.Error.Write(block); }
            File.WriteAllText("photorec.log", ValidLog);
            return 0;
        }

        // Do not race job attachment: this marker is created by a progress
        // callback after the runner has assigned this scanner to its job.
        WaitForMarker("attached");
        var info = new ProcessStartInfo(Self, "hold-pipes") {
            UseShellExecute = false, CreateNoWindow = true,
            // Force explicit inheritance of the scanner's stdout/stderr.
            RedirectStandardInput = true
        };
        using (var child = Process.Start(info)) { child.StandardInput.Close(); }
        WaitForMarker("child.ready");
        if (mode == "drain" || mode == "grace")
        {
            File.WriteAllText("photorec.log", ValidLog);
            return 0; // descendant temporarily (or indefinitely) holds both writers
        }
        Check(mode == "cancel", "Unexpected scanner mode: " + mode);
        File.WriteAllText("photorec.log", "Pass 1 (blocksize=512) STATUS_EXT2_OFF\n");
        File.WriteAllText("photorec.ses", "incomplete");
        Thread.Sleep(25000);
        return 1;
    }

    static int PipeHolder()
    {
        Console.Out.WriteLine("stdout held by descendant"); Console.Out.Flush();
        Console.Error.WriteLine("stderr held by descendant"); Console.Error.Flush();
        File.WriteAllText("child.pid", Process.GetCurrentProcess().Id.ToString());
        File.WriteAllText("child.ready", "");
        Thread.Sleep(new DirectoryInfo(Environment.CurrentDirectory).Name == "grace" ? 350 : 25000);
        return 0;
    }

    static void AssertChildStopped(string directory)
    {
        int id = Int32.Parse(File.ReadAllText(Path.Combine(directory, "child.pid")));
        try
        {
            using (var child = Process.GetProcessById(id))
                Check(child.WaitForExit(3000), "Owned pipe holder still running");
        }
        catch (ArgumentException) { } // no longer exists
    }

    static void Scenario(string runtime, string mode)
    {
        string image = Path.Combine(runtime, "synthetic.dd");
        string output = Directory.CreateDirectory(Path.Combine(runtime, mode)).FullName;
        var clock = Stopwatch.StartNew();
        using (var watchdog = new CancellationTokenSource(12000))
        using (var stop = CancellationTokenSource.CreateLinkedTokenSource(watchdog.Token))
        {
            bool refused = false, cancelled = false;
            int count = -1;
            try
            {
                count = PhotoRecRunner.Run(image, output, false, null, stop.Token, n => {
                    File.WriteAllText(Path.Combine(output, "attached"), "");
                    if (mode == "cancel" && File.Exists(Path.Combine(output, "photorec.ses"))) stop.Cancel();
                });
            }
            catch (IOException) { refused = true; }
            catch (OperationCanceledException) { cancelled = true; }
            Check(!watchdog.IsCancellationRequested, mode + ": runner hung until external watchdog");
            if (mode == "normal" || mode == "grace")
                Check(!refused && !cancelled && count == 1, "Healthy or briefly draining worker misclassified");
            if (mode == "drain")
            {
                PhotoRecRunner.VerifyCompletion(output, CancellationToken.None);
                Check(refused && !cancelled, "Incomplete worker tree passed as successful recovery");
            }
            if (mode == "cancel")
                Check(cancelled && !refused && File.ReadAllText(Path.Combine(output, "photorec.ses")) == "incomplete",
                    "Cancellation lost or partial native session changed");
        }
        if (mode != "normal") AssertChildStopped(output);
        Check(File.ReadAllText(Path.Combine(output, "files.1", "f0000001.txt")) == "retained bytes", "Candidate was changed");
        using (var lease = new FileStream(image, FileMode.Open, FileAccess.Read, FileShare.None))
        using (var snapshot = new MemoryStream())
        {
            lease.CopyTo(snapshot);
            Check(snapshot.ToArray().SequenceEqual(SyntheticImage()), "Input changed or its lease was not released");
        }
        string log = Path.Combine(output, "photorec.log");
        byte[] before = File.ReadAllBytes(log);
        bool refusedRetry = false;
        try { PhotoRecRunner.Run(image, output, false, null, CancellationToken.None, null); }
        catch (IOException) { refusedRetry = true; }
        Check(refusedRetry && File.ReadAllBytes(log).SequenceEqual(before), "Retry reused prior output");
        Console.WriteLine("PASS {0}: {1} ms", mode, clock.ElapsedMilliseconds);
    }

    static int Run(string[] args)
    {
        if (args[0] == "/log") return Scanner();
        if (args[0] == "hold-pipes") return PipeHolder();
        if (args[0] == "verify")
        {
            foreach (string mode in new[] { "normal", "grace", "drain", "cancel" }) Scenario(Environment.CurrentDirectory, mode);
            return 0;
        }
        string runtime = Directory.CreateDirectory(Path.Combine(Path.GetFullPath(args[0]), ".build", "perf-resume",
            "case-" + Guid.NewGuid().ToString("N"))).FullName;
        string host = Path.Combine(runtime, "host.exe");
        string worker = Path.Combine(runtime, "tools", "testdisk-7.2", "photorec_win.exe");
        Directory.CreateDirectory(Path.GetDirectoryName(worker));
        File.Copy(Self, host); File.Copy(Self, worker);
        File.WriteAllBytes(Path.Combine(runtime, "synthetic.dd"), SyntheticImage());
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

    public static int Main(string[] args)
    {
        try { return Run(args); }
        catch (Exception error) { Console.Error.WriteLine(error); return 1; }
    }
}
