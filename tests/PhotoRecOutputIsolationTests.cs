// SPDX-License-Identifier: AGPL-3.0-or-later
using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading;
using UsbRecovery;

// This assembly is both an owned scanner fixture and its independent hosts.
// It reads no real device; the only image is a generated 512-byte file.
public static class PhotoRecOutputIsolationTests
{
    const string ValidLog = "Pass 1 (blocksize=512) STATUS_EXT2_OFF\nTotal: 1 file found\nPhotoRec exited normally.\n";
    static string Self { get { return Assembly.GetExecutingAssembly().Location; } }
    static void Check(bool success, string why) { if (!success) throw new Exception(why); }
    static byte[] Image() { byte[] bytes = new byte[512]; bytes[100] = 123; return bytes; }
    static string PathIn(string root, string name) { return Path.Combine(root, name); }
    static void WaitFor(string file, Process owner)
    {
        var clock = Stopwatch.StartNew();
        while (!File.Exists(file) && !owner.HasExited && clock.ElapsedMilliseconds < 10000) Thread.Sleep(20);
        Check(File.Exists(file) && !owner.HasExited, "Owner failed to reach marker " + file);
    }
    static int Scanner()
    {
        if (!File.Exists("retry"))
        {
            // Reserve the first launch, *without any recognized PhotoRec artifacts*.
            bool first;
            try
            {
                using (var marker = new FileStream("entered", FileMode.CreateNew, FileAccess.Write, FileShare.Read))
                using (var writer = new StreamWriter(marker)) writer.Write(Process.GetCurrentProcess().Id);
                first = true;
            }
            catch (IOException) { first = false; }
            if (!first)
            {
                File.WriteAllText("second-launched", "");
                return 1;
            }
            var clock = Stopwatch.StartNew();
            while (!File.Exists("release") && clock.ElapsedMilliseconds < 20000) Thread.Sleep(10);
            if (!File.Exists("release")) return 1;
        }
        Directory.CreateDirectory("files.1");
        File.WriteAllText(PathIn("files.1", "f0000001.txt"), "retained owned candidate");
        File.WriteAllText("photorec.log", ValidLog);
        return 0;
    }
    static int Host(string runtime, string mode)
    {
        string image = Path.Combine(runtime, "synthetic.dd");
        string output = Path.Combine(runtime, mode);
        using (var token = new CancellationTokenSource(30000))
        {
            try
            {
                int count = RecoveryCore.Recover(image, output, token.Token, ignored => {
                    if (!File.Exists(PathIn(output, "entered"))) return;
                    File.WriteAllText(PathIn(output, "attached"), "");
                    if (mode == "cancel-empty" && !File.Exists(PathIn(output, "retry"))) token.Cancel();
                });
                return count == 1 ? 0 : 7;
            }
            catch (IOException) { return 2; }
            catch (OperationCanceledException) { return 3; }
        }
    }
    static Process Launch(string runtime, string mode)
    {
        return Process.Start(new ProcessStartInfo(PathIn(runtime, "host.exe"), "host " + mode) {
            WorkingDirectory = runtime, UseShellExecute = false, CreateNoWindow = true });
    }
    static int Finish(Process process)
    {
        if (!process.WaitForExit(15000))
        {
            // Only our independently created executable is ever eligible.
            process.Kill(); process.WaitForExit();
            throw new Exception("Test host timed out");
        }
        return process.ExitCode;
    }
    static void AssertSuccess(string runtime, string output)
    {
        Check(File.ReadAllText(PathIn(output, "files.1/f0000001.txt")) == "retained owned candidate", "Candidate incorrectly changed");
        Check(File.ReadAllText(PathIn(output, "photorec.log")) == ValidLog, "Log incorrectly changed");
        Check(File.ReadAllBytes(PathIn(runtime, "synthetic.dd")).SequenceEqual(Image()), "Source changed");
    }
    static void Collision(string runtime)
    {
        string output = Directory.CreateDirectory(PathIn(runtime, "concurrent")).FullName;
        using (var owner = Launch(runtime, "concurrent"))
        {
            try
            {
                WaitFor(PathIn(output, "attached"), owner);
                Check(!RecoveryStageFiles.Paths(output, "photorec").Any(), "Fixture should be before first output artifact");
                using (var second = Launch(runtime, "concurrent"))
                    Check(Finish(second) == 2, "Concurrent attempt should be refused");
                Check(!File.Exists(PathIn(output, "second-launched")),
                    "Two PhotoRec workers launched into the same empty output directory");
            }
            finally
            {
                File.WriteAllText(PathIn(output, "release"), "");
                Check(Finish(owner) == 0, "Original scanner was disturbed");
            }
        }
        AssertSuccess(runtime, output);
        using (var retry = Launch(runtime, "concurrent"))
            Check(Finish(retry) == 2, "Prior successful output was not protected");
        AssertSuccess(runtime, output);
    }

    static void CancelEmpty(string runtime)
    {
        string output = Directory.CreateDirectory(PathIn(runtime, "cancel-empty")).FullName;
        using (var owner = Launch(runtime, "cancel-empty")) Check(Finish(owner) == 3, "Cancellation suppressed");
        Check(!RecoveryStageFiles.Paths(output, "photorec").Any(), "Expected zero native artifacts on cancellation");
        File.WriteAllText(PathIn(output, "retry"), "");
        using (var retry = Launch(runtime, "cancel-empty"))
            Check(Finish(retry) == 0, "Stale lease blocked a safe fresh retry after cancellation");
        AssertSuccess(runtime, output);
    }
    static void CrashEmpty(string runtime)
    {
        string output = Directory.CreateDirectory(PathIn(runtime, "crash-empty")).FullName;
        using (var owner = Launch(runtime, "crash-empty"))
        {
            try
            {
                WaitFor(PathIn(output, "attached"), owner);
                int workerId = Int32.Parse(File.ReadAllText(PathIn(output, "entered")));
                using (var scanner = Process.GetProcessById(workerId))
                {
                    Check(String.Equals(scanner.MainModule.FileName, PathIn(runtime, "tools/testdisk-7.2/photorec_win.exe").Replace('/', '\\'),
                        StringComparison.OrdinalIgnoreCase), "Unexpected scanner executable");
                    owner.Kill(); owner.WaitForExit();
                    Check(scanner.WaitForExit(5000), "Owned scanner survived owner crash");
                }
            }
            finally { if (!owner.HasExited) { owner.Kill(); owner.WaitForExit(); } }
        }
        Check(!RecoveryStageFiles.Paths(output, "photorec").Any(), "Crash before output did not stay empty");
        File.WriteAllText(PathIn(output, "retry"), "");
        using (var retry = Launch(runtime, "crash-empty"))
            Check(Finish(retry) == 0, "Stale lease blocked fresh retry after owned process termination");
        AssertSuccess(runtime, output);
    }
    public static int Main(string[] args)
    {
        try
        {
            if (args[0] == "/log") return Scanner();
            if (args[0] == "host") return Host(Environment.CurrentDirectory, args[1]);
            string runtime = Directory.CreateDirectory(Path.Combine(Path.GetFullPath(args[0]), ".build",
                "perf-resume-wave3", Guid.NewGuid().ToString("N"))).FullName;
            string worker = PathIn(runtime, "tools/testdisk-7.2/photorec_win.exe");
            Directory.CreateDirectory(Path.GetDirectoryName(worker));
            File.Copy(Self, PathIn(runtime, "host.exe")); File.Copy(Self, worker);
            File.WriteAllBytes(PathIn(runtime, "synthetic.dd"), Image());
            Collision(runtime);
            CancelEmpty(runtime);
            CrashEmpty(runtime);
            Console.WriteLine("PASS cross-process PhotoRec isolation, cancellation, owned-crash retry, source and previous artifacts");
            return 0;
        }
        catch (Exception error) { Console.Error.WriteLine(error); return 1; }
    }
}
