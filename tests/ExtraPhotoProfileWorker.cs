// Benchmarks public ExtraPhotoSearch.Recover from a locally built release.
// Caller supplies only its generated synthetic file, not any device or user image.
using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using UsbRecovery;
using System.Threading;

internal static class ExtraPhotoProfileWorker
{
    static int Main(string[] args)
    {
        var inv = CultureInfo.InvariantCulture;
        string src = args[0], root = args[1];
        int repeats = int.Parse(args[2],inv);
        using (var proc = Process.GetCurrentProcess())
        {
            for (int n = -1; n < repeats; n++)
            {
                string dir = Path.Combine(root,n.ToString(inv));
                Directory.CreateDirectory(dir);
                long allocated = GC.GetAllocatedBytesForCurrentThread();
                TimeSpan cpu = proc.TotalProcessorTime;
                var timer = Stopwatch.StartNew();
                int count = ExtraPhotoSearch.Recover(src,dir,CancellationToken.None,null);
                timer.Stop();
                cpu = proc.TotalProcessorTime - cpu;
                long bytes = GC.GetAllocatedBytesForCurrentThread() - allocated;
                proc.Refresh();
                if (n >= 0)
                    Console.WriteLine("RUN {0} {1} {2} {3} {4} {5} {6}",
                        n, count, timer.ElapsedTicks, Stopwatch.Frequency, cpu.Ticks, bytes, proc.PeakWorkingSet64);
            }
        }
        return 0;
    }
}
