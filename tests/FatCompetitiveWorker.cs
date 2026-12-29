// Calls the real metadata-only recovery stage, not synthetic parser stubs.
using System;
using System.Diagnostics;
using System.Threading;
using UsbRecovery;
internal static class FatCompetitiveWorker
{
    static void Main(string[] args)
    {
        using (var proc = Process.GetCurrentProcess()) {
            var elapsed = Stopwatch.StartNew();
            int found = FilesystemRecovery.Recover(args[0],args[1],CancellationToken.None,null);
            elapsed.Stop();proc.Refresh();
            Console.WriteLine("RUN {0} {1} {2} {3}",found,elapsed.ElapsedTicks,Stopwatch.Frequency,proc.PeakWorkingSet64);
        }
    }
}

