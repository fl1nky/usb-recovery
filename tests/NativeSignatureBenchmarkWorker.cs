// Isolated harness: no device I/O; Python supplies only temporary synthetic inputs.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Threading;
using UsbRecovery;

internal static class NativeSignatureBenchmarkWorker
{
    // Do not assume that a positive short read is EOF. Report unseekable deliberately.
    sealed class Input : Stream
    {
        readonly FileStream file;
        readonly int maxRead;
        public long ReadBytes;
        internal Input(string path, int maxRead)
        {
            file = File.OpenRead(path);
            this.maxRead = maxRead;
        }
        public override int Read(byte[] buf, int pos, int count)
        {
            int n = file.Read(buf, pos, Math.Min(count, maxRead));
            ReadBytes += n;
            return n;
        }
        public override bool CanSeek { get { return false; } }
        public override bool CanRead { get { return true; } }
        public override bool CanWrite { get { return false; } }
        public override long Length { get { throw new NotSupportedException(); } }
        public override long Position
        {
            get { throw new NotSupportedException(); }
            set { throw new NotSupportedException(); }
        }
        public override void Flush() { }
        public override void SetLength(long value) { throw new NotSupportedException(); }
        public override long Seek(long x, SeekOrigin origin) { throw new NotSupportedException(); }
        public override void Write(byte[] x, int i, int n) { throw new NotSupportedException(); }
        protected override void Dispose(bool disposing)
        {
            if (disposing) file.Dispose();
            base.Dispose(disposing);
        }
    }

    static int Windows(FastVectorScanner scanner, PropertyInfo counter)
    {
        return counter == null ? 0 : Convert.ToInt32(counter.GetValue(scanner, null));
    }

    public static void Main(string[] args)
    {
        var inv = CultureInfo.InvariantCulture;
        string path = args[0];
        int maxRead = int.Parse(args[1], inv), limit = int.Parse(args[2], inv);
        var scanner = new FastVectorScanner();
        for (int i = 3; i < args.Length; i++)
        {
            string hex = args[i];
            byte[] pattern = new byte[hex.Length / 2];
            for (int j = 0; j < pattern.Length; j++)
                pattern[j] = Convert.ToByte(hex.Substring(2 * j, 2), 16);
            scanner.AddSignature((i-3).ToString(inv), pattern);
        }
        var counter = typeof(FastVectorScanner).GetProperty("NativeWindowsScanned",
            BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public);

        // Warm CLR/JIT/loader before measurement. Read source from file, not byte[].
        using (var warm = new MemoryStream(new byte[131072]))
            scanner.ScanStream(warm, CancellationToken.None, null, limit);
        int before = Windows(scanner, counter);
        var clock = new Stopwatch();
        List<SignatureMatch> hits;
        long bytes;
        using (var stream = new Input(path, maxRead))
        {
            clock.Start();
            hits = scanner.ScanStream(stream, CancellationToken.None, null, limit);
            clock.Stop();
            bytes = stream.ReadBytes;
        }
        using (var me = Process.GetCurrentProcess())
        {
            me.Refresh();
            Console.WriteLine("RUN {0} {1} {2} {3} {4} {5}", clock.ElapsedTicks,
                Stopwatch.Frequency, bytes, me.PeakWorkingSet64,
                Windows(scanner, counter) - before, hits.Count);
        }
        // Outside the timed interval: full ordered result, not a count-only check.
        foreach (var hit in hits) Console.WriteLine("{0}:{1}", hit.Offset, hit.Name);
    }
}
