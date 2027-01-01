using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using UsbRecovery;

// Small synthetic inputs only; no physical devices, recovery sessions or personal files.
internal static class CatalogImportBindingTests
{
    const long SourceBytes = 0x0102030405060708L;
    // Independently generated with Python hashlib / struct.pack('<IIIQ', ...).
    const string Source = "393f9a8780a50992b46db9858be41ba05ad0acd37c261fe44bb677940f3deba6";
    const string Settings = "ad3c91870d97ed1192f4e10bac30247be939bc5a9cf3910767a63ad16563da42";
    const string Evidence = "9e2f29360a2234ef44e213f1382a731aaee808eff3455fef42df713c95313188";
    const string ExpectedRaw = "a57301ae90bb6909ded32f77c6b9ba80c3430449c1a1fd16b475d89cf88dee9b";
    const string ExpectedGeneration = "3679d0e375bf492a29bf6ec977d6d12717f0810468cc98046256f4a4ad1ae839";
    static readonly byte[] Raw = Encoding.UTF8.GetBytes("{\"Candidates\":0,\"Items\":[]}");
    static readonly CancellationToken None = CancellationToken.None;
    static int checks;

    static void Check(bool yes, string label)
    { if (!yes) throw new Exception(label); ++checks; }
    static void Reject<T>(Action action, string label) where T : Exception
    {
        try { action(); } catch (T) { ++checks; return; }
        throw new Exception("Expected " + typeof(T).Name + ": " + label);
    }

    // Contract probes can report inconsistent length or short-read; no large
    // file is needed to exercise the 256 MiB admission bound.
    sealed class Probe : MemoryStream
    {
        internal long LengthDelta;
        internal int Calls, MaxRequest, LargestChunk = Int32.MaxValue;
        internal bool CanSeekHere = true, CanReadHere = true, LieAboutCount;
        internal Action<int> AfterRead;
        internal Probe(byte[] bytes) : base(bytes, false) { }
        public override long Length { get { return base.Length + LengthDelta; } }
        public override bool CanSeek { get { return CanSeekHere && base.CanSeek; } }
        public override bool CanRead { get { return CanReadHere && base.CanRead; } }
        public override int Read(byte[] buffer, int offset, int count)
        {
            ++Calls; MaxRequest = Math.Max(MaxRequest, count);
            int n = base.Read(buffer, offset, Math.Min(count, LargestChunk));
            if (AfterRead != null) AfterRead(n);
            return LieAboutCount ? count + 1 : n;
        }
        public override int ReadByte()
        {
            int n = base.ReadByte();
            if (AfterRead != null) AfterRead(n == -1 ? 0 : 1);
            return n;
        }
    }

    static CatalogImportBinding Capture(Stream s)
    { return CatalogImportBinding.Capture(s, SourceBytes, Source, Settings, Evidence, None); }

    static string Hash(byte[] bytes)
    {
        using (var h = SHA256.Create())
            return BitConverter.ToString(h.ComputeHash(bytes)).Replace("-", "").ToLowerInvariant();
    }

    static void Vector()
    {
        using (var stream = new Probe(Raw))
        {
            stream.Position = 17;
            CatalogImportBinding id = Capture(stream);
            Check(id.JsonBytes == 27 && id.JsonSha256 == ExpectedRaw, "Raw identity");
            Check(id.GenerationSha256 == ExpectedGeneration, "Canonical binary generation vector");
            Check(stream.Position == 0 && stream.ReadByte() == '{', "Retain and rewind actual input");
            var verified = CatalogImportBinding.Verify(stream, SourceBytes, Source.ToUpperInvariant(), Settings.ToUpperInvariant(),
                Evidence.ToUpperInvariant(), ExpectedGeneration.ToUpperInvariant(), None);
            Check(verified.GenerationSha256 == ExpectedGeneration && stream.Position == 0, "Case-insensitive hex only; canonical output");
            string seqSource = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
            string seqSettings = "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";
            string seqEvidence = "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f";
            Check(CatalogImportBinding.Capture(stream,4096,seqSource,seqSettings,seqEvidence,None).GenerationSha256 ==
                "5a260362024572c86fcd6f742b353b334fe07d9857bca0f0c046fc5ce3196a29","Independent holdout vector");
            Reject<InvalidDataException>(()=>CatalogImportBinding.Verify(stream, SourceBytes - 1, Source, Settings, Evidence, ExpectedGeneration, None), "source length");
            Reject<InvalidDataException>(()=>CatalogImportBinding.Verify(stream, SourceBytes, Settings, Settings, Evidence, ExpectedGeneration, None), "source digest");
            Reject<InvalidDataException>(()=>CatalogImportBinding.Verify(stream, SourceBytes, Source, Source, Evidence, ExpectedGeneration, None), "settings digest");
            Reject<InvalidDataException>(()=>CatalogImportBinding.Verify(stream, SourceBytes, Source, Settings, Source, ExpectedGeneration, None), "evidence digest");
            Reject<InvalidDataException>(()=>CatalogImportBinding.Verify(stream, SourceBytes, Source, Settings, Evidence, ExpectedRaw, None), "raw digest is not a generation");
            Reject<InvalidDataException>(()=>CatalogImportBinding.Verify(stream, SourceBytes, Source, Settings, Evidence, CatalogMetadataAdapter.ComputeBinding(Source,Settings,Evidence), None), "other hash domain is not a generation");
        }
        foreach (var altered in new [] { Encoding.UTF8.GetBytes("{\"Candidates\":1,\"Items\":[]}"),
            Encoding.UTF8.GetBytes("{\"Candidates\":0,\"Items\":[]} "), Encoding.UTF8.GetBytes("\uFEFF{\"Candidates\":0,\"Items\":[]}") })
        {
            using (var s = new Probe(altered))
                Reject<InvalidDataException>(()=>CatalogImportBinding.Verify(s,SourceBytes,Source,Settings,Evidence,ExpectedGeneration,None),"raw bytes changed");
        }
        byte[] backing = (byte[])Raw.Clone();
        using (var s = new Probe(backing))
        {
            string first = Capture(s).GenerationSha256; backing[14] ^= 1;
            Reject<InvalidDataException>(()=>CatalogImportBinding.Verify(s,SourceBytes,Source,Settings,Evidence,first,None),"same-length mutation, same handle");
        }
    }

    static void BoundsAndCancellation()
    {
        Reject<ArgumentNullException>(()=>Capture(null), "null input");
        using (var s = new MemoryStream(Raw, true))
            Reject<ArgumentException>(()=>Capture(s), "writable input");
        using (var s = new Probe(new byte[0]))
            Reject<InvalidDataException>(()=>Capture(s), "empty raw input");
        using (var s = new Probe(Raw))
        {
            s.CanSeekHere = false;
            Reject<ArgumentException>(()=>Capture(s), "non-seekable input");
            s.CanSeekHere = true; s.CanReadHere = false;
            Reject<ArgumentException>(()=>Capture(s), "unreadable input");
        }
        using (var s = new Probe(Raw))
        {
            foreach (string value in new [] { null,"","0",new string('0',65),new string('0',63)+"g",
                new string('0',63)+"\uFF21",new string('0',63)+"\n" })
            {
                Reject<ArgumentException>(()=>CatalogImportBinding.Capture(s,SourceBytes,value,Settings,Evidence,None),"invalid source digest");
                Reject<ArgumentException>(()=>CatalogImportBinding.Capture(s,SourceBytes,Source,value,Evidence,None),"invalid settings digest");
                Reject<ArgumentException>(()=>CatalogImportBinding.Capture(s,SourceBytes,Source,Settings,value,None),"invalid evidence digest");
                Reject<ArgumentException>(()=>CatalogImportBinding.Verify(s,SourceBytes,Source,Settings,Evidence,value,None),"invalid expected generation");
            }
            Reject<ArgumentOutOfRangeException>(()=>CatalogImportBinding.Capture(s,0,Source,Settings,Evidence,None),"zero source bytes");
            Reject<ArgumentOutOfRangeException>(()=>CatalogImportBinding.Capture(s,-1,Source,Settings,Evidence,None),"negative source bytes");
            s.LengthDelta = CatalogImportBinding.MaximumJsonBytes;
            Reject<InvalidDataException>(()=>Capture(s),"over 256MiB");
            Check(s.Calls == 0, "Invalid identities and oversized inputs fail before reads");
            s.LengthDelta = 1;
            Reject<InvalidDataException>(()=>Capture(s),"truncated raw input");
            s.LengthDelta = -1;
            Reject<InvalidDataException>(()=>Capture(s),"raw length under-reported, extra byte");
            s.LengthDelta = 0; s.LieAboutCount = true;
            Reject<InvalidDataException>(()=>Capture(s),"stream returned oversized read");
        }
        var bytes = new byte[3 * 65536 + 9];
        for (int i = 0; i < bytes.Length; ++i) bytes[i] = (byte)(i * 13 + 19);
        using (var s = new Probe(bytes))
        {
            s.LargestChunk = 997;
            var id = Capture(s);
            Check(id.JsonBytes == bytes.Length && id.JsonSha256 == Hash(bytes), "Complete hash across short reads");
            Check(s.MaxRequest <= 65536 && s.Calls > 190 && s.Position == 0, "Bounded IO");
        }
        using (var cts = new CancellationTokenSource())
        using (var s = new Probe(bytes))
        {
            cts.Cancel();
            Reject<OperationCanceledException>(()=>CatalogImportBinding.Capture(s,SourceBytes,Source,Settings,Evidence,cts.Token),"pre-cancel");
            Check(s.Calls == 0, "Pre-cancel does not touch stream");
        }
        using (var cts = new CancellationTokenSource())
        using (var s = new Probe(bytes))
        {
            s.AfterRead = n=>cts.Cancel();
            Reject<OperationCanceledException>(()=>CatalogImportBinding.Capture(s,SourceBytes,Source,Settings,Evidence,cts.Token),"mid-read cancel");
            Check(s.Calls == 1, "No extra reads after cancellation");
        }
        using (var cts = new CancellationTokenSource())
        using (var s = new Probe(bytes))
        {
            s.AfterRead = n=>{ if (n == 0) cts.Cancel(); };
            Reject<OperationCanceledException>(()=>CatalogImportBinding.Capture(s,SourceBytes,Source,Settings,Evidence,cts.Token),"cancel at EOF");
        }
        using (var s = new Probe(bytes))
        {
            s.AfterRead = n=>{ if (n == 0) s.LengthDelta = 1; };
            Reject<InvalidDataException>(()=>Capture(s),"length changed after final byte");
        }
    }

    // Windows integration: an already read-locked local, synthetic file. No
    // filename, timestamp or CLR object identity is used as the generation key.
    static void LockedFile(string buildDir)
    {
        string path = Path.Combine(buildDir, "binding-fixture-" + Guid.NewGuid().ToString("N") + ".json");
        bool owned = false;
        try
        {
            using (var stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            { owned = true; stream.Write(Raw,0,Raw.Length); }
            DateTime stamp = File.GetLastWriteTimeUtc(path);
            using (var input = new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read))
            {
                Check(Capture(input).GenerationSha256 == ExpectedGeneration, "Real locked file matches vector");
                Reject<IOException>(()=>{ using (var ignored = new FileStream(path,FileMode.Open,FileAccess.Write,FileShare.ReadWrite)) { } },"concurrent writer blocked by caller's sharing mode");
                Check(input.Position == 0, "Same handle positioned for parser");
                int callbacks = 0;
                int candidates = CatalogJsonReader.Read(input,(ordinal,start,end,row)=>{++callbacks;},None);
                Check(candidates == 0 && callbacks == 0, "Actual parser accepted empty synthetic catalogue");
                Check(CatalogImportBinding.Verify(input,SourceBytes,Source,Settings,Evidence,ExpectedGeneration,None).JsonBytes == 27 &&
                    input.Position == 0, "Rehashed entire held input after parser reached EOF");
            }
            using (var writer = new FileStream(path,FileMode.Open,FileAccess.Write,FileShare.None))
            { writer.Position = 14; writer.WriteByte((byte)'1'); }
            File.SetLastWriteTimeUtc(path,stamp);
            using (var input = new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read))
                Reject<InvalidDataException>(()=>CatalogImportBinding.Verify(input,SourceBytes,Source,Settings,Evidence,ExpectedGeneration,None),"same size and timestamp but changed byte on reopen");
        }
        finally { if (owned) File.Delete(path); }
    }

    public static int Main(string[] args)
    {
        if (args.Length != 1) throw new ArgumentException("Expected isolated test output directory.");
        Vector(); BoundsAndCancellation(); LockedFile(args[0]);
        Console.WriteLine("CatalogImportBindingTests PASS: {0} checks; canonical v1={1}", checks, ExpectedGeneration);
        return 0;
    }
}
