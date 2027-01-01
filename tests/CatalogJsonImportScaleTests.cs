// Deterministic opt-in scale gate on one synthetic JSON. No device, actual
// recovery output, UI, durable cursor or production import is exercised here.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using UsbRecovery;

internal static class CatalogJsonImportScaleTests
{
    static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);
    static readonly byte[] Empty = new byte[0];

    // Hash length-prefixed payloads and physical [start,end) pairs independently.
    // Order, lengths and UTF-8 bytes matter; no list of rows/offsets is retained.
    sealed class Digest : IDisposable
    {
        readonly SHA256 sha = SHA256.Create();
        readonly byte[] scratch = new byte[8];
        public void Add(byte[] b) { sha.TransformBlock(b,0,b.Length,b,0); }
        public void Number(long n,int length)
        {
            for(int j=0;j<length;j++){scratch[j]=(byte)(n & 255); n >>= 8;}
            sha.TransformBlock(scratch,0,length,scratch,0);
        }
        public void Row(byte[] b) { Number(b.Length,4); Add(b); }
        public string Finish()
        { sha.TransformFinalBlock(Empty,0,0);return Hex(sha.Hash); }
        public void Dispose() { sha.Dispose(); }
    }
    sealed class Result
    {
        public string mode, payloadSha256, spansSha256;
        public int rows,candidates;
        public long jsonBytes, encodedBytes, threadAllocatedBytes, midpointManagedDeltaBytes, processPeakWorkingSetBytes;
        public double firstProvisionalMs, elapsedMsIncludingCheckpoint;
    }
    static string Hex(byte[] x){return BitConverter.ToString(x).Replace("-","").ToLowerInvariant();}
    static void Check(bool ok,string s){if(!ok)throw new InvalidDataException(s);}
    static RecoveredItem Fixture(int i,SHA256 contentHash)
    {
        string id=i.ToString("D5",CultureInfo.InvariantCulture);
        string name="\u0416\u00e9-e\u0301-"+id+".bin";
        var row=new RecoveredItem {
            Name=name, Path="files.1/"+name, Extension=".bin", Category="fixture",
            Method="PhotoRec", Status="candidate", Bytes=1000+i%51,
            Sha256=Hex(contentHash.ComputeHash(Encoding.ASCII.GetBytes("wave12-synthetic-content-"+id))),
            Quality="unverified", QualityLabel="fixture only",
            Note="braces { } and quotes \"item\"; slash \\; \ud83c\udf32",
            UnreadBytes=(i%2==0?(long?)null:0L),
            SourceOffset=(i%2==0?(long?)null:i*4096L)
        };
        if(i%5==0)row.Copies.Add("files.2/alias-"+id+".bin");
        if(i%11==0)row.SourceRanges.Add(new FileExtent{Offset=4096L*i, Length=row.Bytes});
        if(i%37==0)row.OriginalLocations.Add(new OriginalLocation{Path="/fixture/"+name,
            Status="metadata_only",CandidatePath=row.Path,Components=new List<string>{"fixture",name}});
        return row;
    }
    static int ExpectedCandidates(int rows){return rows+(rows+4)/5;}
    static void Write(Stream s,string text){var b=Utf8.GetBytes(text);s.Write(b,0,b.Length);}
    static Result Generate(string path,int n)
    {
        var result=new Result{mode="generate",candidates=ExpectedCandidates(n)};
        var json=new JavaScriptSerializer();
        using(var file=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.None))
        using(var payload=new Digest())
        using(var spans=new Digest())
        using(var contentHash=SHA256.Create())
        {
            Write(file,"{\"Candidates\":"+result.candidates.ToString(CultureInfo.InvariantCulture)+",\"Items\":[\r\n");
            for(int i=0;i<n;i++)
            {
                if(i!=0)Write(file,",\r\n");
                Write(file,i%2==0?"  ":"\t");
                var item=Fixture(i,contentHash);
                long start=file.Position;
                Write(file,json.Serialize(item)); // actual writer's DTO and serializer
                spans.Number(start,8);spans.Number(file.Position,8);
                byte[] encoded=CatalogMetadataAdapter.Encode(item);
                payload.Row(encoded);result.encodedBytes+=encoded.Length;result.rows++;
            }
            Write(file,"\r\n]}\n");
            result.jsonBytes=file.Position;
            Check(result.jsonBytes<=16L*1024*1024,"fixture raw-byte budget");
            result.payloadSha256=payload.Finish();result.spansSha256=spans.Finish();
        }
        return result;
    }
    static Result Measure(string root,string path,int n,bool stream)
    {
        var result=new Result {mode=stream?"stream":"legacy",jsonBytes=new FileInfo(path).Length};
        // Every measured mode runs in a fresh process. Warm fixture generation
        // does not count towards either process's working-set high-water mark.
        using(var payload=new Digest())
        using(var spans=new Digest())
        {
            RecoveryFileIndex index=null;
            long managedBefore=GC.GetTotalMemory(true);
            long allocBefore=GC.GetAllocatedBytesForCurrentThread();
            var timer=Stopwatch.StartNew();
            Action<int,long,long,byte[]> consume=delegate(int ordinal,long start,long end,byte[] encoded) {
                Check(ordinal==result.rows,"row order");
                if(result.rows==0)result.firstProvisionalMs=timer.Elapsed.TotalMilliseconds;
                if(stream){
                    Check(start>=0 && end>start && end<=result.jsonBytes,"raw span bounds");
                    spans.Number(start,8);spans.Number(end,8);
                }
                payload.Row(encoded);result.rows++;result.encodedBytes+=encoded.Length;
                // Same progress point for both workers; includes a forced GC.
                // This is a managed live-set delta, NOT peak memory.
                if(result.rows==n/2)result.midpointManagedDeltaBytes=GC.GetTotalMemory(true)-managedBefore;
            };
            if(stream)
            {
                using(var file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read))
                    result.candidates=CatalogJsonReader.Read(file,consume,CancellationToken.None);
            }
            else
            {
                // Load also applies its own filesystem path checks; a standalone
                // parser does not replace these or establish evidence identity.
                index=RecoveryCatalog.Load(root); result.candidates=index.Candidates;
                for(int i=0;i<index.Items.Count;i++)
                    consume(i,0,0,CatalogMetadataAdapter.Encode(index.Items[i]));
            }
            result.payloadSha256=payload.Finish(); if(stream)result.spansSha256=spans.Finish();
            timer.Stop();result.elapsedMsIncludingCheckpoint=timer.Elapsed.TotalMilliseconds;
            result.threadAllocatedBytes=GC.GetAllocatedBytesForCurrentThread()-allocBefore;
            using(var process=Process.GetCurrentProcess())result.processPeakWorkingSetBytes=process.PeakWorkingSet64;
            GC.KeepAlive(index);
        }
        Check(result.rows==n && result.candidates==ExpectedCandidates(n),"completed totals");
        return result;
    }
    public static int Main(string[] args)
    {
        try {
            if(args.Length!=3)throw new ArgumentException("Expected mode, owned test directory, row count.");
            int n=Int32.Parse(args[2],CultureInfo.InvariantCulture);
            if(n!=128 && n!=10000)throw new ArgumentException("Use 128 or 10000 rows.");
            if(args[0]!="generate" && args[0]!="legacy" && args[0]!="stream")throw new ArgumentException("Unknown test mode.");
            string root=Path.GetFullPath(args[1]),path=RecoveryCatalog.SafeFile(root,"files-index.json");
            var result=args[0]=="generate"?Generate(path,n):Measure(root,path,n,args[0]=="stream");
            Console.WriteLine(new JavaScriptSerializer().Serialize(result));return 0;
        } catch(Exception e) { Console.Error.WriteLine(e);return 1; }
    }
}
