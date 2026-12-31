using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using UsbRecovery;

// Synthetic-only acceptance and scale checks for the experimental row store.
// No catalogue integration, no recovered/user data, no physical devices.
internal static class CatalogRowStoreTests
{
    const string Binding = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    static readonly byte[] OtherRow = Encoding.UTF8.GetBytes("{\"sample\":7}");
    static int checks;
    static string root;

    static void Check(bool success, string label)
    { checks++; if (!success) throw new Exception(label); }

    static void Reject<T>(Action action, string label) where T : Exception
    {
        try { action(); }
        catch (T) { checks++; return; }
        throw new Exception("Expected " + typeof(T).Name + ": " + label);
    }

    static string Dir(string name)
    { string p = Path.Combine(root,name); Directory.CreateDirectory(p); return p; }

    static string Final(string directory)
    { return Path.Combine(directory,CatalogRowStore.FileName); }

    static byte[] Row(int id)
    {
        // Opaque serialized synthetic metadata of varying lengths.
        return Encoding.UTF8.GetBytes(string.Format(CultureInfo.InvariantCulture,
            "{{\"Name\":\"row-{0:D7}.txt\",\"Path\":\"dir-{1:D3}/item-{0}\",\"Bytes\":{2},\"Note\":\"Проверка {3}\"}}",
            id,id%137,(long)id*19,new string('x',id%19)));
    }

    static IEnumerable<byte[]> Rows(int count)
    { for (int i=0;i<count;i++) yield return Row(i); }

    static string Hash(string path)
    { using (var stream=File.OpenRead(path)) using (var sha=SHA256.Create()) return Convert.ToBase64String(sha.ComputeHash(stream)); }

    static void Same(byte[] expected, byte[] actual, string label)
    { Check(expected.SequenceEqual(actual), label); }

    static void NoTemps(string path,string label)
    { Check(!Directory.EnumerateFiles(path,"*.partial").Any(),label); }

    static void SmallRoundtrip()
    {
        string p=Dir("roundtrip");
        byte[][] expected=Rows(233).ToArray();
        CatalogRowStore.WriteNew(p,Binding,expected,CancellationToken.None);
        NoTemps(p,"publish removes owned scratch");
        Check(new FileInfo(Final(p)).Length==160+48L*expected.Length+expected.Sum(x=>(long)x.Length),"single-file dimensions");
        string digest=Hash(Final(p));
        using(var store=CatalogRowStore.Open(p,Binding.ToUpperInvariant(),CancellationToken.None)){
            Check(store.Count==expected.Length,"count and case-insensitive binding");
            foreach(int start in new[]{0,99,100,131,232}){
                int n=Math.Min(100,expected.Length-start);
                byte[][] page=store.ReadPage(start,n,CancellationToken.None);
                Check(page.Length==n,"page length");
                for(int i=0;i<n;i++)Same(expected[start+i],page[i],"row identity and order");
            }
            byte[] mutable=store.ReadPage(18,1,CancellationToken.None)[0];mutable[0]^=255;
            Same(expected[18],store.ReadPage(18,1,CancellationToken.None)[0],"returned row is detached from store");
            Check(store.ReadPage(store.Count,0,CancellationToken.None).Length==0,"empty end page");
            Reject<ArgumentOutOfRangeException>(()=>store.ReadPage(-1,1,CancellationToken.None),"negative start");
            Reject<ArgumentOutOfRangeException>(()=>store.ReadPage(store.Count+1,0,CancellationToken.None),"start after end");
            Reject<ArgumentOutOfRangeException>(()=>store.ReadPage(0,101,CancellationToken.None),"page row limit");
            Reject<ArgumentOutOfRangeException>(()=>store.ReadPage(232,2,CancellationToken.None),"page beyond end");
            Reject<ArgumentOutOfRangeException>(()=>store.ReadPage(0,-1,CancellationToken.None),"negative page length");
            using(var cancel=new CancellationTokenSource()){
                cancel.Cancel();
                Reject<OperationCanceledException>(()=>store.ReadPage(0,1,cancel.Token),"cancel before read");
            }
            // An attempted ordinary writable handle must not silently succeed.
            Reject<IOException>(()=>{using(var ignored=new FileStream(Final(p),FileMode.Open,FileAccess.Write,FileShare.ReadWrite)){}},
                "immutable open handle excludes writers");
        }
        Check(Hash(Final(p))==digest,"reads preserve store bytes");
        var closed=CatalogRowStore.Open(p,Binding,CancellationToken.None);closed.Dispose();closed.Dispose();
        Reject<ObjectDisposedException>(()=>closed.ReadPage(0,1,CancellationToken.None),"disposed store");
        Reject<InvalidDataException>(()=>{using(var wrong=CatalogRowStore.Open(p,new string('f',64),CancellationToken.None)){}},
            "wrong externally supplied provenance binding");
        Reject<ArgumentException>(()=>{using(var wrong=CatalogRowStore.Open(p,"bad",CancellationToken.None)){}},
            "malformed external binding");
        using(var cancel=new CancellationTokenSource()){
            cancel.Cancel();
            Reject<OperationCanceledException>(()=>{using(var ignored=CatalogRowStore.Open(p,Binding,cancel.Token)){}},
                "cancel before open");
        }
        string empty=Dir("empty");
        CatalogRowStore.WriteNew(empty,Binding,new byte[0][],CancellationToken.None);
        using(var store=CatalogRowStore.Open(empty,Binding,CancellationToken.None)){
            Check(store.Count==0&&store.ReadPage(0,0,CancellationToken.None).Length==0,"empty store");
            Reject<ArgumentOutOfRangeException>(()=>store.ReadPage(0,1,CancellationToken.None),"empty has no row");
        }
        Check(new FileInfo(Final(empty)).Length==160,"empty representation");
    }

    static IEnumerable<byte[]> CancelRows(CancellationTokenSource cancel)
    { yield return OtherRow; cancel.Cancel(); yield return OtherRow; }
    static IEnumerable<byte[]> BrokenRows()
    { yield return OtherRow; throw new InvalidOperationException("synthetic producer failure"); }
    static IEnumerable<byte[]> RaceRows(string directory)
    { yield return OtherRow; File.WriteAllBytes(Final(directory),OtherRow); yield return OtherRow; }
    static IEnumerable<byte[]> ReusedBuffer()
    {
        byte[] row=new byte[1];
        for(int i=0;i<5;i++){row[0]=(byte)(i+11);yield return row;}
    }

    static void WriteFailures()
    {
        string p=Dir("existing");File.WriteAllBytes(Final(p),OtherRow);
        string digest=Hash(Final(p));
        Reject<IOException>(()=>CatalogRowStore.WriteNew(p,Binding,Rows(3),CancellationToken.None),"existing final cannot be overwritten");
        Check(Hash(Final(p))==digest,"existing final preserved");NoTemps(p,"reject existing creates no scratch");
        using(var cancel=new CancellationTokenSource()){
            string before=Dir("cancel-before");cancel.Cancel();
            Reject<OperationCanceledException>(()=>CatalogRowStore.WriteNew(before,Binding,Rows(3),cancel.Token),"pre-cancel");
            Check(!File.Exists(Final(before)),"pre-cancel no final");NoTemps(before,"pre-cancel no scratch");
        }
        using(var cancel=new CancellationTokenSource()){
            string during=Dir("cancel-during");
            Reject<OperationCanceledException>(()=>CatalogRowStore.WriteNew(during,Binding,CancelRows(cancel),cancel.Token),"cancel during streaming");
            Check(!File.Exists(Final(during)),"mid-stream cancel no final");NoTemps(during,"mid-stream cleanup");
        }
        string broken=Dir("producer-fault");
        Reject<InvalidOperationException>(()=>CatalogRowStore.WriteNew(broken,Binding,BrokenRows(),CancellationToken.None),"producer fault");
        Check(!File.Exists(Final(broken)),"producer failure no final");NoTemps(broken,"producer fault cleanup");
        foreach(byte[] invalid in new[]{null,new byte[0],new byte[CatalogRowStore.MaximumRowBytes+1]}){
            string fail=Dir("row-limit-"+Guid.NewGuid().ToString("N").Substring(0,8));
            Reject<InvalidDataException>(()=>CatalogRowStore.WriteNew(fail,Binding,new[]{OtherRow,invalid},CancellationToken.None),"invalid row rejected");
            Check(!File.Exists(Final(fail)),"invalid row no final");NoTemps(fail,"invalid row cleanup");
        }
        string race=Dir("competing-publisher");
        Reject<IOException>(()=>CatalogRowStore.WriteNew(race,Binding,RaceRows(race),CancellationToken.None),"competing final at publish");
        Same(OtherRow,File.ReadAllBytes(Final(race)),"competing publisher kept");NoTemps(race,"racing writer cleans owned files");
        string reused=Dir("reused-buffer");
        CatalogRowStore.WriteNew(reused,Binding,ReusedBuffer(),CancellationToken.None);
        using(var store=CatalogRowStore.Open(reused,Binding,CancellationToken.None)){
            var page=store.ReadPage(0,5,CancellationToken.None);
            for(int i=0;i<5;i++)Same(new[]{(byte)(i+11)},page[i],"one-pass producer can reuse buffer");
        }
    }

    static void Put32(byte[] bytes,int at,int v){unchecked{for(int j=0;j<4;j++)bytes[at+j]=(byte)((uint)v>>(8*j));}}
    static void Put64(byte[] bytes,int at,long v){unchecked{for(int j=0;j<8;j++)bytes[at+j]=(byte)((ulong)v>>(8*j));}}
    static long I64(byte[] bytes,int at){return BitConverter.ToInt64(bytes,at);}
    static void HeaderHash(byte[] bytes)
    {
        using(var sha=SHA256.Create())Buffer.BlockCopy(sha.ComputeHash(bytes,0,120),0,bytes,120,32);
    }
    static void IndexAndHeaderHash(byte[] bytes)
    {
        int begin=checked((int)I64(bytes,32));
        using(var sha=SHA256.Create())Buffer.BlockCopy(sha.ComputeHash(bytes,begin,bytes.Length-begin),0,bytes,88,32);
        HeaderHash(bytes);
    }
    static string Mutation(byte[] template,string name,Action<byte[]> mutate)
    {
        string p=Dir("corrupt-"+name);
        byte[] bytes=(byte[])template.Clone();mutate(bytes);File.WriteAllBytes(Final(p),bytes);
        return p;
    }
    static void BrokenOpen(string directory,string label)
    { Reject<InvalidDataException>(()=>{using(var store=CatalogRowStore.Open(directory,Binding,CancellationToken.None)){}},label); }

    static void Corruption()
    {
        string sample=Dir("corruption-reference");
        CatalogRowStore.WriteNew(sample,Binding,Rows(8),CancellationToken.None);
        byte[] template=File.ReadAllBytes(Final(sample));
        int index=checked((int)I64(template,32));
        BrokenOpen(Mutation(template,"magic",b=>b[0]^=1),"bad magic");
        BrokenOpen(Mutation(template,"header-hash",b=>b[120]^=1),"header hash");
        BrokenOpen(Mutation(template,"binding",b=>{b[56]^=1;HeaderHash(b);}),"rehashed wrong binding");
        BrokenOpen(Mutation(template,"reserved-header",b=>{b[159]=1;HeaderHash(b);}),"reserved header");
        BrokenOpen(Mutation(template,"version",b=>{Put32(b,8,2);HeaderHash(b);}),"unknown rehashed version");
        BrokenOpen(Mutation(template,"count",b=>{Put64(b,16,1000001);HeaderHash(b);}),"rehashed oversized count");
        BrokenOpen(Mutation(template,"index",b=>{Put64(b,32,-1);HeaderHash(b);}),"rehashed negative index offset");
        BrokenOpen(Mutation(template,"length",b=>{Put64(b,40,Int64.MaxValue);HeaderHash(b);}),"rehashed huge length");
        BrokenOpen(Mutation(template,"index-hash",b=>b[index+16]^=1),"index hash");
        BrokenOpen(Mutation(template,"offset-overlap",b=>{Put64(b,index+48,160);IndexAndHeaderHash(b);}),"rehashed overlapping range");
        BrokenOpen(Mutation(template,"zero-row",b=>{Put32(b,index+8,0);IndexAndHeaderHash(b);}),"rehashed zero row size");
        BrokenOpen(Mutation(template,"huge-row",b=>{Put32(b,index+8,Int32.MaxValue);IndexAndHeaderHash(b);}),"rehashed huge row size");
        BrokenOpen(Mutation(template,"entry-reserved",b=>{Put32(b,index+12,1);IndexAndHeaderHash(b);}),"rehashed reserved record");
        string shortFile=Dir("corrupt-short");
        File.WriteAllBytes(Final(shortFile),template.Take(template.Length-1).ToArray());BrokenOpen(shortFile,"truncated file");
        string longFile=Dir("corrupt-trailing");
        File.WriteAllBytes(Final(longFile),template.Concat(new byte[]{1}).ToArray());BrokenOpen(longFile,"trailing bytes");

        // A payload outside the requested page is not claimed to have been
        // checked by Open. Every requested row must verify before return.
        string changed=Mutation(template,"payload",b=>b[(int)I64(b,index+4*48)]^=7);
        using(var store=CatalogRowStore.Open(changed,Binding,CancellationToken.None)){
            Same(Row(0),store.ReadPage(0,1,CancellationToken.None)[0],"unaffected page");
            Reject<InvalidDataException>(()=>store.ReadPage(2,4,CancellationToken.None),"mixed page fails instead of returning part");
            Same(Row(7),store.ReadPage(7,1,CancellationToken.None)[0],"later unaffected page");
        }
        string fakeDigest=Mutation(template,"row-digest",b=>{b[index+16]^=1;IndexAndHeaderHash(b);});
        using(var store=CatalogRowStore.Open(fakeDigest,Binding,CancellationToken.None))
            Reject<InvalidDataException>(()=>store.ReadPage(0,1,CancellationToken.None),"rehashed index still must bind payload");

        // Bounded page test: the 17th 1 MiB row must not cause a 17 MiB
        // payload allocation. The individual rows remain readable.
        string thick=Dir("page-byte-limit");
        var block=new byte[CatalogRowStore.MaximumRowBytes];block[1]=7;
        CatalogRowStore.WriteNew(thick,Binding,Enumerable.Repeat(block,17),CancellationToken.None);
        using(var store=CatalogRowStore.Open(thick,Binding,CancellationToken.None)){
            long before=GC.GetAllocatedBytesForCurrentThread();
            Reject<InvalidDataException>(()=>store.ReadPage(0,17,CancellationToken.None),"total page byte bound");
            Check(GC.GetAllocatedBytesForCurrentThread()-before<2L*1024*1024,"oversized page rejected before payload allocation");
            Same(block,store.ReadPage(16,1,CancellationToken.None)[0],"individual max-size row is valid");
        }
    }

    sealed class Baseline
    { public long PayloadBytes, Retained; public byte[] Digest; }

    static void HashRow(HashAlgorithm sha,byte[] len,byte[] bytes)
    {
        Put32(len,0,bytes.Length);
        sha.TransformBlock(len,0,4,len,0);
        sha.TransformBlock(bytes,0,bytes.Length,bytes,0);
    }

    // Comparison is only to materializing the same synthetic byte arrays,
    // not to the existing RecoveryFileIndex UI or JSON catalog loader.
    [MethodImpl(MethodImplOptions.NoInlining)]
    static Baseline Materialized(int count)
    {
        long initial=GC.GetTotalMemory(true);
        var all=Rows(count).ToList();
        var result=new Baseline();
        using(var sha=SHA256.Create()){
            byte[] len=new byte[4];
            foreach(var bytes in all){result.PayloadBytes+=bytes.Length;HashRow(sha,len,bytes);}
            sha.TransformFinalBlock(new byte[0],0,0);result.Digest=sha.Hash;
        }
        result.Retained=GC.GetTotalMemory(true)-initial;
        GC.KeepAlive(all);
        return result;
    }

    static double Millis(long ticks){return 1000.0*ticks/Stopwatch.Frequency;}
    static void Scale(int count)
    {
        var baseline=Materialized(count);
        string p=Dir("scale-"+count);
        long before=GC.GetAllocatedBytesForCurrentThread(),start=Stopwatch.GetTimestamp();
        CatalogRowStore.WriteNew(p,Binding,Rows(count),CancellationToken.None);
        long writeTicks=Stopwatch.GetTimestamp()-start,writeBytes=GC.GetAllocatedBytesForCurrentThread()-before;
        long disk=new FileInfo(Final(p)).Length;
        Check(disk==160+48L*count+baseline.PayloadBytes,"scale store dimensions");
        NoTemps(p,"scale scratch gone");
        long initial=GC.GetTotalMemory(true);before=GC.GetAllocatedBytesForCurrentThread();start=Stopwatch.GetTimestamp();
        using(var store=CatalogRowStore.Open(p,Binding,CancellationToken.None)){
            long openTicks=Stopwatch.GetTimestamp()-start,openBytes=GC.GetAllocatedBytesForCurrentThread()-before;
            long retained=GC.GetTotalMemory(true)-initial;
            Check(store.Count==count,"scale exact count");
            var random=new Random(1221);
            for(int i=0;i<20;i++){
                int offset=random.Next(count-100);
                var page=store.ReadPage(offset,100,CancellationToken.None);
                for(int j=0;j<100;j++)Same(Row(offset+j),page[j],"random page bytes");
            }
            before=GC.GetAllocatedBytesForCurrentThread();start=Stopwatch.GetTimestamp();
            byte[] digest;
            using(var sha=SHA256.Create()){
                byte[] len=new byte[4];
                for(int offset=0;offset<count;offset+=100){
                    var page=store.ReadPage(offset,Math.Min(100,count-offset),CancellationToken.None);
                    foreach(var row in page)HashRow(sha,len,row);
                }
                sha.TransformFinalBlock(new byte[0],0,0);digest=sha.Hash;
            }
            long readTicks=Stopwatch.GetTimestamp()-start,readBytes=GC.GetAllocatedBytesForCurrentThread()-before;
            Same(baseline.Digest,digest,"all length-prefixed row bytes in order");
            Console.WriteLine("SCALE rows={0}, payload={1}, disk={2}, index={3}, SHA256={4}",count,baseline.PayloadBytes,disk,48L*count,
                BitConverter.ToString(digest).Replace("-","").ToLowerInvariant());
            Console.WriteLine("write_ms={0:F1} open_verify_index_ms={1:F1} read_all_pages_ms={2:F1}",Millis(writeTicks),Millis(openTicks),Millis(readTicks));
            Console.WriteLine("allocated_bytes: write={0} open={1} read_all_pages={2}; retained_managed_heap_checkpoint_bytes: materialized={3} open_store={4}",
                writeBytes,openBytes,readBytes,baseline.Retained,retained);
        }
    }

    public static int Main(string[] args)
    {
        string repo=Path.GetFullPath(args.Length==0?Directory.GetCurrentDirectory():args[0]);
        root=Path.Combine(repo,".build","wave10-row-store-tests",Guid.NewGuid().ToString("N").Substring(0,8));
        Directory.CreateDirectory(root);
        SmallRoundtrip();WriteFailures();Corruption();
        Console.WriteLine("PASS row store regression: {0} checks",checks);
        if(!args.Contains("--regression-only"))Scale(args.Contains("--million")?1000000:100000);
        Console.WriteLine("PASS CatalogRowStoreTests: {0} checks, synthetic fixtures only. {1}",checks,root);
        return 0;
    }
}
