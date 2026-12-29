using System;
using System.IO;
using System.Linq;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using UsbRecovery;

// Exercises the real public recovery path with the managed candidate finder.
// Synthetic inputs only; measure current-thread allocations, not live heap.
internal static class ExtraPhotoPngAllocationTests
{
    const int Size = 2*1024*1024;
    const int RejectCount = 64;
    static readonly byte[] Signature = {137,80,78,71,13,10,26,10};
    static int checks;
    static void Check(bool ok,string detail) { checks++;if(!ok)throw new Exception(detail); }
    static void U32(Stream s,uint n) { for(int i=24;i>=0;i-=8)s.WriteByte((byte)(n>>i)); }
    static void Chunk(Stream s,string type,byte[] body)
    {
        U32(s,(uint)body.Length);
        byte[] name=Encoding.ASCII.GetBytes(type);s.Write(name,0,4);s.Write(body,0,body.Length);
        uint crc=0xffffffff;
        // Independent, straightforward bit-at-a-time PNG CRC.
        foreach(byte b in name.Concat(body)) {
            crc^=b;for(int bit=0;bit<8;bit++)crc=(crc&1)!=0?0xedb88320^(crc>>1):crc>>1;
        }
        U32(s,crc^0xffffffff);
    }
    static byte[] Png()
    {
        const int W=150,H=150;
        // RGB image with filter byte 0 per row. Store (do not compress)
        // so that the IDAT is larger than 64 KiB and has a short final read.
        byte[] raw=new byte[H*(W*3+1)];
        for(int y=0;y<H;y++)for(int x=0;x<W*3;x++)raw[y*(W*3+1)+x+1]=(byte)(x+3*y);
        using(var z=new MemoryStream())using(var png=new MemoryStream()) {
            z.WriteByte(0x78);z.WriteByte(1);
            for(int i=0;i<raw.Length;) {
                int n=Math.Min(65535,raw.Length-i);int inv=n^65535;
                z.WriteByte((byte)(i+n==raw.Length?1:0));
                z.WriteByte((byte)n);z.WriteByte((byte)(n>>8));z.WriteByte((byte)inv);z.WriteByte((byte)(inv>>8));
                z.Write(raw,i,n);i+=n;
            }
            uint a=1,b=0;foreach(byte v in raw){a=(a+v)%65521;b=(b+a)%65521;}
            U32(z,(b<<16)|a);
            png.Write(Signature,0,8);
            Chunk(png,"IHDR",new byte[]{0,0,0,W,0,0,0,H,8,2,0,0,0});
            Chunk(png,"IDAT",z.ToArray());
            Chunk(png,"IEND",new byte[0]);return png.ToArray();
        }
    }
    static string Hash(string path)
    { using(var f=File.OpenRead(path))using(var h=SHA256.Create())return BitConverter.ToString(h.ComputeHash(f)); }
    static void Put(byte[] dst,int at,byte[] bytes){Buffer.BlockCopy(bytes,0,dst,at,bytes.Length);}
    static string Make(string path,byte[] bytes){File.WriteAllBytes(path,bytes);return path;}
    static long Measure(string image,string dir,int expectedCount)
    {
        Directory.CreateDirectory(dir);
        long start=GC.GetAllocatedBytesForCurrentThread();
        var timer=Stopwatch.StartNew();
        int count=ExtraPhotoSearch.Recover(image,dir,CancellationToken.None,null);
        timer.Stop();long allocated=GC.GetAllocatedBytesForCurrentThread()-start;
        Check(count==expectedCount,"expected count for "+dir+": "+count);
        Console.WriteLine("{0}: {1:N0} managed allocation bytes, {2} ms, {3} hits",
            Path.GetFileName(dir),allocated,timer.ElapsedMilliseconds,count);
        return allocated;
    }
    static int Main(string[] args)
    {
        try {
            string root=Path.GetFullPath(args[0]);if(Directory.Exists(root))throw new IOException("Fresh owned fixture directory required.");
            Directory.CreateDirectory(root);
            Environment.SetEnvironmentVariable("USB_RECOVERY_NATIVE_SCAN","0");
            byte[] control=new byte[Size],falseHits=new byte[Size];
            // Deliberately interleave early and late rejects. The latter have an
            // IHDR but invalid CRC or subsequent all-zero type, and must reuse scratch too.
            byte[] valid=Png();byte[] validIhdr=valid.Take(33).ToArray();
            for(int i=0;i<RejectCount;i++) {
                int at=512+i*4096;Put(falseHits,at,Signature);
                if(i%4==0) falseHits[at+15]=0xff;
                else if(i%4==1) {falseHits[at+11]=13;Put(falseHits,at+12,Encoding.ASCII.GetBytes("IDAT"));}
                else {Put(falseHits,at,validIhdr);if(i%4==2)falseHits[at+29]^=1;}
            }
            string blank=Make(Path.Combine(root,"blank.dd"),control);
            string rejects=Make(Path.Combine(root,"reject.dd"),falseHits);
            string blankHash=Hash(blank), rejectsHash=Hash(rejects);
            Measure(blank,Path.Combine(root,"warm-blank"),0);Measure(rejects,Path.Combine(root,"warm-rejects"),0);
            for(int run=1;run<=3;run++) {
                long b=Measure(blank,Path.Combine(root,"blank-"+run),0), r=Measure(rejects,Path.Combine(root,"reject-"+run),0);
                Console.WriteLine("run {0}: {1:N0} extra bytes for {2} false signatures",run,r-b,RejectCount);
                if(args.Length<2||args[1]!="measure-only")Check(r-b<256*1024,"64 rejects must not allocate a 64 KiB buffer each");
            }
            Check(Hash(blank)==blankHash&&Hash(rejects)==rejectsHash,"control/reject images unchanged");
            // Include true PNGs before and after corrupted candidates, a broken
            // CRC in a short last IDAT read, and a physically truncated PNG at EOF.
            byte[] img=new byte[Size];
            int good1=513, good2=700001, corruptAt=300001, truncated=Size-valid.Length+2;
            Put(img,good1,valid);
            byte[] bad=(byte[])valid.Clone();bad[bad.Length-16]^=1;
            Put(img,corruptAt,bad);Put(img,good2,valid);
            Buffer.BlockCopy(valid,0,img,truncated,valid.Length-2);
            string file=Make(Path.Combine(root,"parity.dd"),img);string digest=Hash(file);
            string output=Path.Combine(root,"parity");Measure(file,output,2);
            foreach(int at in new[]{good1,good2}) {
                string saved=Path.Combine(output,"extra-photos","offset-"+at.ToString("D16")+".png");
                Check(File.ReadAllBytes(saved).SequenceEqual(valid),"byte-exact valid PNG at "+at);
            }
            Check(Directory.GetFiles(Path.Combine(output,"extra-photos")).Length==2,"corrupt and truncated records rejected");
            using(var cancel=new CancellationTokenSource()) {
                cancel.Cancel();bool cancelled=false;
                try { ExtraPhotoSearch.Recover(file,Path.Combine(root,"cancelled"),cancel.Token,null); }
                catch(OperationCanceledException) {cancelled=true;}
                Check(cancelled,"pre-cancellation retained");
            }
            using(var probe=new FileStream(file,FileMode.Open,FileAccess.ReadWrite,FileShare.None))
                Check(probe.Length==img.Length,"source lease closed");
            Check(Hash(file)==digest,"source bytes unchanged");
            using(var process=Process.GetCurrentProcess())Console.WriteLine("Process peak working set (whole harness including fixtures): {0:N0} bytes",process.PeakWorkingSet64);
            Console.WriteLine("PASS ExtraPhotoPngAllocationTests: "+checks+" checks");return 0;
        }catch(Exception error){Console.Error.WriteLine(error);return 1;}
    }
}
