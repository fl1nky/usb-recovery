// Independent Wave 10 bounded catalogue store holdout. Synthetic metadata only.
// The fixture generator and corruption/cancellation plan are frozen before
// examining the implementation. No source path below points to real user data.
using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using UsbRecovery;
public static class CatalogDiskStoreHoldoutTests
{
    const int RowCount=237;
    const int CancelAfter=47;
    const int CorruptRow=113;
    const string Marker="W10-RECORD-WITNESS-9c174a2";
    const string FrozenPlan="rows=237|page=17,100,99|cancel-after=47|corrupt-row=113|truncate=last-byte,half|oversize=2MiB+19|identity-mismatch|all-fields-nullable-origin|no-normalization";
    static int checks;
    static string Hash(byte[] bytes){using(var sha=SHA256.Create())return BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-","").ToLowerInvariant();}
    static void Check(bool yes,string message){checks++;if(!yes)throw new Exception(message);}
    static RecoveredItem NewRow(int i)
    {
        string[] labels={"Ёлка","елка","å","a\u030a","IŞIK","ışık","A","a","Z","文件","Фото", "𐐷"};
        var row=new RecoveredItem{
            Name=labels[i%labels.Length]+" "+(i%31).ToString("D2",CultureInfo.InvariantCulture),
            Path="synthetic/row-"+i.ToString("D4",CultureInfo.InvariantCulture)+".bin",
            Extension=i%5==0?".jpg":".bin",Category=i%5==0?"Фотографии":"Другое",
            Method=i%4==0?null:"synthetic-content",
            Status=i%9==0?"mapping_unknown":"candidate",
            Sha256=Hash(Encoding.UTF8.GetBytes("payload-"+(i%19).ToString(CultureInfo.InvariantCulture))),
            Note=i==CorruptRow?Marker:(i%4==0?null:i%4==1?"":"строка\n\"test\"\\"),
            Quality=i%7==0?"mapping_unknown":i%7==1?"partial":"unverified",
            QualityLabel=i%2==0?null:"не подтверждено",
            IntegrityDetail=i%3==0?"границы не установлены":"",
            Bytes=(i%59)*257L+19,
            SourceOffset=i%7==0?(long?)null:17+i*8192L,
            UnreadBytes=i%7==0?(long?)null:i%7==1?0L:2L
        };
        if(i==2){row.Path="synthetic/Case.bin";row.Name="Case";}
        if(i==3){row.Path="synthetic/case.bin";row.Name="Case";}
        if(i%11==0)row.Copies.Add("synthetic/copy-"+i.ToString(CultureInfo.InvariantCulture)+".bin");
        if(i%13==0){
            row.OriginalPath="/Документы/разный%путь/"+row.Name+".bin";
            row.OriginalPathStatus="verified_parent_chain";
            row.OriginalPathEvidence="synthetic record";
            row.SourceCandidatePath=row.Path;row.SourceVolumeOffset=8192;
            row.OriginalLocations.Add(new OriginalLocation{Path=row.OriginalPath,Status="verified_parent_chain",Evidence="synthetic",CandidatePath=row.Path,
                FileSystem="APFS",VolumeId="test-v",SnapshotId="test-s",CheckpointId="test-c",VolumeOffset=8192,
                Components=new List<string>{"Документы","разный%путь",row.Name+".bin"}});
        }
        if(i%7!=0){
            row.SourceRanges.Add(new FileExtent{Offset=17+i*8192L,Length=row.Bytes});
        }
        if(i%17==0)row.SourceMapGroups.Add(new SourceMapGroup{
            SourceCandidatePath=row.Path,SourceSha256=Hash(Encoding.UTF8.GetBytes("known-source-id")),SourceBytes=100000000,
            VerificationStatus="synthetic_mapping",Note="not original ownership",
            SourceScopeVerified=i%7!=0,MappingComplete=i%7!=0,
            Maps=new List<List<FileExtent>>{new List<FileExtent>{new FileExtent{Offset=17+i*8192L,Length=row.Bytes}}}
        });
        if(i%29==0){
            row.SourceMapGroupsLimited=true;row.SourceMapGroupsOmitted=3;
            row.UnreadBytes=null;row.SourceOffset=null;
            row.SourceRangeAlternatives.Add(new List<FileExtent>{new FileExtent{Offset=991+i*8192L,Length=row.Bytes}});
        }
        return row;
    }
    static List<RecoveredItem> Fixture(){return Enumerable.Range(0,RowCount).Select(NewRow).ToList();}
    // Exact type-delimited oracle independent of whatever storage encoder is used.
    // Sorted public fields make it stable across CLR reflection order.
    static void Canonical(StringBuilder outText,object value)
    {
        if(value==null){outText.Append("N;");return;}
        string text=value as string;
        if(text!=null){outText.Append("S").Append(text.Length.ToString(CultureInfo.InvariantCulture)).Append(':').Append(text).Append(';');return;}
        if(value is int||value is long||value is bool){outText.Append("V").Append(Convert.ToString(value,CultureInfo.InvariantCulture)).Append(';');return;}
        var list=value as IList;
        if(list!=null){outText.Append("L").Append(list.Count.ToString(CultureInfo.InvariantCulture)).Append('[');foreach(object element in list)Canonical(outText,element);outText.Append(']');return;}
        outText.Append("O{");
        foreach(var field in value.GetType().GetFields(BindingFlags.Public|BindingFlags.Instance).OrderBy(f=>f.Name,StringComparer.Ordinal)){
            // New public fields are deliberately included in the future only
            // after re-freezing the fixture. The store is expected to retain
            // every field in the current RecoveredItem contract when claimed.
            Canonical(outText,field.Name);Canonical(outText,field.GetValue(value));
        }
        outText.Append('}');
    }
    static string Digest(object rows){var sb=new StringBuilder();Canonical(sb,rows);return Hash(Encoding.UTF8.GetBytes(sb.ToString()));}

    const string ExpectedFixture="758a0f84eb59feb93ae6a9d037c22229d51c6916a916a91fef7d41c1330ed1ef";
    const string ExpectedPlan="9299a478375a0a5b47cf8b1b2f299d3131849e0356642433c47faed32d3b51f9";
    const string StoreFile="catalog-rows.v1";
    const int HeaderSize=160, EntrySize=48, MaxRow=1024*1024;
    static readonly string Binding=Hash(Encoding.ASCII.GetBytes("wave10-independent-opaque-binding/23"));
    static readonly string ForeignBinding=Hash(Encoding.ASCII.GetBytes("unrelated-fixture/24"));
    static string root;
    static string MakeDir(string name){string path=Path.Combine(root,name);Directory.CreateDirectory(path);return path;}
    static string At(string directory){return Path.Combine(directory,StoreFile);}
    static byte[][] Encoded(List<RecoveredItem> rows)
    {
        var json=new System.Web.Script.Serialization.JavaScriptSerializer();
        return rows.Select(row=>Encoding.UTF8.GetBytes(json.Serialize(row))).ToArray();
    }
    static bool IsRejection(Exception e){return e is IOException||e is InvalidDataException||e is ArgumentException||e is ObjectDisposedException||e is UnauthorizedAccessException;}
    static void Reject(Action action,string desc)
    {
        bool rejected=false;try{action();}catch(Exception e){if(!IsRejection(e))throw;rejected=true;}
        Check(rejected,desc);
    }
    static void Cancelled(Action action,string desc)
    {
        bool rejected=false;try{action();}catch(OperationCanceledException){rejected=true;}
        Check(rejected,desc);
    }
    static IEnumerable<byte[]> ObservedRows(byte[][] rowBytes,string directory,CancellationTokenSource stop,bool cancel,bool fail)
    {
        for(int i=0;i<rowBytes.Length;i++){
            Check(!File.Exists(At(directory)),"no destination published while enumeration is incomplete");
            if(i==CancelAfter){
                if(cancel)stop.Cancel();
                if(fail)throw new IOException("synthetic enumerator failure");
            }
            yield return rowBytes[i];
        }
    }
    static void EnsureClean(string directory,string sentinel)
    {
        Check(Directory.GetFiles(directory).Select(Path.GetFileName).OrderBy(n=>n,StringComparer.Ordinal).SequenceEqual(new[]{sentinel},StringComparer.Ordinal),
            "failed creation did not publish or leave temporary files; unrelated sentinel preserved");
    }
    static void Match(byte[][] page,byte[][] expected,int at,int n)
    {
        Check(page!=null&&page.Length==n,"page length exactly requested");
        for(int i=0;i<n;i++)Check(page[i].SequenceEqual(expected[at+i]),"row byte equality at "+(at+i));
    }
    static void GoodStore(byte[][] bytes,List<RecoveredItem> rows,out string folder)
    {
        string dir=MakeDir("good");folder=dir;
        string p=At(dir);
        using(var stop=new CancellationTokenSource())
            CatalogRowStore.WriteNew(dir,Binding,ObservedRows(bytes,dir,stop,false,false),stop.Token);
        byte[] file=File.ReadAllBytes(p);string goodHash=Hash(file);
        using(var store=CatalogRowStore.Open(dir,Binding.ToUpperInvariant(),CancellationToken.None)){
            Check(store.Count==RowCount,"count");
            for(int at=0;at<RowCount;at+=17)Match(store.ReadPage(at,Math.Min(17,RowCount-at),CancellationToken.None),bytes,at,Math.Min(17,RowCount-at));
            Match(store.ReadPage(1,100,CancellationToken.None),bytes,1,100);
            Match(store.ReadPage(100,99,CancellationToken.None),bytes,100,99);
            Check(store.ReadPage(RowCount,0,CancellationToken.None).Length==0,"empty final page");
            // Mutating a returned page must not change immutable storage.
            byte[][] detached=store.ReadPage(CorruptRow,1,CancellationToken.None);detached[0][0]^=0x40;
            Match(store.ReadPage(CorruptRow,1,CancellationToken.None),bytes,CorruptRow,1);
            Reject(()=>store.ReadPage(-1,1,CancellationToken.None),"negative start rejected");
            Reject(()=>store.ReadPage(0,-1,CancellationToken.None),"negative count rejected");
            Reject(()=>store.ReadPage(0,101,CancellationToken.None),"oversized page count rejected");
            Reject(()=>store.ReadPage(RowCount-1,2,CancellationToken.None),"page beyond end rejected");
            Reject(()=>store.ReadPage(Int32.MaxValue,1,CancellationToken.None),"overflowing start rejected");
            using(var stop=new CancellationTokenSource()){
                stop.Cancel();Cancelled(()=>store.ReadPage(0,1,stop.Token),"pre-cancelled read never returns page");
            }
            var json=new System.Web.Script.Serialization.JavaScriptSerializer();
            var roundtrip=new List<RecoveredItem>();
            for(int at=0;at<RowCount;at+=100)foreach(byte[] payload in store.ReadPage(at,Math.Min(100,RowCount-at),CancellationToken.None))
                roundtrip.Add(json.Deserialize<RecoveredItem>(Encoding.UTF8.GetString(payload)));
            Check(Digest(roundtrip)==Digest(rows),"all nested metadata and nullability preserved by opaque bytes");
            Check(roundtrip[0].UnreadBytes==null&&!roundtrip[0].SourceOffset.HasValue&&roundtrip[0].SourceMapGroupsLimited&&
                roundtrip[0].SourceMapGroups.Count==1&&!roundtrip[0].SourceMapGroups[0].SourceScopeVerified&&
                !roundtrip[0].SourceMapGroups[0].MappingComplete,"unknown provenance not promoted");
            Check(roundtrip[1].UnreadBytes==0&&roundtrip[2].Path=="synthetic/Case.bin"&&roundtrip[3].Path=="synthetic/case.bin","known zero and case-sensitive path identities retained");
        }
        Reject(()=>{using(var ignored=CatalogRowStore.Open(dir,ForeignBinding,CancellationToken.None)){}},
            "mismatched externally supplied binding rejected");
        Reject(()=>{using(var ignored=CatalogRowStore.Open(dir,"xyz",CancellationToken.None)){}},
            "malformed expected binding rejected");
        using(var stop=new CancellationTokenSource()){
            stop.Cancel();Cancelled(()=>{using(var ignored=CatalogRowStore.Open(dir,Binding,stop.Token)){}},
                "cancelled open rejects");
        }
        Reject(()=>CatalogRowStore.WriteNew(dir,ForeignBinding,new[]{new byte[]{0x77}},CancellationToken.None),"existing store not overwritten");
        Check(Hash(File.ReadAllBytes(p))==goodHash,"failed replacement did not modify good store");
    }
    static void WriteFailureCases(byte[][] bytes)
    {
        using(var stop=new CancellationTokenSource()){
            string d=MakeDir("cancel-mid");File.WriteAllText(Path.Combine(d,"keep.txt"),"unrelated");
            Cancelled(()=>CatalogRowStore.WriteNew(d,Binding,ObservedRows(bytes,d,stop,true,false),stop.Token),"cancel mid-stream propagates");
            EnsureClean(d,"keep.txt");
        }
        using(var stop=new CancellationTokenSource()){
            string d=MakeDir("cancel-pre");File.WriteAllText(Path.Combine(d,"keep.txt"),"unrelated");stop.Cancel();
            Cancelled(()=>CatalogRowStore.WriteNew(d,Binding,bytes,stop.Token),"cancel before build");
            EnsureClean(d,"keep.txt");
        }
        using(var stop=new CancellationTokenSource()){
            string d=MakeDir("enum-fail");File.WriteAllText(Path.Combine(d,"keep.txt"),"unrelated");
            Reject(()=>CatalogRowStore.WriteNew(d,Binding,ObservedRows(bytes,d,stop,false,true),stop.Token),"source enumeration exception propagates");
            EnsureClean(d,"keep.txt");
        }
        var invalid=new[]{new byte[][]{new byte[]{1},new byte[2*MaxRow+19]},new byte[][]{new byte[]{1},new byte[0]},new byte[][]{new byte[]{1},null}};
        int n=0;foreach(var rows in invalid){
            string d=MakeDir("bad-row-"+(++n));File.WriteAllText(Path.Combine(d,"keep.txt"),"unrelated");
            Reject(()=>CatalogRowStore.WriteNew(d,Binding,rows,CancellationToken.None),"invalid row rejected");
            EnsureClean(d,"keep.txt");
        }
        string empty=MakeDir("empty");CatalogRowStore.WriteNew(empty,Binding,new byte[0][],CancellationToken.None);
        using(var store=CatalogRowStore.Open(empty,Binding,CancellationToken.None))
            Check(store.Count==0&&store.ReadPage(0,0,CancellationToken.None).Length==0,"valid empty store");
    }
    static byte[] SHA(byte[] bytes,int start,int length)
    {using(var sha=SHA256.Create())return sha.ComputeHash(bytes,start,length);}
    static void Int32At(byte[] b,int at,int value)
    {for(int k=0;k<4;k++)b[at+k]=(byte)((uint)value>>(8*k));}
    static void Int64At(byte[] b,int at,long value)
    {for(int k=0;k<8;k++)b[at+k]=(byte)((ulong)value>>(8*k));}
    static int ReadI32(byte[] b,int at){int x=0;for(int k=0;k<4;k++)x|=b[at+k]<<(8*k);return x;}
    static long ReadI64(byte[] b,int at){long x=0;for(int k=0;k<8;k++)x|=(long)b[at+k]<<(8*k);return x;}
    static void HeaderHash(byte[] b){Buffer.BlockCopy(SHA(b,0,120),0,b,120,32);}
    static void RehashIndex(byte[] b,int index){Buffer.BlockCopy(SHA(b,index,b.Length-index),0,b,88,32);HeaderHash(b);}
    static void BadCopy(string label,byte[] before,Action<byte[]> edit,bool trim=false,int trimTo=0)
    {
        byte[] corrupt=(byte[])before.Clone();edit(corrupt);
        if(trim)Array.Resize(ref corrupt,trimTo);
        string d=MakeDir(label);File.WriteAllBytes(At(d),corrupt);
        string hash=Hash(corrupt);
        Reject(()=>{using(var forbidden=CatalogRowStore.Open(d,Binding,CancellationToken.None)){}},
            "structural corrupt/truncated store rejected: "+label);
        Check(Hash(File.ReadAllBytes(At(d)))==hash,"rejected store not altered");
    }
    static void StructuralFailures(string good,byte[][] expected)
    {
        byte[] source=File.ReadAllBytes(At(good));int index=checked((int)ReadI64(source,32));
        Check(Encoding.ASCII.GetString(source,0,8)=="URCATROW"&&ReadI32(source,8)==1&&ReadI64(source,16)==RowCount,"declared on-disk layout");
        Check(index>=HeaderSize&&source.Length-index==RowCount*EntrySize,"declared contiguous index");
        BadCopy("trunc-last",source,b=>{},true,source.Length-1);
        BadCopy("trunc-half",source,b=>{},true,source.Length/2);
        BadCopy("header-checksum",source,b=>b[18]^=0x40);
        BadCopy("reserved-header",source,b=>b[158]^=1); // reserved field excluded from digest
        BadCopy("index-checksum",source,b=>b[index+7*EntrySize+20]^=0x80);
        // Recompute declared hashes independently so structural checks cannot be
        // accidentally replaced by just a checksum comparison.
        BadCopy("row-noncontiguous",source,b=>{int e=index+19*EntrySize;Int64At(b,e,ReadI64(b,e)+1);RehashIndex(b,index);});
        BadCopy("row-zero-length",source,b=>{Int32At(b,index+81*EntrySize+8,0);RehashIndex(b,index);});
        BadCopy("row-oversize",source,b=>{Int32At(b,index+12*EntrySize+8,MaxRow+1);RehashIndex(b,index);});
        BadCopy("reserved-index",source,b=>{Int32At(b,index+131*EntrySize+12,1);RehashIndex(b,index);});
        BadCopy("enormous-count",source,b=>{Int64At(b,16,Int64.MaxValue);HeaderHash(b);});
        BadCopy("inconsistent-length",source,b=>{Int64At(b,40,b.Length-1);HeaderHash(b);});
        // Opaque payload corruption is detected before returning the affected
        // page. Valid unrelated pages remain readable; open deliberately does
        // not claim to validate all content.
        byte[] damaged=(byte[])source.Clone();int entry=index+CorruptRow*EntrySize;
        int pos=checked((int)ReadI64(damaged,entry)),len=ReadI32(damaged,entry+8);
        Check(len==expected[CorruptRow].Length&&damaged.Skip(pos).Take(len).SequenceEqual(expected[CorruptRow]),"independent target row placement");
        damaged[pos+len/2]^=0x27;
        string folder=MakeDir("payload-bad");File.WriteAllBytes(At(folder),damaged);
        using(var store=CatalogRowStore.Open(folder,Binding,CancellationToken.None)){
            Match(store.ReadPage(0,3,CancellationToken.None),expected,0,3);
            Reject(()=>store.ReadPage(CorruptRow-1,3,CancellationToken.None),"no partial return on corrupt middle row");
            Match(store.ReadPage(CorruptRow+1,1,CancellationToken.None),expected,CorruptRow+1,1);
        }
        Check(Hash(File.ReadAllBytes(At(folder)))==Hash(damaged),"failed page preserves store bytes");
    }
    static IEnumerable<byte[]> LargeRows(byte[] reused)
    {
        for(int n=0;n<17;n++){reused[0]=(byte)n;reused[MaxRow-1]=(byte)(n^0xaa);yield return reused;}
    }
    static void PageByteBudget()
    {
        string d=MakeDir("large");byte[] reused=new byte[MaxRow];
        CatalogRowStore.WriteNew(d,Binding,LargeRows(reused),CancellationToken.None);
        using(var store=CatalogRowStore.Open(d,Binding,CancellationToken.None)){
            Check(store.Count==17,"17 capped rows created");
            var sixteen=store.ReadPage(0,16,CancellationToken.None);
            Check(sixteen.Length==16&&sixteen.All(x=>x.Length==MaxRow),"exact 16MiB page accepted");
            for(int i=0;i<16;i++)Check(sixteen[i][0]==i&&sixteen[i][MaxRow-1]==(byte)(i^0xaa)&&sixteen[i].Skip(1).Take(MaxRow-2).All(x=>x==0),
                "streaming reused buffer stored at each enumeration step");
            Reject(()=>store.ReadPage(0,17,CancellationToken.None),"17MiB aggregate page rejected");
            var last=store.ReadPage(16,1,CancellationToken.None);
            Check(last.Length==1&&last[0][0]==16&&last[0][MaxRow-1]==(byte)(16^0xaa),"last row remains readable");
        }
    }
    static void VerifyAll(List<RecoveredItem> rows)
    {
        Check(Digest(rows)==ExpectedFixture&&Hash(Encoding.UTF8.GetBytes(FrozenPlan))==ExpectedPlan,"pre-implementation fixture unchanged");
        string project=Directory.GetCurrentDirectory();
        root=Path.Combine(project,".build","w10-disk-holdout-"+Guid.NewGuid().ToString("N").Substring(0,8));
        Directory.CreateDirectory(root);
        byte[][] expected=Encoded(rows);string fixtureBefore=Digest(rows);
        string inputBytesHash=Hash(expected.SelectMany(b=>b).ToArray());
        string folder;GoodStore(expected,rows,out folder);
        WriteFailureCases(expected);StructuralFailures(folder,expected);PageByteBudget();
        Check(Digest(rows)==fixtureBefore&&Hash(expected.SelectMany(b=>b).ToArray())==inputBytesHash,"source metadata and input buffers unchanged");
        Console.WriteLine("PASS "+checks+" checks; independent opaque metadata/atomic failures/provenance/corruption/page budget; synthetic worktree only");
    }
    public static int Main(string[] args)
    {
        try{
            var expected=Fixture();
            Console.WriteLine("fixture "+Digest(expected));
            Console.WriteLine("plan "+Hash(Encoding.UTF8.GetBytes(FrozenPlan)));
            Console.WriteLine("witness "+Digest(expected[CorruptRow]));
            if(args.Contains("--freeze"))return 0;
            VerifyAll(expected);return 0;
        }catch(Exception e){Console.Error.WriteLine(e);return 1;}
    }
}
