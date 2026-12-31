using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using UsbRecovery;

// Synthetic-only typed and actual catalogue-builder fixture; no real media.
internal static class CatalogMetadataAdapterTests
{
    static int checks;
    static string work;
    static readonly CancellationToken None = CancellationToken.None;
    static readonly string Source = new string('a',64), Settings = new string('b',64), Evidence = new string('c',64);
    static readonly JavaScriptSerializer Oracle = new JavaScriptSerializer { MaxJsonLength=16*1024*1024 };
    static void Check(bool success,string label)
    { checks++;if (!success) throw new Exception(label); }
    static void Reject<T>(Action action,string label) where T:Exception
    { try { action(); } catch(T) { checks++;return; } throw new Exception("Expected "+typeof(T).Name+": "+label); }
    static string Dir(string name)
    { string path=Path.Combine(work,name);Directory.CreateDirectory(path);return path; }
    static string Hash(byte[] bytes)
    { using(var sha=SHA256.Create())return BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-","").ToLowerInvariant(); }
    static string Json(RecoveredItem row) { return Oracle.Serialize(row); }
    static FileExtent Range(long offset,long length) { return new FileExtent{Offset=offset,Length=length}; }
    static RecoveredItem Row(int i)
    {
        string id=i.ToString("D5",CultureInfo.InvariantCulture),candidate="files.1/row-"+id+".bin",copy="filesystem/files/дубль-"+id+".bin";
        var row=new RecoveredItem {
            Name="e\u0301-Ё-𐐷-"+id,Path=candidate,Extension=".bin",Category="Прочее",
            Method=i%2==0?null:"",Status="candidate",Sha256=new string(i%2==0?'A':'b',64),
            Note="literal \"quote\"\n\\\0",Quality="partial",QualityLabel="не доказано",IntegrityDetail="\u2028\u2029",
            OriginalPath="/C:/..//том/имя\\x",OriginalPathStatus="verified_parent_chain",OriginalPathEvidence="fixture",
            SourceCandidatePath=copy,SourceVolumeOffset=i%2==0?(long?)null:0,
            OriginalLocations=new List<OriginalLocation>{
                new OriginalLocation{Path="/a/b/c",Status="apfs_snapshot_path",Evidence="metadata only",CandidatePath=copy,FileSystem="APFS",
                    VolumeId="volume-0",SnapshotId="",CheckpointId=null,VolumeOffset=0,Components=new List<string>{"a","b\\c","e\u0301"}},
                new OriginalLocation{Path="C:\\..\\untrusted",Status="unknown",Evidence=null,CandidatePath=candidate,FileSystem=null,VolumeOffset=null,Components=null}
            },
            SourceOffset=i%3==0?(long?)null:0,UnreadBytes=i%3==1?0L:i%3==2?7L:(long?)null,
            SourceRanges=new List<FileExtent>{Range(2000,27),Range(10,73)},
            SourceRangeAlternatives=new List<List<FileExtent>>{new List<FileExtent>{Range(4000,100)}},
            SourceMapGroups=new List<SourceMapGroup>{
                new SourceMapGroup{SourceCandidatePath=copy,SourceSha256=Source,VerificationStatus="verified_extent",Note="",SourceBytes=5000,SourceScopeVerified=true,MappingComplete=true,
                    Maps=new List<List<FileExtent>>{new List<FileExtent>{Range(2000,27),Range(10,73)},new List<FileExtent>{Range(4000,100)}}},
                new SourceMapGroup{SourceCandidatePath=candidate,SourceSha256=null,VerificationStatus=null,Note=null,SourceBytes=i%2==0?(long?)null:0,
                    SourceScopeVerified=false,MappingComplete=false,Maps=new List<List<FileExtent>>{new List<FileExtent>{Range(Int64.MaxValue-5,5)}}}
            },
            Bytes=100,Copies=new List<string>{copy}
        };
        return row;
    }
    static void BindingAndRoundtrip()
    {
        var bytes=Encoding.ASCII.GetBytes("USBRecovery/CatalogMetadataAdapter/v1\0").Concat(Enumerable.Repeat((byte)0xaa,32)).Concat(Enumerable.Repeat((byte)0xbb,32)).Concat(Enumerable.Repeat((byte)0xcc,32)).ToArray();
        string bound=CatalogMetadataAdapter.ComputeBinding(Source,Settings,Evidence);
        Check(bound==Hash(bytes),"fully specified binding bytes");
        Check(bound==CatalogMetadataAdapter.ComputeBinding(Source.ToUpperInvariant(),Settings.ToUpperInvariant(),Evidence),"hex case only canonicalization");
        Check(bound!=CatalogMetadataAdapter.ComputeBinding(Evidence,Settings,Source),"domain ordered digests");
        Reject<ArgumentException>(()=>CatalogMetadataAdapter.ComputeBinding(Source,Settings,null),"no implicit manifest identity");
        Reject<ArgumentException>(()=>CatalogMetadataAdapter.ComputeBinding(Source,"?",Evidence),"strict hash");
        var expected=Enumerable.Range(0,321).Select(Row).ToArray();
        string path=Dir("roundtrip");
        CatalogMetadataAdapter.WriteNew(path,Source,Settings,Evidence,expected,None);
        Check(!Directory.EnumerateFiles(path,"*.partial").Any(),"published without scratch");
        Reject<IOException>(()=>CatalogMetadataAdapter.WriteNew(path,Source,Settings,Evidence,expected,None),"immutable overwrite rejected");
        foreach(var wrong in new [] {new[] {Evidence,Settings,Evidence},new[] {Source,Source,Evidence},new[] {Source,Settings,Settings}})
            Reject<InvalidDataException>(()=>CatalogMetadataAdapter.Open(path,wrong[0],wrong[1],wrong[2],None),"changed binding");
        using (var adapter=CatalogMetadataAdapter.Open(path,Source,Settings,Evidence,None))
        {
            Check(adapter.Count==expected.Length,"typed count");
            for (int start=0;start<expected.Length;start+=31)
            {
                var page=adapter.ReadPage(start,Math.Min(31,expected.Length-start),None);
                for (int j=0;j<page.Length;j++)
                {
                    Check(Json(page[j])==Json(expected[start+j]),"production JSON field oracle "+(start+j));
                    Check(CatalogMetadataAdapter.Encode(page[j]).SequenceEqual(CatalogMetadataAdapter.Encode(expected[start+j])),"canonical row bytes "+(start+j));
                }
            }
            var first=adapter.ReadPage(0,1,None)[0];
            first.OriginalLocations[0].Components[0]="changed";
            first.SourceMapGroups[0].Maps[0][0].Length=1;
            first.Copies.Clear();
            Check(Json(adapter.ReadPage(0,1,None)[0])==Json(expected[0]),"independent typed page snapshots");
            Check(adapter.ReadPage(adapter.Count,0,None).Length==0,"empty page");
            Reject<ArgumentOutOfRangeException>(()=>adapter.ReadPage(0,101,None),"page bound");
            using(var cancel=new CancellationTokenSource()){cancel.Cancel();Reject<OperationCanceledException>(()=>adapter.ReadPage(0,1,cancel.Token),"cancel before read");}
        }
        Check(Json(CatalogMetadataAdapter.Decode(CatalogMetadataAdapter.Encode(new RecoveredItem{Name="zero",Path="files.1/zero",Sha256=Source,Bytes=0,UnreadBytes=0})))==
              Json(new RecoveredItem{Name="zero",Path="files.1/zero",Sha256=Source,Bytes=0,UnreadBytes=0}),"zero bytes preserved");
    }
    static void InvalidRows()
    {
        foreach(string bad in new [] {"/a","\\\\server\\x","C:\\x","foo/../x","foo/./x","foo//x","foo/bar:ads","foo/NUL.txt","foo/COM¹.txt","foo/a. ","foo/a.","foo/a\0b","foo/a?b"})
        {
            var row=Row(1);row.Path=bad;
            Reject<InvalidDataException>(()=>CatalogMetadataAdapter.Encode(row),"invalid archive path "+bad);
        }
        var invalid=new Action<RecoveredItem>[] {
            x=>x.Name="",x=>x.Sha256=new string('x',64),x=>x.Bytes=-1,x=>x.UnreadBytes=101,x=>x.SourceOffset=-1,
            x=>x.SourceVolumeOffset=-1,x=>x.Copies=null,x=>x.Copies.Add(null),x=>x.OriginalLocations.Add(null),
            x=>x.SourceMapGroups[0].SourceSha256=null,x=>x.SourceMapGroups[0].SourceBytes=0,x=>x.SourceCandidatePath="other/unknown",
            x=>x.OriginalLocations[0].CandidatePath="ghost/file",x=>x.SourceMapGroups[0].SourceCandidatePath="ghost/file",
            x=>x.SourceRanges.Add(Range(-1,1)),x=>x.SourceRanges.Add(Range(Int64.MaxValue,2)),
            x=>x.SourceRanges.Add(Range(1,0)),x=>x.SourceRanges.Add(null),
            x=>x.SourceMapGroups[0].Maps[0][0].Length=26,x=>x.SourceMapGroups[0].Maps[0][0].Offset=10,
            x=>x.SourceMapGroups[0].Maps[0][0].Offset=4990,x=>x.SourceMapGroups[0].Maps.Clear(),
            x=>x.SourceMapGroupsOmitted=-1,x=>x.SourceMapGroupsLimited=true,x=>x.Note="\ud800",
            x=>x.Note=new string('Ж',32769),x=>x.SourceRanges=Enumerable.Repeat(Range(0,1),70000).ToList(),
            x=>x.Copies=Enumerable.Repeat(x.Path,100001).ToList()
        };
        for(int i=0;i<invalid.Length;i++)
        {
            var row=Row(1);invalid[i](row);
            Reject<InvalidDataException>(()=>CatalogMetadataAdapter.Encode(row),"malformed typed input "+i);
        }
        var limit=Row(5);limit.Note=new string('Ж',32768);
        Check(CatalogMetadataAdapter.Decode(CatalogMetadataAdapter.Encode(limit)).Note==limit.Note,"64KiB UTF8 text limit inclusive");
        byte[] valid=CatalogMetadataAdapter.Encode(Row(8));
        for(int n=0;n<valid.Length;n++)
        {
            // Every truncated prefix fails; strict reader can't allocate from
            // an unchecked count nor return a partially constructed record.
            byte[] prefix=valid.Take(n).ToArray();
            Reject<InvalidDataException>(()=>CatalogMetadataAdapter.Decode(prefix),"truncated prefix "+n);
        }
        byte[] copy=(byte[])valid.Clone();copy[8]=2;
        Reject<InvalidDataException>(()=>CatalogMetadataAdapter.Decode(copy),"unknown version");
        Reject<InvalidDataException>(()=>CatalogMetadataAdapter.Decode(valid.Concat(new byte[]{1}).ToArray()),"trailing bytes");
        copy=(byte[])valid.Clone();copy[16]=0xff;
        Reject<InvalidDataException>(()=>CatalogMetadataAdapter.Decode(copy),"invalid UTF8");
        copy=(byte[])valid.Clone();copy[12]=0xff;copy[13]=0xff;copy[14]=0xff;copy[15]=0x7f;
        Reject<InvalidDataException>(()=>CatalogMetadataAdapter.Decode(copy),"length overflow before allocation");
        string path=Dir("wrong-schema");
        CatalogRowStore.WriteNew(path,CatalogMetadataAdapter.ComputeBinding(Source,Settings,Evidence),new[]{valid,copy},None);
        using(var adapter=CatalogMetadataAdapter.Open(path,Source,Settings,Evidence,None))
        {
            Check(adapter.ReadPage(0,1,None).Length==1,"valid first page unchanged");
            Reject<InvalidDataException>(()=>adapter.ReadPage(0,2,None),"valid container hashes cannot authenticate malformed typed payload");
        }
        string failed=Dir("failed-write");
        Reject<InvalidDataException>(()=>CatalogMetadataAdapter.WriteNew(failed,Source,Settings,Evidence,new[]{Row(0),null},None),"bad second row no publish");
        Check(!Directory.EnumerateFileSystemEntries(failed).Any(),"failure no final or scratch");
        string cancelled=Dir("cancelled");
        using(var token=new CancellationTokenSource())
        {
            Reject<OperationCanceledException>(()=>CatalogMetadataAdapter.WriteNew(cancelled,Source,Settings,Evidence,CancelRows(token),token.Token),"mid-enumeration cancellation");
        }
        Check(!Directory.EnumerateFileSystemEntries(cancelled).Any(),"cancel no final or scratch");
    }
    static IEnumerable<RecoveredItem> CancelRows(CancellationTokenSource token)
    { yield return Row(0);token.Cancel();yield return Row(1); }

    static void ActualCatalog()
    {
        // Construct a small ext4 metadata report and matching bytes entirely
        // inside our synthetic fixture. Run the existing production builder.
        string root=Dir("production-fixture"),relative="ext4/files/volume_0_inode_13.bin";
        Directory.CreateDirectory(Path.Combine(root,"ext4","files"));
        Directory.CreateDirectory(Path.Combine(root,"files.1"));
        byte[] payload=Encoding.UTF8.GetBytes("own synthetic ext4 payload");
        var image=new byte[4096];Buffer.BlockCopy(payload,0,image,512,payload.Length);
        string source=Hash(image),payloadHash=Hash(payload);
        File.WriteAllBytes(Path.Combine(root,relative),payload);
        File.WriteAllBytes(Path.Combine(root,"files.1","duplicate.bin"),payload);
        File.WriteAllText(Path.Combine(root,"files.1","unknown.txt"),"independent synthetic file");
        RecoveryCore.SaveJson(Path.Combine(root,"ext4","report.json"),new Ext4Recovery.Report {
            Status="complete",SourceUnchanged=true,InputBytes=image.Length,SourceSha256=source,
            RecoveredFiles=1,OutputBytes=payload.Length,Candidates=1,
            Volumes={new Ext4Recovery.VolumeReport{Offset=0,Bytes=4096,BlockBytes=1024,InodeBytes=256,Status="complete",MetadataChecksums=true}},
            Entries={new Ext4Recovery.Entry {
                VolumeOffset=0,InodeOffset=1024,Inode=13,Generation=3,DeletionTime=1700000000,DeclaredSize=payload.Length,RecoveredBytes=payload.Length,
                Status="deleted_inode_candidate",Output="files/volume_0_inode_13.bin",Sha256=payloadHash,
                Mapping="extent_tree",MappingIntegrity="inode_and_extent_nodes_crc32c",AllocationStatus="currently_free",InodeChecksumVerified=true,
                Extents={new Ext4Recovery.Extent{ImageOffset=512,LogicalOffset=0,Length=payload.Length}}
            }}
        });
        RecoveryCore.SaveJson(Path.Combine(root,RecoverySession.FileName),new{SourceBytes=image.Length,SourceSha256=source});
        var result=RecoveryCatalog.Build(root,None,null);
        Check(result.Candidates==3 && result.Items.Count==2,"actual builder deduplicates");
        var mapped=result.Items.Single(x=>x.Sha256==payloadHash);
        Check(mapped.SourceCandidatePath==relative && mapped.Copies.Count==1 && mapped.SourceMapGroups.Count==1,"actual source provenance emitted");
        Check(!mapped.SourceMapGroups[0].SourceScopeVerified && mapped.SourceMapGroups[0].MappingComplete,"actual complete mapping with unverified source scope stays uncertain");
        string metadata=Dir("production-store");
        CatalogMetadataAdapter.WriteNew(metadata,source,Settings,Evidence,result.Items,None);
        using(var adapter=CatalogMetadataAdapter.Open(metadata,source,Settings,Evidence,None))
        {
            var rows=adapter.ReadPage(0,2,None);
            for(int i=0;i<rows.Length;i++) Check(Json(rows[i])==Json(result.Items[i]),"actual builder row field parity "+i);
        }
        Check(Hash(File.ReadAllBytes(Path.Combine(root,relative)))==payloadHash,"fixture recovered bytes unchanged");
    }

    public static int Main(string[] args)
    {
        try {
            work=Path.Combine(Path.GetFullPath(args[0]),".build","wave11-metadata-adapter-tests",Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(work);
            BindingAndRoundtrip();InvalidRows();ActualCatalog();
            Console.WriteLine("PASS CatalogMetadataAdapterTests: "+checks+" checks; synthetic only; "+work);return 0;
        } catch(Exception error) { Console.Error.WriteLine(error);return 1; }
    }
}
