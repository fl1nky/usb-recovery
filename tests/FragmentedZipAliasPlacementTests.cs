using System;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Web.Script.Serialization;
using UsbRecovery;

// Source fixture: two stored records independently encoded by Python zipfile
// (DOS time 2025-01-01), outer.bin includes the first 48 bytes of inner.txt's
// local record. Only source image bytes, not this oracle, reach Recover().
public static class FragmentedZipAliasPlacementTests
{
    const string ExpectedSha = "61271eb4050a745155838c974a7f9001fa7bb698bfdb2db8590ebe424ded5135";
    const string Original = "UEsDBBQAAAAAAAAAIVr3tgyzQgAAAEIAAAAJAAUAb3V0ZXIuYmlu/soBAEFwcmVjZWRpbmctZGF0YS14eXpQSwMEFAAAAAAAAAAhWgtHPk5WAAAAVgAAAAkAAABpbm5lci50eHRpbm5lci1ieXRQSwMEFAAAAAAAAAAhWgtHPk5WAAAAVgAAAAkAAABpbm5lci50eHRpbm5lci1ieXRlLWV4YWN0IHBheWxvYWQ6IEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl9gYWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXp7fFBLAQIUABQAAAAAAAAAIVr3tgyzQgAAAEIAAAAJAAUAAAAAAAAAAACAAQAAAABvdXRlci5iaW7+ygEAQVBLAQIUABQAAAAAAAAAIVoLRz5OVgAAAFYAAAAJAAAAAAAAAAAAAACAAW4AAABpbm5lci50eHRQSwUGAAAAAAIAAgBzAAAA6wAAAAAA";
    const int EarlyOuter = 1024, Inner = 1086, LateOuter = 16384, Central = 32768;
    const int OuterLength = 110, InnerLength = 125, CentralLogical = 235;
    static int checks;
    static void Check(bool value,string label) { checks++; if (!value) throw new Exception(label); }
    static string Hash(byte[] value) { using(var sha=SHA256.Create()) return BitConverter.ToString(sha.ComputeHash(value)).Replace("-","").ToLowerInvariant(); }

    static void Case(string root, string name, byte[] original, int kind)
    {
        string image = Path.Combine(root,name+".dd"), work = Path.Combine(root,name);
        byte[] source = Enumerable.Repeat((byte)0xcc,64*1024).ToArray();
        Buffer.BlockCopy(original,0,source,EarlyOuter,OuterLength);
        // A genuine complete inner local record partly overlaps the early
        // outer record. The common 48 bytes are equal, so neither copy changes.
        Check(source.Skip(Inner).Take(48).SequenceEqual(original.Skip(OuterLength).Take(48)),"overlap bytes independently match");
        Buffer.BlockCopy(original,OuterLength,source,Inner,InnerLength);
        if (kind!=0) {
            Buffer.BlockCopy(original,0,source,LateOuter,OuterLength);
            // Change only a legal extra field byte; names, lengths, and CRCs
            // still match. Different raw records are not interchangeable.
            if (kind==2) source[LateOuter+43]=(byte)'B';
        }
        Buffer.BlockCopy(original,CentralLogical,source,Central,original.Length-CentralLogical);
        File.WriteAllBytes(image,source);
        string before=Hash(source);
        int count=FragmentedZipRecovery.Recover(image,work,CancellationToken.None,null);
        var report=new JavaScriptSerializer().Deserialize<FragmentedZipRecovery.Report>(File.ReadAllText(Path.Combine(work,"fragmented-zip.json")));
        Check(report.Status=="complete","bounded fixture scan complete");
        Check(Hash(File.ReadAllBytes(image))==before,"source unchanged");
        if(kind!=1) {
            Check(count==0&&report.Recovered==0&&report.Files.Count==0,"no verified nonoverlapping exact archive");
            Check(report.Skipped.ContainsKey(kind==0?"physical_overlap":"member_ambiguous_raw_versions"),"specific structural rejection");
            Check(!Directory.GetFiles(Path.Combine(work,"fragmented-archives")).Any(),"negative publishes no files");
            return;
        }
        Check(count==1&&report.Recovered==1&&report.Files.Count==1,"backtrack to complete disjoint source mapping");
        var result=report.Files.Single();
        byte[] found=File.ReadAllBytes(Path.Combine(work,result.Path.Replace('/',Path.DirectorySeparatorChar)));
        Check(found.SequenceEqual(original)&&result.Sha256==ExpectedSha,"byte-exact independent archive");
        Check(result.Extents.Select(e=>e.ImageOffset).SequenceEqual(new long[]{LateOuter,Inner,Central}),"choose later identical outer record; use actual intact inner record");
        Check(result.MemberSources[0].EquivalentRecordOffsets.OrderBy(x=>x).SequenceEqual(new long[]{EarlyOuter,LateOuter}),"retain both equivalent outer locations");
        using(var replay=new MemoryStream()) {
            foreach(var extent in result.Extents) {
                Check(replay.Length==extent.LogicalOffset,"extent order exact");
                replay.Write(source,(int)extent.ImageOffset,(int)extent.Length);
            }
            Check(replay.ToArray().SequenceEqual(found),"all output bytes replayed from source");
        }
        using(var zip=new ZipArchive(new MemoryStream(found),ZipArchiveMode.Read)) {
            Check(zip.Entries.Count==2,"standard reader confirms two members");
            foreach(var entry in zip.Entries) using(var stream=entry.Open()) {
                var copy=new MemoryStream();stream.CopyTo(copy);
                Check(copy.Length==entry.Length,"standard reader verifies surviving member length");
            }
        }

        // Prove the public pipeline/catalog and a resumed completed stage
        // accept the selected non-overlapping mapping and retained alias list.
        string pipeline=Path.Combine(root,name+"-pipeline"), checksum=Path.Combine(root,name+".sha256");
        Directory.CreateDirectory(pipeline); File.WriteAllText(checksum,before);
        var options=new RecoveryOptions {
            FatMetadata=false,NtfsMetadata=false,LostPartitions=false,Signatures=false,EmbeddedPhotos=false,
            Containers=false,MetadataRescue=false,ArchiveMembers=false,TextFragments=false,FragmentedArchives=true
        };
        var scan=RecoveryPipeline.Run(image,pipeline,options,CancellationToken.None,null,checksum);
        var catalog=RecoveryCatalog.Load(pipeline).Items.Single();
        Check(scan.Candidates==1&&catalog.Sha256==ExpectedSha&&catalog.Quality=="container_crc","pipeline/catalog verify reconstructed archive");
        Check(catalog.SourceRanges.Select(x=>x.Offset).SequenceEqual(new long[]{LateOuter,Inner,Central}),"catalog retains selected disjoint placement");
        scan=RecoveryPipeline.Resume(pipeline,CancellationToken.None,null);
        Check(scan.ResumedStages==1&&scan.UniqueFiles==1,"completed pipeline stage verifies on resume");
        Check(File.ReadAllBytes(image).SequenceEqual(source),"pipeline/resume source unchanged");
    }

    static void Limit(string root, byte[] original)
    {
        // A central directory claims eleven identical records, but the
        // source only has ten disjoint copies. An exponential search for
        // a placement must stop before publishing anything.
        const int copies=10, wanted=11, entryBytes=60;
        byte[] source=Enumerable.Repeat((byte)0xcc,64*1024).ToArray();
        for(int i=0;i<copies;i++) Buffer.BlockCopy(original,0,source,1024+i*512,OuterLength);
        for(int i=0;i<wanted;i++)
        {
            int at=Central+i*entryBytes;
            Buffer.BlockCopy(original,CentralLogical,source,at,entryBytes);
            Buffer.BlockCopy(BitConverter.GetBytes((uint)(i*OuterLength)),0,source,at+42,4);
        }
        int end=Central+wanted*entryBytes;
        Buffer.BlockCopy(original,original.Length-22,source,end,22);
        Buffer.BlockCopy(BitConverter.GetBytes((ushort)wanted),0,source,end+8,2);
        Buffer.BlockCopy(BitConverter.GetBytes((ushort)wanted),0,source,end+10,2);
        Buffer.BlockCopy(BitConverter.GetBytes((uint)(wanted*entryBytes)),0,source,end+12,4);
        Buffer.BlockCopy(BitConverter.GetBytes((uint)(wanted*OuterLength)),0,source,end+16,4);
        string image=Path.Combine(root,"placement-limit.dd"),work=Path.Combine(root,"placement-limit");
        File.WriteAllBytes(image,source); bool limited=false;
        try { FragmentedZipRecovery.Recover(image,work,CancellationToken.None,null); }
        catch(IOException) { limited=true; }
        var report=new JavaScriptSerializer().Deserialize<FragmentedZipRecovery.Report>(File.ReadAllText(Path.Combine(work,"fragmented-zip.json")));
        Check(limited&&report.Status=="limited"&&report.Skipped.ContainsKey("physical_mapping_search_incomplete"),"placement budget explicitly reports incomplete");
        Check(report.Recovered==0&&report.Files.Count==0&&!Directory.GetFiles(Path.Combine(work,"fragmented-archives")).Any(),"exhaustion publishes no archive");
        Check(File.ReadAllBytes(image).SequenceEqual(source),"limited source unchanged");
    }

    public static int Main(string[] args)
    {
        byte[] original=Convert.FromBase64String(Original);
        Check(Hash(original)==ExpectedSha,"frozen independent archive identity");
        string ownedBuild=Path.GetFullPath(Path.Combine(Path.GetFullPath(args[0]),".build"));
        string root=Path.GetFullPath(Path.Combine(ownedBuild,"perf-zip-alias-"+Guid.NewGuid().ToString("N")));
        Check(root.StartsWith(ownedBuild+Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase),"fixture path inside owned build directory");
        Directory.CreateDirectory(root);
        try {
            Case(root,"overlap-no-alias",original,0);
            Case(root,"overlap-with-disjoint-alias",original,1);
            Case(root,"overlap-different-extra",original,2);
            Limit(root,original);
            Console.WriteLine("PASS FragmentedZipAliasPlacement: "+checks+" checks"); return 0;
        } finally { Directory.Delete(root,true); }
    }
}
