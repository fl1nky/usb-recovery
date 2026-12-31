// Independent typed adapter holdout. Synthetic metadata/file-store only;
// fixture classes are actual production RecoveredItem and provenance fields.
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

static class CatalogMetadataAdapterHoldoutTests
{
    const int Rows=137;
    const string Plan="full-public-field-parity|unicode-nfc-nfd-case-astral|nullable-0-v-empty|bound-provenance|137-rows|strict-schema-corruption-rewrapped|page-byte-cap|atomic-cancel|fixture-only";
    static int checks,fields;
    static readonly string Source=Hash(Encoding.ASCII.GetBytes("holdout-source-20261231"));
    static readonly string Settings=Hash(Encoding.ASCII.GetBytes("holdout-settings-rules"));
    static readonly string Evidence=Hash(Encoding.ASCII.GetBytes("holdout-evidence-manifest"));
    static void Check(bool ok,string name){checks++;if(!ok)throw new Exception(name);}
    static void Throws<T>(Action action,string name) where T:Exception
    {bool failed=false;try{action();}catch(T){failed=true;}Check(failed,name);}
    static string Hash(byte[] bytes){using(var sha=SHA256.Create())return BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-","").ToLowerInvariant();}
    static byte[] Hex(string text){var result=new byte[text.Length/2];for(int i=0;i<result.Length;i++)result[i]=Byte.Parse(text.Substring(i*2,2),NumberStyles.HexNumber,CultureInfo.InvariantCulture);return result;}
    static string DirectoryNew(string parent,string child){return Directory.CreateDirectory(Path.Combine(parent,child)).FullName;}
    static FileExtent Range(long at,long size){return new FileExtent{Offset=at,Length=size};}

    static void FieldSet(Type type,string names)
    {
        Check(type.GetFields(BindingFlags.Instance|BindingFlags.Public).Select(f=>f.Name).OrderBy(x=>x,StringComparer.Ordinal).SequenceEqual(names.Split(' ').OrderBy(x=>x,StringComparer.Ordinal)), "explicit production schema fields: "+type.Name);
    }
    static void Schema()
    {
        FieldSet(typeof(RecoveredItem),"Name Path Extension Category Method Status Sha256 Note Quality QualityLabel IntegrityDetail OriginalPath OriginalPathStatus OriginalPathEvidence SourceCandidatePath SourceVolumeOffset OriginalLocations SourceOffset UnreadBytes SourceRanges SourceRangeAlternatives SourceMapGroups SourceMapGroupsLimited SourceMapGroupsOmitted Bytes Copies");
        FieldSet(typeof(OriginalLocation),"Path Status Evidence CandidatePath FileSystem VolumeId SnapshotId CheckpointId VolumeOffset Components");
        FieldSet(typeof(FileExtent),"Offset Length");
        FieldSet(typeof(SourceMapGroup),"SourceCandidatePath SourceSha256 VerificationStatus Note SourceBytes SourceScopeVerified MappingComplete Maps");
    }

    static RecoveredItem Fixture(int i)
    {
        string[] labels={"Новая ёлка","Cafe\u0301","Café","IĞDIR","ığdır","見積書","𐐷𐐟","😀","A","a"};
        string id=i.ToString("D4",CultureInfo.InvariantCulture);
        string label=labels[i%labels.Length];
        long bytes=i%11==0?0:64+i*19L;
        var row=new RecoveredItem{
            Name=label+" "+id,Path="files.7/"+label+"-"+id+".dat",Extension=".dat",
            Category=i%3==0?"Документы":"Unmapped type",Method=i%5==1?null:"synthetic method",
            Status=i%2==0?"candidate":"fragment",Sha256=Hash(Encoding.ASCII.GetBytes("row-content-"+id)),
            Note=i%3==1?null:i%3==2?"":"Строка\r\n\"доказательства\"\t\0\\𐐷",
            Quality=i%2==0?"unverified":"partial",QualityLabel=i%3==0?"":i%3==1?null:"Кандидат",
            IntegrityDetail=i%2==0?null:"Проверка структуры, не полнота",
            OriginalPath=i%2==0?"/Volume/Папка/"+label+".dat":null,
            OriginalPathStatus=i%2==0?"verified_parent_chain":null,
            OriginalPathEvidence=i%2==0?"evidence-span-"+id:null,
            SourceVolumeOffset=i%3==0?(long?)null:i%3==1?0L:4096L,
            SourceOffset=i%3==0?(long?)null:i%3==1?0L:65536+i*1024,
            UnreadBytes=i%3==0?(long?)null:i%3==1?0L:Math.Min(2L,bytes),
            SourceMapGroupsLimited=i%7==0,SourceMapGroupsOmitted=i%7==0?3:0,
            Bytes=bytes
        };
        // Same semantic source names are deliberately not normalized in the
        // typed codec. Only the matching rule checks lexical archive identity.
        if(i==2){row.Path="files.7/Cafe\u0301.dat";row.Name="Cafe\u0301.dat";}
        if(i==3){row.Path="files.7/Café.dat";row.Name="Café.dat";}
        if(i==4){row.Path="files.7/CASE.dat";row.Name="CASE.dat";}
        if(i==5){row.Path="files.7/case.dat";row.Name="case.dat";}
        if(i%4==0||i==1)
        {
            row.Copies.Add("files.8/Alias-"+id+".dat");
            row.Copies.Add("files.8/alias-"+id+".dat");
            row.Copies.Add("files.8/Cafe\u0301-"+id+".dat");
            row.Copies.Add("files.8/Café-"+id+".dat");
            row.SourceCandidatePath=row.Copies[0].Replace('/','\\').ToUpperInvariant();
        }
        else row.SourceCandidatePath=i%2==0?row.Path:null;
        if(i%3!=0||i==1)
        {
            row.OriginalLocations.Add(new OriginalLocation{Path="/apfs/a%/b\\c/"+label+".dat",Status="verified_parent_chain",Evidence="inert\u0001 evidence",
                CandidatePath=row.Copies.Count>0?row.Copies[1]:row.Path,FileSystem="APFS",VolumeId="vol-"+id,SnapshotId="snapshot-"+id,CheckpointId="ck-"+id,
                VolumeOffset=i%3==1?0L:(long?)4096,Components=new List<string>{"a%","b\\c","Café","Cafe\u0301","𐐷",null,"",label+".dat"}});
            row.OriginalLocations.Add(new OriginalLocation{Path="../inert-record/"+label+".dat",Status="metadata_only",Evidence="",CandidatePath=row.Path,
                FileSystem="NTFS",VolumeId=null,SnapshotId="",CheckpointId=null,VolumeOffset=null,Components=null});
            row.OriginalLocations.Add(new OriginalLocation{Path="/empty-components/"+label,Status=null,Evidence=null,CandidatePath=row.Path,FileSystem=null,
                VolumeId="",SnapshotId=null,CheckpointId="",VolumeOffset=0,Components=new List<string>()});
        }
        if(bytes>0)
        {
            long cut=bytes/2;
            row.SourceRanges.Add(Range(0,cut));row.SourceRanges.Add(Range(100000+i*512L,bytes-cut));
            row.SourceRangeAlternatives.Add(new List<FileExtent>{Range(300000+i*1024L,bytes)});
            row.SourceRangeAlternatives.Add(new List<FileExtent>{Range(400000+i*1024L,cut),Range(450000+i*1024L,bytes-cut)});
            var known=new SourceMapGroup{SourceCandidatePath=row.Copies.Count>0?row.Copies[0]:row.Path,SourceSha256=Source.ToUpperInvariant(),SourceBytes=10000000,
                SourceScopeVerified=true,MappingComplete=true,VerificationStatus="hash_bound_fixture",Note=i%2==0?null:""};
            known.Maps.Add(new List<FileExtent>{Range(0,cut),Range(110000+i*512L,bytes-cut)});
            known.Maps.Add(new List<FileExtent>{Range(510000+i*1024L,bytes)});
            row.SourceMapGroups.Add(known);
            var unbound=new SourceMapGroup{SourceCandidatePath=row.Path,SourceSha256=null,SourceBytes=i%2==0?0L:(long?)null,SourceScopeVerified=false,
                MappingComplete=false,VerificationStatus="mapping_unknown",Note="not claimed"};
            unbound.Maps.Add(new List<FileExtent>{Range(0,1)});row.SourceMapGroups.Add(unbound);
        }
        return row;
    }

    // Compare every nested field recursively by reflection independently of
    // codec wire order. Equality including reference null and list order.
    static void Same(object expected,object actual,string label)
    {
        if(expected==null||actual==null){Check(expected==null&&actual==null,label+" null identity");return;}
        Type type=expected.GetType();Check(type==actual.GetType(),label+" exact type");
        if(type.IsPrimitive||type==typeof(string)){Check(expected.Equals(actual),label+" value");fields++;return;}
        var a=expected as IList;var b=actual as IList;
        if(a!=null){Check(b!=null&&a.Count==b.Count,label+" list length");for(int i=0;i<a.Count;i++)Same(a[i],b[i],label+"["+i+"]");return;}
        foreach(var f in type.GetFields(BindingFlags.Instance|BindingFlags.Public))Same(f.GetValue(expected),f.GetValue(actual),label+"."+f.Name);
    }

    static string Binding()
    {
        string actual=CatalogMetadataAdapter.ComputeBinding(Source,Settings,Evidence);
        byte[] domain=Encoding.ASCII.GetBytes("USBRecovery/CatalogMetadataAdapter/v1\0");
        string independent=Hash(domain.Concat(Hex(Source)).Concat(Hex(Settings)).Concat(Hex(Evidence)).ToArray());
        Check(actual==independent,"independent version/domain-separated digest");
        Check(CatalogMetadataAdapter.ComputeBinding(Source.ToUpperInvariant(),Settings.ToUpperInvariant(),Evidence.ToUpperInvariant())==actual,"hash hex case normalization only");
        Check(CatalogMetadataAdapter.ComputeBinding(Settings,Source,Evidence)!=actual&&CatalogMetadataAdapter.ComputeBinding(Source,Evidence,Settings)!=actual,"three fields ordered independently");
        foreach(string bad in new[]{null,"",new string('g',64),new string('0',63),new string('0',65)})
        {
            Throws<ArgumentException>(()=>CatalogMetadataAdapter.ComputeBinding(bad,Settings,Evidence),"invalid source digest");
            Throws<ArgumentException>(()=>CatalogMetadataAdapter.ComputeBinding(Source,bad,Evidence),"invalid settings digest");
            Throws<ArgumentException>(()=>CatalogMetadataAdapter.ComputeBinding(Source,Settings,bad),"invalid evidence digest");
        }
        return actual;
    }

    static void RoundTrip(string root)
    {
        var fixture=Enumerable.Range(0,Rows).Select(Fixture).ToArray();
        for(int i=0;i<fixture.Length;i++)
        {
            var bytes=CatalogMetadataAdapter.Encode(fixture[i]);var decoded=CatalogMetadataAdapter.Decode(bytes);
            Same(fixture[i],decoded,"codec row "+i);Check(CatalogMetadataAdapter.Encode(decoded).SequenceEqual(bytes),"wire deterministic "+i);
        }
        string dir=DirectoryNew(root,"roundtrip");CatalogMetadataAdapter.WriteNew(dir,Source,Settings,Evidence,fixture,CancellationToken.None);
        string file=Path.Combine(dir,CatalogRowStore.FileName);string prior=Hash(File.ReadAllBytes(file));
        using(var reader=CatalogMetadataAdapter.Open(dir,Source.ToUpperInvariant(),Settings,Evidence,CancellationToken.None))
        {
            Check(reader.Count==Rows,"typed store count");
            foreach(int start in new[]{0,99,100,Rows-1})
            {
                int count=Math.Min(100,Rows-start);var page=reader.ReadPage(start,count,CancellationToken.None);
                Check(page.Length==count,"page length "+start);
                for(int at=0;at<count;at++)Same(fixture[start+at],page[at],"disk row "+(start+at));
            }
            Check(reader.ReadPage(Rows,0,CancellationToken.None).Length==0,"exact end empty page");
            Throws<ArgumentOutOfRangeException>(()=>reader.ReadPage(0,101,CancellationToken.None),"max page rows");
            Throws<ArgumentOutOfRangeException>(()=>reader.ReadPage(-1,1,CancellationToken.None),"negative page start");
            Throws<ArgumentOutOfRangeException>(()=>reader.ReadPage(Rows,1,CancellationToken.None),"read past end");
            var first=reader.ReadPage(1,1,CancellationToken.None)[0];first.Copies.Clear();first.OriginalLocations[0].Components.Clear();first.SourceMapGroups.Clear();
            Same(fixture[1],reader.ReadPage(1,1,CancellationToken.None)[0],"returned nested references detached");
            using(var cancel=new CancellationTokenSource())
            {
                cancel.Cancel();
                Throws<OperationCanceledException>(()=>reader.ReadPage(0,1,cancel.Token),"cancel typed page");
                Throws<OperationCanceledException>(()=>{using(var ignored=CatalogMetadataAdapter.Open(dir,Source,Settings,Evidence,cancel.Token)){}}, "cancel typed open");
            }
        }
        foreach(int slot in new[]{0,1,2})
        {
            string wrong=new string('b',64);
            Throws<InvalidDataException>(()=>{using(var ignored=CatalogMetadataAdapter.Open(dir,slot==0?wrong:Source,slot==1?wrong:Settings,slot==2?wrong:Evidence,CancellationToken.None)){}}, "outer binding mismatch slot "+slot);
        }
        Check(Hash(File.ReadAllBytes(file))==prior,"typed read does not modify store");
        string truncated=DirectoryNew(root,"truncated");string copy=Path.Combine(truncated,CatalogRowStore.FileName);File.Copy(file,copy);
        using(var stream=new FileStream(copy,FileMode.Open,FileAccess.Write,FileShare.None))stream.SetLength(stream.Length-1);
        Throws<InvalidDataException>(()=>{using(var ignored=CatalogMetadataAdapter.Open(truncated,Source,Settings,Evidence,CancellationToken.None)){}}, "truncated on-disk store");
    }

    static byte[] Mutate(byte[] source,int position,byte value){var copy=(byte[])source.Clone();copy[position]=value;return copy;}
    static byte[] IntAt(byte[] source,int offset,int value)
    {var copy=(byte[])source.Clone();unchecked{for(int i=0;i<4;i++)copy[offset+i]=(byte)((uint)value>>(i*8));}return copy;}
    static byte[] LongAt(byte[] source,int offset,long value)
    {var copy=(byte[])source.Clone();unchecked{for(int i=0;i<8;i++)copy[offset+i]=(byte)((ulong)value>>(i*8));}return copy;}
    static int IntRead(byte[] b,int at){return b[at]|b[at+1]<<8|b[at+2]<<16|b[at+3]<<24;}
    static int AfterString(byte[] b,int at){int n=IntRead(b,at);return at+4+Math.Max(0,n);}
    static void Malformed(string root,string binding)
    {
        var raw=CatalogMetadataAdapter.Encode(Fixture(1));
        Check(Encoding.ASCII.GetString(raw,0,8)=="URCATMD1"&&IntRead(raw,8)==1,"explicit wire magic/version");
        var bad=new List<byte[]>{
            Mutate(raw,0,(byte)'X'),IntAt(raw,8,2),IntAt(raw,12,-2),IntAt(raw,12,Int32.MaxValue),IntAt(raw,12,65537),
            Mutate(raw,16,0xff),raw.Concat(new byte[]{0}).ToArray()
        };
        foreach(int size in new[]{0,1,7,8,11,12,16,raw.Length/2,raw.Length-1})bad.Add(raw.Take(size).ToArray());
        // Rewrite the candidate path inside an otherwise valid schema. This
        // bypasses the encoder guard but not the adapter's independent decoder.
        int pathAt=AfterString(raw,12)+4;var traversal=(byte[])raw.Clone();
        traversal[pathAt]=(byte)'.';traversal[pathAt+1]=(byte)'.';traversal[pathAt+2]=(byte)'/';bad.Add(traversal);
        // Locate nullable volume tag and tail flags using the published wire
        // schema, not a byte offset copied from production code.
        int offset=12;for(int i=0;i<15;i++)offset=AfterString(raw,offset);
        bad.Add(Mutate(raw,offset,2));
        int locationCount=offset+(raw[offset]==0?1:9);
        bad.Add(IntAt(raw,locationCount,-1));bad.Add(IntAt(raw,locationCount,100001));
        // A minimally legal special row presents no nested lists: tail bool,
        // omitted and Bytes are then directly located before the empty Copies.
        var small=Fixture(0);small.Copies.Clear();small.SourceCandidatePath=null;small.OriginalLocations.Clear();
        var simple=CatalogMetadataAdapter.Encode(small);
        int tail=simple.Length-4-8-4-1;
        Check(simple[tail]==1&&IntRead(simple,tail+1)==3&&IntRead(simple,simple.Length-4)==0,"wire tail independent anchor");
        bad.Add(Mutate(simple,tail,2));bad.Add(IntAt(simple,tail+1,-1));bad.Add(LongAt(simple,tail+5,-1));
        foreach(var corrupt in bad)Throws<InvalidDataException>(()=>CatalogMetadataAdapter.Decode(corrupt),"reject malformed row");
        // Valid outer row hashes are not enough: an incompatible schema or
        // hostile inner row must still fail typed reading without a partial page.
        string wrapped=DirectoryNew(root,"bad-inner-schema");CatalogRowStore.WriteNew(wrapped,binding,new[]{raw,bad[1]},CancellationToken.None);
        using(var reader=CatalogMetadataAdapter.Open(wrapped,Source,Settings,Evidence,CancellationToken.None))
        {
            Throws<InvalidDataException>(()=>reader.ReadPage(0,2,CancellationToken.None),"correct checksums cannot bypass schema");
            Same(Fixture(1),reader.ReadPage(0,1,CancellationToken.None)[0],"other valid page remains readable after failure");
        }
    }

    static void RejectRow(Action<RecoveredItem> invalid,string label)
    {
        var row=Fixture(1);invalid(row);
        Throws<InvalidDataException>(()=>CatalogMetadataAdapter.Encode(row),label);
    }

    static void ProducerGuards()
    {
        foreach(string path in new[]{"","../escape.dat","files.7/../escape.dat","C:\\file.dat","\\\\remote\\x","files.7/AUX.dat","files.7/a:ads","files.7/name. ","files.7/./x","files.7//x","files.7/a\0.dat","files.7/com¹.dat"})
            RejectRow(x=>x.Path=path,"unsafe archive path "+path.Replace("\0","<NUL>"));
        RejectRow(x=>x.Name=null,"name required");RejectRow(x=>x.Sha256="not a hash","content SHA required");
        RejectRow(x=>x.Bytes=-1,"negative recovered byte length");RejectRow(x=>x.UnreadBytes=-1,"negative unread");RejectRow(x=>x.SourceOffset=-1,"negative source offset");
        RejectRow(x=>x.SourceVolumeOffset=-1,"negative volume offset");RejectRow(x=>x.SourceMapGroupsOmitted=-1,"negative omitted count");
        RejectRow(x=>x.Copies.Add("../outside"),"unsafe alias");
        RejectRow(x=>x.SourceCandidatePath="files.7/some-other-row.dat","candidate reference must belong to row/aliases");
        RejectRow(x=>x.OriginalLocations[0].CandidatePath="files.7/unrelated.dat","original location not bound to row");
        RejectRow(x=>x.OriginalLocations[0].CandidatePath=null,"legacy unbound original-location record is not silently promoted");
        RejectRow(x=>x.SourceMapGroups[0].SourceCandidatePath="files.7/unrelated.dat","map group not bound to row");
        RejectRow(x=>x.SourceMapGroups[0].SourceSha256=null,"scope verified requires source SHA");
        RejectRow(x=>x.SourceMapGroups[0].SourceBytes=null,"scope verified requires source size");
        RejectRow(x=>x.SourceMapGroups[0].SourceBytes=-1,"negative source size");
        RejectRow(x=>x.SourceRanges[0].Offset=Int64.MaxValue,"extent end overflow");
        RejectRow(x=>x.SourceRanges[0].Length=-1,"negative extent length");
        RejectRow(x=>x.SourceMapGroups[0].Maps[0][1].Offset=0,"complete map overlap");
        RejectRow(x=>x.SourceMapGroups[0].Maps[0][1].Length=1,"complete map byte mismatch");
        RejectRow(x=>x.SourceMapGroups[0].Maps[0][1].Offset=10000000,"complete map out of scope");
        RejectRow(x=>x.Copies=null,"required lists not silently coerced");
        RejectRow(x=>x.Copies=Enumerable.Repeat(x.Path,100001).ToList(),"oversized producer list");
        RejectRow(x=>x.SourceMapGroups.Add(null),"null map group entry");
        RejectRow(x=>x.Note="\ud800","strict UTF8 invalid surrogate");
        RejectRow(x=>x.Note=new string('x',65537),"individual string byte bound");
        RejectRow(x=>x.Note=new string('я',32769),"multibyte string byte bound");
        var max=Fixture(1);max.Note=new string('я',32768);
        Same(max,CatalogMetadataAdapter.Decode(CatalogMetadataAdapter.Encode(max)),"exact 64KiB UTF8 string");
    }

    static RecoveredItem Thick(int locs)
    {
        var row=Fixture(1);row.OriginalLocations.Clear();row.Note=new string('n',60000);
        for(int i=0;i<locs;i++)row.OriginalLocations.Add(new OriginalLocation{Path="/inert/"+i,Evidence=new string('é',30000),CandidatePath=row.Path,Components=new List<string>()});
        return row;
    }

    static IEnumerable<RecoveredItem> CancelRows(CancellationTokenSource stop)
    {for(int i=0;i<20;i++){if(i==5)stop.Cancel();yield return Fixture(i);}}
    static void Boundaries(string root)
    {
        var large=Thick(20);
        Throws<InvalidDataException>(()=>CatalogMetadataAdapter.Encode(large),"typed row cannot exceed 1 MiB");
        var thick=Thick(14);int len=CatalogMetadataAdapter.Encode(thick).Length;
        Check(len<CatalogRowStore.MaximumRowBytes&&20L*len>CatalogRowStore.MaximumPageBytes,"heldout page byte cap crosses actual threshold");
        string dir=DirectoryNew(root,"page-bytes");CatalogMetadataAdapter.WriteNew(dir,Source,Settings,Evidence,Enumerable.Repeat(thick,20),CancellationToken.None);
        using(var reader=CatalogMetadataAdapter.Open(dir,Source,Settings,Evidence,CancellationToken.None))
        {
            Throws<InvalidDataException>(()=>reader.ReadPage(0,20,CancellationToken.None),"typed page inherits aggregate byte bound");
            Same(thick,reader.ReadPage(19,1,CancellationToken.None)[0],"bounded read remains usable");
        }
        string canceled=DirectoryNew(root,"cancel-write");
        using(var cancel=new CancellationTokenSource())
        {
            Throws<OperationCanceledException>(()=>CatalogMetadataAdapter.WriteNew(canceled,Source,Settings,Evidence,CancelRows(cancel),cancel.Token),"mid producer cancellation");
            Check(!Directory.EnumerateFileSystemEntries(canceled).Any(),"no partial or final published after cancel");
        }
        string badWrite=DirectoryNew(root,"invalid-write");var invalid=Fixture(1);invalid.Path="../escape";
        Throws<InvalidDataException>(()=>CatalogMetadataAdapter.WriteNew(badWrite,Source,Settings,Evidence,new[]{Fixture(2),invalid},CancellationToken.None),"invalid metadata aborts whole publication");
        Check(!Directory.EnumerateFileSystemEntries(badWrite).Any(),"invalid row leaves no committed store");
    }

    // Additional integration smoke after the frozen fixture check. Exercise
    // actual RecoveryCatalog.Build/FileEvidence.Apply from owned synthetic
    // FAT report rows and two equal-content recovered candidate files.
    static void ProductionBuilder(string root)
    {
        string recovered=DirectoryNew(root,"actual-catalog-builder");
        string fs=DirectoryNew(recovered,"filesystem"),files=DirectoryNew(fs,"files");
        byte[] content=Encoding.UTF8.GetBytes("synthetic builder metadata; no personal records\n");
        string hash=Hash(content),sourcePath=Path.Combine(root,"synthetic-source.img");
        var image=new byte[4096];Buffer.BlockCopy(content,0,image,128,content.Length);Buffer.BlockCopy(content,0,image,1024,content.Length);
        File.WriteAllBytes(sourcePath,image);string sha=Hash(image);
        var serializer=new System.Web.Script.Serialization.JavaScriptSerializer();
        File.WriteAllText(Path.Combine(recovered,RecoverySession.FileName),serializer.Serialize(new{Schema=1,SourceSha256=sha,SourceBytes=image.Length}),new UTF8Encoding(false));
        var reports=new List<string>();
        foreach(int i in new[]{0,1})
        {
            string name=i==0?"Café.txt":"Cafe\u0301.txt";File.WriteAllBytes(Path.Combine(files,name),content);
            reports.Add(serializer.Serialize(new{path="filesystem/files/"+name,mappingComplete=true,status="synthetic",sha256=hash,bytes=content.Length,
                originalPath="/Synthetic/"+i+"/"+name,nameEvidence="owned fixture",volumeOffset=0,
                ranges=new[]{new FileExtent{Offset=i==0?128:1024,Length=content.Length}}}));
        }
        string reportPath=Path.Combine(fs,"file-extents.jsonl");File.WriteAllLines(reportPath,reports,new UTF8Encoding(false));
        var index=RecoveryCatalog.Build(recovered,CancellationToken.None,_=>{});
        Check(index.Candidates==2&&index.Items.Count==1&&index.Items[0].Copies.Count==1,"actual builder deduplicates aliases");
        var item=index.Items[0];Check(item.OriginalLocations.Count==2&&item.SourceMapGroups.Count==2,"actual FileEvidence retains both provenance groups");
        Check(item.SourceMapGroups.All(g=>g.SourceScopeVerified&&g.MappingComplete&&g.SourceSha256==sha&&g.SourceBytes==image.Length),"actual builder source bindings correct");
        string adapterDir=DirectoryNew(root,"actual-builder-store"),settingsHash=Settings,evidenceHash=Hash(File.ReadAllBytes(reportPath));
        CatalogMetadataAdapter.WriteNew(adapterDir,sha,settingsHash,evidenceHash,index.Items,CancellationToken.None);
        using(var reader=CatalogMetadataAdapter.Open(adapterDir,sha,settingsHash,evidenceHash,CancellationToken.None))
        {
            Check(reader.Count==1,"actual builder typed count");Same(item,reader.ReadPage(0,1,CancellationToken.None)[0],"actual production builder row");
        }
        Check(Hash(File.ReadAllBytes(sourcePath))==sha,"synthetic source image unchanged");
        Check(Directory.EnumerateFiles(files).All(p=>Hash(File.ReadAllBytes(p))==hash),"synthetic extracted data unchanged");
    }

    public static int Main()
    {
        string basePath=Path.GetFullPath(AppDomain.CurrentDomain.BaseDirectory).TrimEnd(Path.DirectorySeparatorChar);
        string root=DirectoryNew(basePath,"fixture-"+Guid.NewGuid().ToString("N"));
        try
        {
            Console.WriteLine("Frozen plan: "+Plan);Schema();string binding=Binding();RoundTrip(root);Malformed(root,binding);ProducerGuards();Boundaries(root);ProductionBuilder(root);
            Console.WriteLine("PASS {0} checks; {1} direct scalar/string field comparisons, {2} heldout rows, typed schema and disk binding.",checks,fields,Rows);return 0;
        }
        catch(Exception e){Console.Error.WriteLine(e);return 1;}
        finally {if(Path.GetDirectoryName(Path.GetFullPath(root))==basePath&&Path.GetFileName(root).StartsWith("fixture-",StringComparison.Ordinal))Directory.Delete(root,true);}
    }
}
