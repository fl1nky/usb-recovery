// Synthetic composition only: no production transaction, durable cursor, UI, device or publish.
// The small fixture intentionally retains two batches to inspect them AFTER complete JSON/EOF.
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

internal static class CatalogSegmentPipelineHoldoutTests
{
    const int RowCount = 259; // a full 256-row segment, then a short final segment
    static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);
    static readonly CancellationToken None = CancellationToken.None;
    static readonly string Source = Label("synthetic image"), Settings = Label("test settings"), Evidence = Label("test evidence");
    const long SourceBytes = 987654;
    static int checks;

    sealed class Row { public long Start, End; public byte[] Raw, Typed; }
    sealed class Fixture { public byte[] Json; public readonly List<Row> Rows = new List<Row>(); public int Candidates; }
    sealed class Run { public int Callbacks, Stores; public string PinnedHead, Generation; }
    sealed class Scratch : IDisposable
    {
        readonly List<string> files = new List<string>(), dirs = new List<string>();
        public readonly string Root;
        public Scratch(string root)
        {
            Root = Path.GetFullPath(root); SourcePaths.NoLinks(Root);
            if (File.Exists(Root) || Directory.Exists(Root)) throw new IOException("Test requires a fresh synthetic directory.");
            Directory.CreateDirectory(Root); dirs.Add(Root);
        }
        public string Dir(string parent, string leaf)
        {
            string path=Path.Combine(parent,leaf); SourcePaths.NoLinks(path);
            if (Directory.Exists(path) || File.Exists(path)) throw new IOException("Test directory collision.");
            Directory.CreateDirectory(path); dirs.Add(path); return path;
        }
        public void AddFile(string path) { files.Add(path); }
        public void Write(string path, byte[] data)
        {
            SourcePaths.NoLinks(path);
            using (var f=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.None))
            { AddFile(path); f.Write(data,0,data.Length); }
        }
        public void Dispose()
        {
            // Exact files we created, then exact empty directories; never delete a tree.
            for(int i=files.Count-1;i>=0;--i){SourcePaths.NoLinks(files[i]); File.Delete(files[i]);}
            for(int i=dirs.Count-1;i>=0;--i){SourcePaths.NoLinks(dirs[i]); Directory.Delete(dirs[i],false);}
        }
    }

    static void Check(bool ok,string what) { if(!ok) throw new Exception("TEST: "+what); ++checks; }
    static void Reject<T>(Action action,string what) where T:Exception
    { try { action(); } catch(T) { ++checks; return; } throw new Exception("Not rejected: "+what); }
    static string Hex(byte[] data) { return BitConverter.ToString(data).Replace("-","").ToLowerInvariant(); }
    static string Sha(byte[] b) { using(var h=SHA256.Create()) return Hex(h.ComputeHash(b)); }
    static string FileSha(string path) { using(var s=Open(path))using(var h=SHA256.Create()) return Hex(h.ComputeHash(s)); }
    static string Label(string s) { return Sha(Encoding.ASCII.GetBytes(s)); }
    static FileStream Open(string path) { return new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read); }
    static void Write(Stream stream,byte[] b) { stream.Write(b,0,b.Length); }
    static void Text(Stream stream,string s) { Write(stream,Utf8.GetBytes(s)); }
    static string SegmentDir(string root,int i) { return Path.Combine(root,"s"+i.ToString(CultureInfo.InvariantCulture)); }
    static string ManifestFile(string root,int i) { return Path.Combine(SegmentDir(root,i),"manifest.bin"); }
    static string StoreFile(string root,int i) { return Path.Combine(SegmentDir(root,i),CatalogRowStore.FileName); }

    // Producer oracle: offsets come from the writer, raw bytes from the serializer,
    // typed bytes directly from DTO -> codec, without invoking the parser or either segment class.
    static Fixture BuildFixture()
    {
        var fixture=new Fixture(); var json=new JavaScriptSerializer();
        using(var s=new MemoryStream())
        {
            Write(s,new byte[]{0xef,0xbb,0xbf}); Text(s," {\n\"Items\":[");
            for(int i=0;i<RowCount;++i)
            {
                if(i!=0) Text(s,",");
                Text(s,i%2==0?" \n":"\t");
                // Identical byte-for-byte records at ordinals 255 and 256 must survive the boundary.
                int n=i==256?255:i;
                string label=n.ToString("D3",CultureInfo.InvariantCulture);
                var item=new RecoveredItem{Name="\u0416\u00e9-e\u0301-"+label+".bin",
                    Path="fixture/"+label+".bin", Extension=".bin", Category="fixture", Method="test",
                    Status="candidate", Bytes=100+n, Sha256=Label(label), Note="quote \" / braces { } / \ud83d\udcc1",
                    SourceOffset=n%2==0?(long?)null:4294967296L+n};
                if(n%31==0)item.Copies.Add("fixture-copy/"+label+".bin");
                fixture.Candidates+=1+item.Copies.Count;
                var row=new Row{Start=s.Position,Raw=Utf8.GetBytes(json.Serialize(item)),Typed=CatalogMetadataAdapter.Encode(item)};
                Write(s,row.Raw); row.End=s.Position; fixture.Rows.Add(row);
            }
            Text(s,"],\"Candidates\":"+fixture.Candidates.ToString(CultureInfo.InvariantCulture)+"}\r\n");
            fixture.Json=s.ToArray(); return fixture;
        }
    }

    static string Oracle(Fixture f,int first,int count,bool raw)
    {
        // BinaryWriter explicitly frames Int64/Int32 in little endian. Offsets and
        // bytes are the generating fixture's, not results from the code under test.
        using(var m=new MemoryStream())using(var w=new BinaryWriter(m))
        {
            for(int i=first;i<first+count;++i)
            { Row r=f.Rows[i]; if(raw){w.Write(r.Start);w.Write(r.End);w.Write(r.Raw);} else{w.Write(r.Typed.Length);w.Write(r.Typed);} }
            w.Flush(); return Sha(m.ToArray());
        }
    }

    static void Compose(Scratch scratch,string root,string inputPath,Fixture f,Run run,CancellationTokenSource stop,int cancelAt)
    {
        using(FileStream source=Open(inputPath))
        {
            var id=CatalogImportBinding.Capture(source,SourceBytes,Source,Settings,Evidence,stop.Token);
            run.Generation=id.GenerationSha256;
            CatalogSegmentBatch current=null;
            var batches=new List<CatalogSegmentBatch>(2);
            int candidates=CatalogJsonReader.Read(source,delegate(int ordinal,long start,long end,byte[] typed) {
                Check(ordinal==run.Callbacks && ordinal<f.Rows.Count,"ordinal at parser boundary");
                Row expected=f.Rows[ordinal];
                Check(start==expected.Start && end==expected.End,"producer's physical UTF-8 positions");
                Check(typed.SequenceEqual(expected.Typed),"producer typed bytes at callback");
                if(current==null) current=new CatalogSegmentBatch(ordinal,id.JsonBytes);
                if(!current.TryAdd(ordinal,start,end,typed))
                {
                    current.Seal();batches.Add(current);current=new CatalogSegmentBatch(ordinal,id.JsonBytes);
                    Check(current.TryAdd(ordinal,start,end,typed),"capacity rollover retries exactly the same row");
                }
                if(++run.Callbacks==cancelAt)stop.Cancel();
            },stop.Token);
            Check(candidates==f.Candidates && run.Callbacks==f.Rows.Count,"validated aggregate after complete JSON");
            if(current!=null){current.Seal();batches.Add(current);}
            Check(batches.Count==2 && batches[0].Count==256 && batches[1].Count==3,"split 256 + 3");
            CatalogSegmentManifest prev=null;
            for(int i=0;i<batches.Count;++i)
            {
                var batch=batches[i]; long positionBefore=source.Position;
                string raw=batch.ComputeRawSpanSha256(source,stop.Token), typed=batch.ComputeTypedRowsSha256(stop.Token);
                Check(source.Position==positionBefore,"source cursor restored after positive span hash");
                Check(raw==Oracle(f,batch.FirstOrdinal,batch.Count,true),"raw bytes and physical boundaries");
                Check(typed==Oracle(f,batch.FirstOrdinal,batch.Count,false),"length-framed typed bytes");
                string dir=scratch.Dir(root,"s"+i.ToString(CultureInfo.InvariantCulture));
                CatalogRowStore.WriteNew(dir,id.GenerationSha256,batch.CopyRows(),stop.Token);
                string file=StoreFile(root,i);scratch.AddFile(file); run.Stores++;
                var manifest=CatalogSegmentManifest.Create(id.GenerationSha256,i,batch.FirstOrdinal,batch.Count,
                    batch.FirstStart,batch.LastEnd,batch.PayloadBytes,new FileInfo(file).Length,
                    FileSha(file),raw,typed,prev);
                CatalogSegmentManifest.ValidateNext(id.GenerationSha256,id.JsonBytes,prev,manifest);
                byte[] bytes=manifest.Serialize();scratch.Write(ManifestFile(root,i),bytes);
                // This is a separate expected digest in the harness, not a production durable head.
                if(i==batches.Count-1)run.PinnedHead=Sha(bytes);
                prev=manifest;
            }
            CatalogImportBinding.Verify(source,SourceBytes,Source,Settings,Evidence,run.Generation,stop.Token);
        }
    }

    static CatalogSegmentManifest VerifyFiles(string root,Fixture fixture,Run run)
    {
        CatalogSegmentManifest previous=null; int first=0;
        for(int i=0;i<run.Stores;i++)
        {
            byte[] raw=File.ReadAllBytes(ManifestFile(root,i)); var m=CatalogSegmentManifest.Deserialize(raw);
            CatalogSegmentManifest.ValidateNext(run.Generation,fixture.Json.LongLength,previous,m);
            Check(m.ManifestSha256==Sha(raw),"persisted canonical manifest hash");
            Check(m.FirstOrdinal==first && m.FirstStart==fixture.Rows[first].Start &&
                m.LastEnd==fixture.Rows[first+m.Count-1].End,"manifest geometry matches expected order");
            Check(m.RawSpanSha256==Oracle(fixture,first,m.Count,true) && m.TypedRowsSha256==Oracle(fixture,first,m.Count,false),"manifest vs independent digest claims");
            string file=StoreFile(root,i);Check(m.SegmentFileBytes==new FileInfo(file).Length && m.SegmentFileSha256==FileSha(file),"entire immutable file length / SHA");
            using(var store=CatalogRowStore.Open(SegmentDir(root,i),run.Generation,None))
            {
                Check(store.Count==m.Count,"reopened rows");
                for(int offset=0;offset<store.Count;offset+=4)
                {
                    int n=Math.Min(4,store.Count-offset);var rows=store.ReadPage(offset,n,None);
                    for(int j=0;j<n;++j)Check(rows[j].SequenceEqual(fixture.Rows[first+offset+j].Typed),"each reopened typed row, in physical order");
                }
            }
            previous=m;first+=m.Count;
        }
        Check(first==fixture.Rows.Count && previous!=null && previous.CumulativeRows==first,"all rows, including intentional duplicate");
        RequireHead(run.PinnedHead,previous);return previous;
    }
    static void RequireHead(string expected,CatalogSegmentManifest last)
    { if(last.ManifestSha256!=expected)throw new InvalidDataException("Independent terminal hash mismatch."); }

    static void Test(Scratch scratch)
    {
        var fixture=BuildFixture(); string valid=Path.Combine(scratch.Root,"input.json");
        scratch.Write(valid,fixture.Json); string originalSha=Sha(fixture.Json);
        string positive=scratch.Dir(scratch.Root,"positive");var pass=new Run();
        using(var token=new CancellationTokenSource()) Compose(scratch,positive,valid,fixture,pass,token,-1);
        var terminal=VerifyFiles(positive,fixture,pass);
        Check(fixture.Rows[255].Typed.SequenceEqual(fixture.Rows[256].Typed),"test includes equal rows across boundary");

        // Changing only whitespace OUTSIDE all item spans keeps both segment digests,
        // but must invalidate the full JSON binding even at identical input length.
        byte[] altered=(byte[])fixture.Json.Clone();Check(altered[3]==(byte)' ',"chosen envelope byte"); altered[3]=(byte)'\t';
        string changed=Path.Combine(scratch.Root,"different-envelope.json");scratch.Write(changed,altered);
        using(var f=Open(changed)) Reject<InvalidDataException>(delegate {
            CatalogImportBinding.Verify(f,SourceBytes,Source,Settings,Evidence,pass.Generation,None);
        },"same length new input envelope");

        // A self-consistent manifest's hash changes when its opaque claim changes;
        // structural validation alone cannot prove the terminal head or the raw bytes.
        byte[] forged=File.ReadAllBytes(ManifestFile(positive,1)); forged[forged.Length-96]^=1; // raw-span digest
        var first=CatalogSegmentManifest.Deserialize(File.ReadAllBytes(ManifestFile(positive,0)));
        var alternate=CatalogSegmentManifest.Deserialize(forged);
        CatalogSegmentManifest.ValidateNext(pass.Generation,fixture.Json.LongLength,first,alternate);
        Reject<InvalidDataException>(delegate{RequireHead(pass.PinnedHead,alternate);},"externally anchored terminal hash");
        Check(alternate.RawSpanSha256!=Oracle(fixture,alternate.FirstOrdinal,alternate.Count,true),"forged raw claim rejected independently");

        // Change just a payload byte in a separate COPY: Open validates header/index,
        // whole-file hash and page read each detect this modification independently.
        string badStore=scratch.Dir(scratch.Root,"corrupt-store");
        byte[] corrupt=File.ReadAllBytes(StoreFile(positive,1));corrupt[160]^=1;
        string tamper=Path.Combine(badStore,CatalogRowStore.FileName);scratch.Write(tamper,corrupt);
        Check(FileSha(tamper)!=terminal.SegmentFileSha256,"altered segment file digest");
        using(var st=CatalogRowStore.Open(badStore,pass.Generation,None))
            Reject<InvalidDataException>(delegate{st.ReadPage(0,1,None);},"corrupt typed payload on page access");

        // Both failure paths go through the SAME orchestration as the successful run.
        // The lab never invokes the store writer until COMPLETE JSON, counters and EOF.
        string late=scratch.Dir(scratch.Root,"late"), cancel=scratch.Dir(scratch.Root,"cancel");
        byte[] suffix=fixture.Json.Concat(new[]{(byte)'!'}).ToArray();
        string invalid=Path.Combine(scratch.Root,"late-error.json");scratch.Write(invalid,suffix);
        var lateRun=new Run();using(var tok=new CancellationTokenSource())
            Reject<InvalidDataException>(delegate{Compose(scratch,late,invalid,fixture,lateRun,tok,-1);},"late invalid suffix");
        Check(lateRun.Callbacks==RowCount && lateRun.Stores==0 && lateRun.PinnedHead==null &&
            !Directory.EnumerateFileSystemEntries(late).Any(),"late failure after all callbacks produced no sealed disk output");
        var cancelled=new Run();using(var tok=new CancellationTokenSource())
            Reject<OperationCanceledException>(delegate{Compose(scratch,cancel,valid,fixture,cancelled,tok,257);},"cancel after rollover");
        Check(cancelled.Callbacks==257 && cancelled.Stores==0 && cancelled.PinnedHead==null &&
            !Directory.EnumerateFileSystemEntries(cancel).Any(),"cancel after provisional second batch produces no disk output");
        Reject<ArgumentOutOfRangeException>(delegate{new CatalogSegmentBatch(Int32.MaxValue,fixture.Json.LongLength);},"impossible first ordinal");
        Check(FileSha(valid)==originalSha,"original synthetic input unchanged");
        Console.WriteLine("PASS pipeline: {0} checks; {1} rows, {2} candidates, segments 256+3; unchanged source SHA256={3}",checks,pass.Callbacks,fixture.Candidates,originalSha);
        Console.WriteLine("Manually composed synthetic fixture only; no production publish, durable resume, or performance claim.");
    }

    static int Main(string[] args)
    {
        try { if(args.Length!=1) throw new ArgumentException("Expected one fresh fixture directory."); using(var scratch=new Scratch(args[0])) Test(scratch);return 0; }
        catch(Exception ex){Console.Error.WriteLine(ex);return 1;}
    }
}
