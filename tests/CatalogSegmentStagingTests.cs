// An independent small-fixture oracle for C5.A2. No physical device, production
// importer or power-loss claim. Calculate the expected file bytes from the
// producer's rows, not from the writer, row-store reader or manifest codec.
using System;
using System.Collections.Generic;
using System.IO;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using UsbRecovery;

static class CatalogSegmentStagingTests
{
    static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);
    static readonly CancellationToken None = CancellationToken.None;
    static readonly string[] Boundaries = {"segment-ready","segment-published","manifest-ready",
        "manifest-published","head-ready","head-published"};
    static readonly string Source = Label("image bytes"), Settings = Label("settings"), Evidence = Label("evidence");
    const long SourceBytes = 40211;
    static int checks, faults, refusals, truncations;
    static string root;

    static void Check(bool yes, string why)
    {
        if (!yes) throw new Exception("ASSERT: " + why);
        ++checks;
    }
    static void Bytes(byte[] got,byte[] expected,string why)
    { Check(got.Length == expected.Length && got.SequenceEqual(expected),why); }
    static T Attempt<T>(Func<T> act,out Exception error)
    {
        try { T result=act(); error=null; return result; }
        catch (Exception e)
        {
            if (!(e is InvalidDataException || e is IOException || e is ArgumentException ||
                e is InvalidOperationException || e is UnauthorizedAccessException || e is OperationCanceledException))
                throw;
            error=e; return default(T);
        }
    }
    static void Refuses(Func<CatalogSegmentManifest> act,string why)
    { Exception e; Attempt(act,out e); Check(e!=null,why); ++refusals; }
    static byte[] Frame(Action<BinaryWriter> write)
    { using(var m=new MemoryStream())using(var w=new BinaryWriter(m)){write(w);w.Flush();return m.ToArray();} }
    static byte[] Hash(byte[] bytes) { using(var h=SHA256.Create()) return h.ComputeHash(bytes); }
    static string Hex(byte[] b) { return BitConverter.ToString(b).Replace("-","").ToLowerInvariant(); }
    static string Label(string s) { return Hex(Hash(Utf8.GetBytes(s))); }
    static byte[] Unhex(string hex)
    { var b=new byte[hex.Length/2];for(int i=0;i<b.Length;++i)b[i]=Convert.ToByte(hex.Substring(2*i,2),16);return b; }
    static byte[] Read(string path) { return File.ReadAllBytes(path); }
    static void NewFile(string path,byte[] bytes)
    {
        using (var f=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.None))
        { f.Write(bytes,0,bytes.Length); f.Flush(true); }
    }
    static string Fresh(string parent,string leaf)
    {
        string p=Path.Combine(parent,leaf); SourcePaths.NoLinks(p);
        if(Directory.Exists(p)||File.Exists(p))throw new IOException("Synthetic directory is not fresh.");
        Directory.CreateDirectory(p); return p;
    }
    static void RemoveFixture(string path)
    {
        string full=Path.GetFullPath(path);
        if(!String.Equals(full,root,StringComparison.OrdinalIgnoreCase) &&
           !full.StartsWith(root+Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase))
            throw new IOException("Refusing to clean outside the owned fresh fixture.");
        SourcePaths.NoLinks(full);
        if((File.GetAttributes(full)&FileAttributes.ReparsePoint)!=0) throw new IOException("Not traversing any link.");
        if(!Directory.Exists(full)) { File.Delete(full);return; }
        foreach(string child in Directory.GetFileSystemEntries(full)) RemoveFixture(child);
        Directory.Delete(full,false);
    }

    sealed class Row { public long Start, End; public byte[] Raw, Typed; }
    sealed class Golden
    {
        public int Count, TotalRows; public long Payload, TotalPayload, TotalStore;
        public byte[] Store,Manifest;
        public string SegName { get {return "segment-"+Hex(Hash(Store))+".v1";} }
        public string ManName { get {return "manifest-"+Hex(Hash(Manifest))+".v1";} }
    }
    sealed class Fixture
    {
        public byte[] Json,Generation;
        public CatalogImportBinding Id;
        public string Input;
        public Row[] Rows=new Row[3];
        public Golden First,Next;
        public Fixture(string input) : this(input,0) {}
        public Fixture(string input,int trailingWhitespace)
        {
            Input=input;
            using(var m=new MemoryStream())
            {
                Action<string> add=delegate(string s){byte[] b=Utf8.GetBytes(s);m.Write(b,0,b.Length);};
                add(" {\n \"Items\":[");
                for(int i=0;i<Rows.Length;++i)
                {
                    if(i!=0)add(",\r\n ");
                    // The duplicate at the segment boundary is intentional.
                    int v=i==2?1:i;
                    var item=new RecoveredItem{Name="\u0416\u00e9-"+v,Path="fx/"+v,Bytes=9+v,
                        Sha256=Label("tiny file "+v),Note="literal { } \u03bb"};
                    // Fixed JSON member order, no runtime reflection or locale-specific formatting.
                    byte[] raw=Utf8.GetBytes("{\"Name\":\""+item.Name+"\",\"Path\":\""+item.Path+
                        "\",\"Bytes\":"+(v==0?"9":"10")+",\"Sha256\":\""+item.Sha256+"\",\"Note\":\""+item.Note+"\"}");
                    Rows[i]=new Row{Start=m.Position,End=m.Position+raw.Length,Raw=raw,Typed=CatalogMetadataAdapter.Encode(item)};
                    m.Write(raw,0,raw.Length);
                }
                add("], \"Candidates\":3 }\r\n"); if(trailingWhitespace>0)add(new string(' ',trailingWhitespace)); Json=m.ToArray();
            }
            NewFile(Input,Json);
            using(var s=new FileStream(Input,FileMode.Open,FileAccess.Read,FileShare.Read))
                Id=CatalogImportBinding.Capture(s,SourceBytes,Source,Settings,Evidence,None);
            Generation=Hash(Frame(delegate(BinaryWriter w) {
                w.Write(Encoding.ASCII.GetBytes("USBRecovery/CatalogImportBinding/v1\0"));w.Write(1);w.Write(1);w.Write(1);
                w.Write(SourceBytes);w.Write(Unhex(Source));w.Write(Unhex(Settings));w.Write(Unhex(Evidence));
                w.Write((long)Json.Length);w.Write(Hash(Json));
            }));
            Check(Hex(Generation)==Id.GenerationSha256,"independent fixture-generation framing");
            First=Expect(0,0,2,null);Next=Expect(1,2,1,First);
        }
        public CatalogSegmentBatch Batch(int first,int count,bool seal)
        {
            var b=new CatalogSegmentBatch(first,Json.Length);
            for(int i=first;i<first+count;++i)
                if(!b.TryAdd(i,Rows[i].Start,Rows[i].End,Rows[i].Typed))throw new Exception("tiny producer exhausted batch");
            if(seal)b.Seal();
            return b;
        }
        Golden Expect(int seq,int first,int count,Golden prior)
        {
            var g=new Golden{Count=count};
            Row[] group=Rows.Skip(first).Take(count).ToArray();
            byte[] data=group.SelectMany(r=>r.Typed).ToArray();
            byte[] index=Frame(delegate(BinaryWriter w) {
                long offset=160;
                foreach(var r in group){w.Write(offset);w.Write(r.Typed.Length);w.Write(0);w.Write(Hash(r.Typed));offset+=r.Typed.Length;}
            });
            byte[] header=Frame(delegate(BinaryWriter w) {
                w.Write(Encoding.ASCII.GetBytes("URCATROW"));w.Write(1);w.Write(160);w.Write((long)count);
                w.Write(160L);w.Write(160L+data.Length);w.Write(160L+data.Length+index.Length);
                w.Write(48);w.Write(1048576);w.Write(Generation);w.Write(Hash(index));
            });
            g.Store=header.Concat(Hash(header)).Concat(new byte[8]).Concat(data).Concat(index).ToArray();
            byte[] raw=Frame(delegate(BinaryWriter w){foreach(var r in group){w.Write(r.Start);w.Write(r.End);w.Write(r.Raw);}});
            byte[] typed=Frame(delegate(BinaryWriter w){foreach(var r in group){w.Write(r.Typed.Length);w.Write(r.Typed);}});
            g.Payload=data.Length;
            g.TotalRows=(prior==null?0:prior.TotalRows)+count;
            g.TotalPayload=(prior==null?0:prior.TotalPayload)+g.Payload;
            g.TotalStore=(prior==null?0:prior.TotalStore)+g.Store.Length;
            g.Manifest=Frame(delegate(BinaryWriter w){
                w.Write(Encoding.ASCII.GetBytes("URCATSEG"));w.Write(1);w.Write(seq);w.Write(first);w.Write(count);
                w.Write(group[0].Start);w.Write(group[count-1].End);w.Write(g.Payload);w.Write((long)g.Store.Length);
                w.Write(g.TotalRows);w.Write(g.TotalPayload);w.Write(g.TotalStore);
                w.Write(Generation);w.Write(Hash(g.Store));w.Write(Hash(raw));w.Write(Hash(typed));
                w.Write(prior==null?new byte[32]:Hash(prior.Manifest));
            });
            Check(header.Length==120 && g.Manifest.Length==236,"fixed canonical records");
            return g;
        }
    }

    static string Stage(string leaf)
    {
        string p=Path.Combine(root,leaf);
        CatalogSegmentStaging.CreatePrivate(p);
        return p;
    }
    static string Head(string stage) {return Path.Combine(stage,"head.v1");}
    static void Objects(string stage,Golden g)
    {
        Bytes(Read(Path.Combine(stage,g.ManName)),g.Manifest,"immutable manifest equals independently encoded record");
        Bytes(Read(Path.Combine(stage,g.SegName)),g.Store,"immutable store equals producer payload, index and header");
    }
    static void HeadIs(string stage,Golden g)
    {
        if(g==null)Check(!File.Exists(Head(stage))&&!Directory.Exists(Head(stage)),"no head exists before first commit");
        else {Bytes(Read(Head(stage)),g.Manifest,"authoritative head equals exact oracle bytes");Objects(stage,g);}
    }
    static void ObjectCount(string stage,int n)
    {
        Check(Directory.GetFiles(stage,"segment-*.v1").Length==n,"no duplicate/extra content-addressed store");
        Check(Directory.GetFiles(stage,"manifest-*.v1").Length==n,"no duplicate/extra content-addressed manifest");
    }
    static CatalogSegmentManifest Append(Fixture f,string stage,CatalogSegmentManifest prev,CatalogSegmentBatch batch,
                                         CancellationToken token,Action<string> hook)
    {return CatalogSegmentStaging.Append(stage,f.Input,SourceBytes,Source,Settings,Evidence,f.Id,prev,batch,token,hook);}
    static CatalogSegmentManifest Seed(Fixture f,string stage)
    {
        var g=Append(f,stage,null,f.Batch(0,2,true),None,null);
        Bytes(g.Serialize(),f.First.Manifest,"genesis returned result");HeadIs(stage,f.First);return g;
    }
    static void StaleRetry(Fixture f,string stage,CatalogSegmentManifest stale,CatalogSegmentBatch batch,Golden current)
    {
        Exception e;
        var r=Attempt(()=>Append(f,stage,stale,batch,None,null),out e);
        if(e==null){Check(r!=null,"successful replay has a receipt");Bytes(r.Serialize(),current.Manifest,"idempotent receipt");}
        HeadIs(stage,current);
    }

    sealed class TestIo : IOException { public TestIo(string stage) : base("synthetic I/O stop: "+stage) {} }
    static void FaultMatrix(Fixture f)
    {
        for(int pass=0;pass<2;++pass)
        for(int mode=0;mode<2;++mode)
        for(int bi=0;bi<Boundaries.Length;++bi)
        {
            string target=Boundaries[bi];
            string stage=Stage("matrix-"+pass+"-"+mode+"-"+bi);
            var prior=pass==0?null:Seed(f,stage);
            Golden old=pass==0?null:f.First, next=pass==0?f.First:f.Next;
            var batch=pass==0?f.Batch(0,2,true):f.Batch(2,1,true);
            var seen=new List<string>();
            using(var cancel=new CancellationTokenSource())
            {
                Action<string> hook=delegate(string where){
                    seen.Add(where);
                    if(where!=target)return;
                    if(mode==0)throw new TestIo(target);
                    cancel.Cancel(); // actual token observed by the next commit boundary
                };
                Exception e;
                var r=Attempt(()=>Append(f,stage,prior,batch,cancel.Token,hook),out e);
                Check(seen.SequenceEqual(Boundaries.Take(bi+1)),"expected ordered boundaries through "+target);
                if(mode==0)Check(e is TestIo,"originating injected I/O exception visible at "+target);
                else if(target!="head-published")Check(e is OperationCanceledException,"cancellation observed before commit "+target);
                else if(e!=null)Check(e is OperationCanceledException,"only post-commit cancellation permitted");
                else {Check(r!=null,"post-commit result");Bytes(r.Serialize(),next.Manifest,"post-commit result equals durable head");}
                if(e!=null)
                {
                    if(target=="head-published")
                        Check((e.Data[CatalogSegmentStaging.CommittedReceiptKey] as string)==Hex(Hash(next.Manifest)),
                            "observer exception after commit carries hash of independently expected head");
                    else Check(!e.Data.Contains(CatalogSegmentStaging.CommittedReceiptKey),"precommit failures carry no committed receipt");
                }
                ++faults;
            }
            if(target!="head-published")
            {
                HeadIs(stage,old);
                var r=Append(f,stage,prior,batch,None,null);
                Bytes(r.Serialize(),next.Manifest,"legitimate identical retry converges");
            }
            HeadIs(stage,next);
            if(old!=null)Objects(stage,old);
            StaleRetry(f,stage,prior,batch,next);ObjectCount(stage,pass+1);
            Bytes(Read(f.Input),f.Json,"read-only input intact after fault and retry");
        }
    }
    static void NativeSharingFailure(Fixture f)
    {
        string stage=Stage("native-sharing"); var prior=Seed(f,stage); var batch=f.Batch(2,1,true);
        FileStream held=null; bool arrived=false;
        try
        {
            Exception e;
            Attempt(()=>Append(f,stage,prior,batch,None,delegate(string s){
                if(s=="head-ready")
                {
                    arrived=true;
                    // In Windows an open user of this HEAD which denies delete
                    // sharing must prevent the real replacement operation.
                    held=new FileStream(Head(stage),FileMode.Open,FileAccess.Read,FileShare.Read);
                }
            }),out e);
            Check(arrived && held!=null,"native sharing fault armed at the real replacement boundary");
            Check(e is IOException || e is UnauthorizedAccessException,"actual OS replacement failure");
        }
        finally { if(held!=null)held.Dispose(); }
        HeadIs(stage,f.First);Objects(stage,f.First);
        Append(f,stage,prior,batch,None,null);HeadIs(stage,f.Next);ObjectCount(stage,2);
    }

    static void BadOrphans(Fixture f)
    {
        for(int pass=0;pass<2;++pass)
        for(int objectKind=0;objectKind<2;++objectKind)
        for(int kind=0;kind<3;++kind)
        {
            string stage=Stage("orphan-"+pass+"-"+objectKind+"-"+kind);
            var prior=pass==0?null:Seed(f,stage);
            var batch=pass==0?f.Batch(0,2,true):f.Batch(2,1,true);
            Golden old=pass==0?null:f.First, next=pass==0?f.First:f.Next;
            byte[] entire=objectKind==0?next.Store:next.Manifest;
            byte[] damaged;
            if(kind==0){damaged=entire.Take(entire.Length/2).ToArray();++truncations;}
            else if(kind==1){damaged=(byte[])entire.Clone();damaged[objectKind==0?160:79]^=1;}
            else damaged=entire.Concat(new byte[]{1}).ToArray();
            string p=Path.Combine(stage,objectKind==0?next.SegName:next.ManName);
            NewFile(p,damaged); // Real truncated file collision; not simulated OS power loss/ENOSPC.
            Refuses(()=>Append(f,stage,prior,batch,None,null),"corrupt/truncated content-addressed orphan blocks adoption");
            Bytes(Read(p),damaged,"unexpected immutable target never overwritten");
            HeadIs(stage,old);
            File.Delete(p); // exact corrupt file created by this test, only
            Append(f,stage,prior,batch,None,null);HeadIs(stage,next);ObjectCount(stage,pass+1);
            Bytes(Read(f.Input),f.Json,"corrupt target path has no effect on source");
        }
    }

    static void DamagedHeads(Fixture f)
    {
        for(int kind=0;kind<4;++kind)
        {
            string stage=Stage("badhead-"+kind); var prior=Seed(f,stage);
            byte[] invalid=(byte[])f.First.Manifest.Clone();
            if(kind==0){invalid=invalid.Take(235).ToArray();++truncations;}
            else if(kind==1){invalid=invalid.Concat(new byte[]{0}).ToArray();}
            else if(kind==2){invalid[0]^=1;}
            else {invalid[76]^=1;} // structurally valid but belongs to different generation
            File.WriteAllBytes(Head(stage),invalid);
            Refuses(()=>Append(f,stage,prior,f.Batch(2,1,true),None,null),"bad authority cannot be repaired by guessing from files");
            Bytes(Read(Head(stage)),invalid,"invalid head left untouched");
            Objects(stage,f.First);ObjectCount(stage,1);
        }
    }

    static void BindingAndPaths(Fixture f)
    {
        string stage=Stage("binding"); var prior=Seed(f,stage); var batch=f.Batch(2,1,true);
        using(var stop=new CancellationTokenSource())
        {
            stop.Cancel();
            Refuses(()=>Append(f,stage,prior,batch,stop.Token,null),"cancelled before any I/O");
        }
        var badBinding=CatalogImportBinding.Capture(new MemoryStream(f.Json,false),SourceBytes,Source,Settings,Label("foreign"),None);
        Refuses(()=>CatalogSegmentStaging.Append(stage,f.Input,SourceBytes,Source,Settings,Evidence,badBinding,prior,batch,None,null),
                "independent expected generation rejects foreign binding");
        for(int i=0;i<4;i++)
        {
            Refuses(()=>CatalogSegmentStaging.Append(stage,f.Input,SourceBytes+(i==0?1:0),i==1?Label("foreign"):Source,
                    i==2?Label("foreign"):Settings,i==3?Label("foreign"):Evidence,f.Id,prior,batch,None,null),
                    "wrong independent source length/hash, settings or evidence");
            HeadIs(stage,f.First);
        }
        string altered=Path.Combine(root,"changed-envelope.json");
        var changed=(byte[])f.Json.Clone();changed[0]=(byte)'\t';NewFile(altered,changed);
        Refuses(()=>CatalogSegmentStaging.Append(stage,altered,SourceBytes,Source,Settings,Evidence,f.Id,prior,batch,None,null),
                "same-length whitespace outside retained spans changes binding");
        Bytes(Read(altered),changed,"alternate source remains exact");
        Refuses(()=>Append(f,stage,prior,f.Batch(2,1,false),None,null),"unsealed batch");
        Refuses(()=>Append(f,stage,prior,f.Batch(1,1,true),None,null),"overlapping ordinal not appended");
        var wrongSpan=new CatalogSegmentBatch(2,f.Json.Length);Row r=f.Rows[2];
        Check(wrongSpan.TryAdd(2,r.Start-1,r.End,r.Typed),"construct geometrically plausible but incorrect raw span");
        wrongSpan.Seal();Refuses(()=>Append(f,stage,prior,wrongSpan,None,null),"non-object raw start refused");
        HeadIs(stage,f.First);ObjectCount(stage,1);
        Bytes(Read(f.Input),f.Json,"all binding failures preserve exact source");

        // All path probes point to this test's own GUID tree. Do not touch network/device paths.
        string immutable=Path.Combine(root,"not-a-directory");byte[] guard={3,8,2};NewFile(immutable,guard);
        Refuses(()=>Append(f,immutable,null,f.Batch(0,2,true),None,null),"stage cannot be a regular file");
        Bytes(Read(immutable),guard,"non-directory object not removed/replaced");
        string nested=Path.Combine(stage,"synthetic-source.json");NewFile(nested,f.Json);
        Refuses(()=>CatalogSegmentStaging.Append(stage,nested,SourceBytes,Source,Settings,Evidence,f.Id,prior,batch,None,null),
            "source inside output stage rejected");
        Bytes(Read(nested),f.Json,"input inside stage untouched");
        HeadIs(stage,f.First);
        File.Delete(nested); // our own synthetic input
        string headFolder=Stage("head-is-directory");
        Fresh(headFolder,"head.v1");
        Refuses(()=>Append(f,headFolder,null,f.Batch(0,2,true),None,null),"directory at reserved head name");
        Check(Directory.Exists(Head(headFolder))&&Directory.GetFileSystemEntries(Head(headFolder)).Length==0,
            "reserved-name directory not removed");
    }

    static void PreviousObjects(Fixture f)
    {
        for(int kind=0;kind<4;++kind)
        {
            string stage=Stage("prior-object-"+kind);var prior=Seed(f,stage);
            bool manifest=kind<2; byte[] pristine=manifest?f.First.Manifest:f.First.Store;
            byte[] damaged=(byte[])pristine.Clone();
            if(kind%2==0){damaged=damaged.Take(damaged.Length-1).ToArray();++truncations;}
            else damaged[manifest?108:160]^=4; // equal length, actual segment payload or manifest digest
            string p=Path.Combine(stage,manifest?f.First.ManName:f.First.SegName);
            File.WriteAllBytes(p,damaged);
            Refuses(()=>Append(f,stage,prior,f.Batch(2,1,true),None,null),"corrupt currently referenced immutable object stops advance");
            Bytes(Read(Head(stage)),f.First.Manifest,"pointer untouched despite intentionally damaged referenced object");
            Bytes(Read(p),damaged,"damaged reference not regenerated/overwritten");
            File.WriteAllBytes(p,pristine);Append(f,stage,prior,f.Batch(2,1,true),None,null);
            HeadIs(stage,f.Next);Objects(stage,f.First);
        }
    }

    [StructLayout(LayoutKind.Sequential)] struct IoCounters
    {public ulong Reads,Writes,Other,ReadBytes,WriteBytes,OtherBytes;}
    [DllImport("kernel32.dll",SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    static extern bool GetProcessIoCounters(IntPtr process,out IoCounters counters);
    static ulong Reads()
    {
        IoCounters c;using(var p=Process.GetCurrentProcess())
        {if(!GetProcessIoCounters(p.Handle,out c))throw new IOException("Cannot read Windows test process I/O counters.");}
        return c.ReadBytes;
    }
    static CatalogSegmentStaging OpenSession(Fixture f,string stage,CancellationToken cancel)
    {return CatalogSegmentStaging.Open(stage,f.Input,SourceBytes,Source,Settings,Evidence,f.Id,cancel);}
    static void PersistentSession()
    {
        // The small 2 MiB of trailing legal whitespace makes a complete rehash
        // observable against two tiny segment transactions. Cached control reads
        // calibrate process counters. This is I/O accounting, not an elapsed-time benchmark.
        var f=new Fixture(Path.Combine(root,"wide-envelope-only.json"),2*1024*1024);
        string stage=Stage("persistent");
        ulong start=Reads();
        Bytes(Hash(Read(f.Input)),Hash(f.Json),"cached process read calibration");
        ulong control=Reads()-start;
        start=Reads();
        var session=OpenSession(f,stage,None);
        ulong opening=Reads()-start;
        try
        {
            Exception e;
            Attempt(()=>{using(var competing=OpenSession(f,stage,None))return true;},out e);
            Check(e is IOException || e is UnauthorizedAccessException,"one active staging session owns the lock");
            Attempt(()=>{using(var w=new FileStream(f.Input,FileMode.Open,FileAccess.Write,FileShare.ReadWrite|FileShare.Delete))return true;},out e);
            Check(e is IOException || e is UnauthorizedAccessException,"continuous deny-write input lock");
            start=Reads();var a=session.Append(null,f.Batch(0,2,true),None,null);var b=session.Append(a,f.Batch(2,1,true),None,null);
            ulong appending=Reads()-start;
            if(control>=(ulong)f.Json.Length)
            {
                Check(opening>=(ulong)f.Json.Length,"full input read once at opening is observable");
                Check(opening<2*(ulong)f.Json.Length,"no second full input read at opening");
                Check(appending<(ulong)f.Json.Length,"two appends did not perform a full input reread");
            }
            Console.WriteLine("I/O calibration: input={0}; control={1}; open={2}; two appends={3}; observable={4}.",
                f.Json.Length,control,opening,appending,control>=(ulong)f.Json.Length);
            Bytes(b.Serialize(),f.Next.Manifest,"persistent dual append receipt");HeadIs(stage,f.Next);
        }
        finally {session.Dispose();session.Dispose();}
        // It must be possible to acquire a write handle again; do not write to it.
        using(var free=new FileStream(f.Input,FileMode.Open,FileAccess.Write,FileShare.Read))Check(free.Length==f.Json.Length,"source lock released");
        stage=Stage("poisoned");CatalogSegmentManifest old;
        using(var first=OpenSession(f,stage,None))
        {
            old=first.Append(null,f.Batch(0,2,true),None,null);
            Exception e;Attempt(()=>first.Append(old,f.Batch(2,1,true),None,delegate(string s){if(s=="manifest-ready")throw new TestIo(s);}),out e);
            Check(e is TestIo,"poison test reaches injected interruption");
            Refuses(()=>first.Append(old,f.Batch(2,1,true),None,null),"failed persistent session rejects further writes");
            HeadIs(stage,f.First);
        }
        using(var reopened=OpenSession(f,stage,None))reopened.Append(old,f.Batch(2,1,true),None,null);
        HeadIs(stage,f.Next);ObjectCount(stage,2);
        Bytes(Read(f.Input),f.Json,"persistent input never mutated");
    }

    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true,ExactSpelling=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    static extern bool CreateHardLinkW(string newName,string existingName,IntPtr security);
    static void PrivatePaths(Fixture f)
    {
        string stage=Stage("private-acl");
        DirectorySecurity pristine=Directory.GetAccessControl(stage,AccessControlSections.Access);
        Check(pristine.AreAccessRulesProtected,"new private stage has a protected DACL");
        DirectorySecurity open=Directory.GetAccessControl(stage,AccessControlSections.Access);
        var users=new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid,null);
        open.AddAccessRule(new FileSystemAccessRule(users,FileSystemRights.CreateFiles,
            InheritanceFlags.None,PropagationFlags.None,AccessControlType.Allow));
        Directory.SetAccessControl(stage,open);
        try
        {
            Refuses(()=>Append(f,stage,null,f.Batch(0,2,true),None,null),"writable by unrelated users is not private");
            HeadIs(stage,null);
        }
        finally {Directory.SetAccessControl(stage,pristine);}

        // All links refer only to our fresh fixture. The hardlink test compares
        // identical head bytes with two file names against exact single-link bytes.
        stage=Stage("linked-head");var old=Seed(f,stage);
        string sentinel=Path.Combine(root,"synthetic-pinned-head");NewFile(sentinel,f.First.Manifest);
        string head=Head(stage);File.Delete(head); // generated by this instance's seed
        if(!CreateHardLinkW(head,sentinel,IntPtr.Zero))throw new IOException("Cannot create synthetic hardlink: "+Marshal.GetLastWin32Error());
        try
        {
            Refuses(()=>Append(f,stage,old,f.Batch(2,1,true),None,null),"two names for a valid head refused");
            Bytes(Read(sentinel),f.First.Manifest,"hardlink sibling unaffected");HeadIs(stage,f.First);
        }
        finally {File.Delete(head);}
        NewFile(head,f.First.Manifest);Append(f,stage,old,f.Batch(2,1,true),None,null);HeadIs(stage,f.Next);

        string target=Stage("actual-protected-stage"),link=Path.Combine(root,"synthetic-junction");
        var ps=new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System),
            @"WindowsPowerShell\v1.0\powershell.exe"),
            "-NoLogo -NoProfile -NonInteractive -Command \"$ErrorActionPreference='Stop'; "+
            "New-Item -ItemType Junction -Path $env:USB_QA_LINK -Target $env:USB_QA_TARGET | Out-Null\"");
        ps.UseShellExecute=false;ps.CreateNoWindow=true;ps.WindowStyle=ProcessWindowStyle.Hidden;
        ps.EnvironmentVariables["USB_QA_LINK"]=link;ps.EnvironmentVariables["USB_QA_TARGET"]=target;
        using(var proc=Process.Start(ps))
        {
            if(!proc.WaitForExit(20000)){proc.Kill();proc.WaitForExit();throw new IOException("Private junction fixture timed out.");}
            Check(proc.ExitCode==0,"created ordinary synthetic NTFS junction without elevation");
        }
        try
        {
            Check((File.GetAttributes(link)&FileAttributes.ReparsePoint)!=0,"fixture really is a junction");
            Refuses(()=>Append(f,link,null,f.Batch(0,2,true),None,null),"no following a junction to a valid stage");
            HeadIs(target,null);
        }
        finally
        {
            if((File.GetAttributes(link)&FileAttributes.ReparsePoint)==0)throw new IOException("Not unlinking a changed fixture path.");
            Directory.Delete(link,false); // unlink the verified junction itself, never traverse its target
        }
        Check(Directory.Exists(target),"real stage directory survives junction cleanup");
    }

    static bool TryMove(string oldName,string newName)
    {
        try {Directory.Move(oldName,newName);return true;}
        catch(IOException) {return false;}
        catch(UnauthorizedAccessException) {return false;}
    }
    static void CheckPinnedParents()
    {
        // Only ordinary empty/test-data ancestors in this newly created tree.
        string srcParent=Fresh(root,"movable-input-parent"),scratchParent=Fresh(root,"movable-stage-parent");
        string sourceLeaf=Fresh(srcParent,"child"),stageLeaf=Fresh(scratchParent,"child");
        var f=new Fixture(Path.Combine(sourceLeaf,"fixed.json"));
        string stage=Path.Combine(stageLeaf,"private");
        CatalogSegmentStaging.CreatePrivate(stage);
        string srcOther=Path.Combine(root,"synthetic-src-moved"),stageOther=Path.Combine(root,"synthetic-stage-moved");
        bool sourceMoved=false,stageMoved=false;
        try
        {
            using(var session=OpenSession(f,stage,None))
            {
                sourceMoved=TryMove(srcParent,srcOther);
                stageMoved=TryMove(scratchParent,stageOther);
            }
        }
        finally
        {
            if(sourceMoved)Directory.Move(srcOther,srcParent);
            if(stageMoved)Directory.Move(stageOther,scratchParent);
        }
        Check(!sourceMoved && !stageMoved,"input and output ancestors cannot be renamed while staging session holds them");
        Directory.Move(srcParent,srcOther); Directory.Move(srcOther,srcParent);
        Directory.Move(scratchParent,stageOther); Directory.Move(stageOther,scratchParent);
        Bytes(Read(f.Input),f.Json,"after disposal both ancestor renames release and independent input stays intact");
    }
    static void TruncatedTemps(Fixture f)
    {
        // Inject actual incomplete file content after a ready notification,
        // under our own private stage, before the next visibility boundary.
        // This is a material truncation, not OS/hardware disk-full emulation.
        string[] names={"catalog-rows.v1","next-manifest.v1","next-head.v1"};
        for(int i=0;i<names.Length;++i)
        {
            string stage=Stage("truncated-work-"+i);var old=Seed(f,stage);
            bool shortened=false; string at=Boundaries[2*i];
            Refuses(()=>Append(f,stage,old,f.Batch(2,1,true),None,delegate(string s)
            {
                if(s!=at)return;
                string[] dirs=Directory.GetDirectories(stage,".work-*");
                Check(dirs.Length==1,"one private active work area");
                string p=Path.Combine(dirs[0],names[i]);SourcePaths.NoLinks(p);
                using(var w=new FileStream(p,FileMode.Open,FileAccess.Write,FileShare.None))
                {Check(w.Length>=2,"real complete fixture object before truncation");w.SetLength(w.Length/2);w.Flush(true);shortened=true;}
            }),"truncated temporary is detected before committing the next head");
            Check(shortened,"the physical temporary file really was shortened");++truncations;
            HeadIs(stage,f.First);Objects(stage,f.First);
            Append(f,stage,old,f.Batch(2,1,true),None,null);HeadIs(stage,f.Next);ObjectCount(stage,2);
        }
    }

    static void LateObserverAndPredecessor(Fixture f)
    {
        for(int pass=0;pass<2;++pass)
        {
            string stage=Stage("late-"+pass);var prev=pass==0?null:Seed(f,stage);
            var expected=pass==0?f.First:f.Next;var batch=pass==0?f.Batch(0,2,true):f.Batch(2,1,true);
            Exception e;Attempt(()=>Append(f,stage,prev,batch,None,delegate(string s)
                {if(s=="head-published")throw new OperationCanceledException("Synthetic observer stopped after rename.");}),out e);
            Check(e is OperationCanceledException,"late observer stop detected");
            Check((e.Data[CatalogSegmentStaging.CommittedReceiptKey] as string)==Hex(Hash(expected.Manifest)),
                "late observer stop cannot masquerade as rollback");
            HeadIs(stage,expected);StaleRetry(f,stage,prev,batch,expected);ObjectCount(stage,pass+1);
        }
        for(int file=0;file<2;++file)
        {
            string stage=Stage("prior-recheck-"+file);var prev=Seed(f,stage);
            bool manifest=file==0;byte[] good=manifest?f.First.Manifest:f.First.Store;
            byte[] bad=(byte[])good.Clone();bad[manifest?110:160]^=2;
            string p=Path.Combine(stage,manifest?f.First.ManName:f.First.SegName);
            bool armed=false,altered=false;
            Refuses(()=>Append(f,stage,prev,f.Batch(2,1,true),None,delegate(string s)
            {
                if(s!="head-ready")return;armed=true;
                File.WriteAllBytes(p,bad);altered=true;
            }),"late damage to the previous confirmed object cannot advance head");
            Check(armed,"reached final precommit boundary");
            Bytes(Read(Head(stage)),f.First.Manifest,"previous head preserved after last-boundary damage or OS denial");
            Bytes(Read(p),altered?bad:good,"predecessor not silently overwritten");
            if(altered)File.WriteAllBytes(p,good); // restore this fixture's own artifact
            Append(f,stage,prev,f.Batch(2,1,true),None,null);HeadIs(stage,f.Next);
        }
    }

    public static int Main(string[] args)
    {
        try
        {
            if(args.Length!=1)throw new ArgumentException("Expected private synthetic path.");
            root=Path.GetFullPath(args[0]);
            string parent=Path.GetDirectoryName(root);
            Guid run;
            if(Path.GetFileName(root)!="synthetic" ||
               !Guid.TryParseExact(Path.GetFileName(parent),"N",out run) ||
               Path.GetFileName(Path.GetDirectoryName(parent))!="qa14a2")
                throw new ArgumentException("Only a new private run directory from this suite's wrapper is allowed.");
            Fresh(parent,"synthetic");
            var f=new Fixture(Path.Combine(root,"files-index.json"));
            FaultMatrix(f);NativeSharingFailure(f);BadOrphans(f);DamagedHeads(f);BindingAndPaths(f);
            PreviousObjects(f);PersistentSession();PrivatePaths(f);TruncatedTemps(f);CheckPinnedParents();LateObserverAndPredecessor(f);
            Bytes(Read(f.Input),f.Json,"original source SHA end of run");
            RemoveFixture(root);
            Console.WriteLine("PASS staging: {0} checks; {1} injected I/O/cancellation runs (2 starting heads, 6 boundaries); "+
                "{2} explicit refusals; {3} truncated orphan/HEAD/committed/temp files; 1 native replace sharing failure; 2 postcommit observer cancellation receipts. Source SHA256 {4}.",
                checks,faults,refusals,truncations,Hex(Hash(f.Json)));
            return 0;
        }
        catch(Exception e) {Console.Error.WriteLine(e);return 1;}
    }
}
