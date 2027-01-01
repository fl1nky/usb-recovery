// Independent corpus for the completed-index JSON reader. No devices or existing archives.
// No published row is implied by a callback: a later property, aggregate or EOF can still fail.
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
using System.Web.Script.Serialization;
using UsbRecovery;

static class CatalogJsonImportHoldoutTests
{
    static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);
    static readonly JavaScriptSerializer Json = new JavaScriptSerializer { MaxJsonLength=2*1024*1024 };
    static int checks, fields, rejected, spans;
    static readonly List<string> failures = new List<string>();
    static void Check(bool ok,string name)
    { checks++; if(!ok) throw new Exception(name); }
    static void Suite(string name, Action fn)
    { try { fn(); } catch(Exception e) { failures.Add(name+": "+e.GetType().Name+" "+e.Message); } }
    static string ReplaceOnce(string source,string oldValue,string replacement)
    {
        int i=source.IndexOf(oldValue,StringComparison.Ordinal);
        Check(i>=0,"missing synthetic mutation target "+oldValue);
        return source.Substring(0,i)+replacement+source.Substring(i+oldValue.Length);
    }
    static byte[] Bytes(string value) { return Utf8.GetBytes(value); }
    static byte[] Join(params byte[][] parts) { return parts.SelectMany(x=>x).ToArray(); }
    static string Sha(byte[] input)
    { using(var sha=SHA256.Create()) return BitConverter.ToString(sha.ComputeHash(input)).Replace("-","").ToLowerInvariant(); }

    // Wrap an actual source in a nonseekable fragmented transport. Position and Length cannot
    // be used by the parser to guess its logical offset (which can differ from Read-ahead).
    sealed class Pieces : Stream
    {
        readonly byte[] data; readonly int step; readonly Action<int> received;
        internal int Consumed {get; private set;}
        internal Pieces(byte[] d,int size,Action<int> onRead=null) { data=d;step=size;received=onRead; }
        public override int Read(byte[] dst,int offset,int count)
        {
            int n=Math.Min(Math.Min(count,step),data.Length-Consumed);
            if(n!=0) { Buffer.BlockCopy(data,Consumed,dst,offset,n); Consumed+=n; if(received!=null)received(Consumed); }
            return n;
        }
        public override bool CanRead {get{return true;}} public override bool CanSeek {get{return false;}}
        public override bool CanWrite {get{return false;}} public override long Length {get{throw new NotSupportedException();}}
        public override long Position {get{throw new NotSupportedException();}set{throw new NotSupportedException();}}
        public override void Flush(){throw new NotSupportedException();}
        public override long Seek(long x,SeekOrigin o){throw new NotSupportedException();}
        public override void SetLength(long x){throw new NotSupportedException();}
        public override void Write(byte[] x,int y,int z){throw new NotSupportedException();}
    }
    static void Same(object a,object b,string name)
    {
        if(a==null || b==null){Check(a==null && b==null,name+" nullness");return;}
        Type t=a.GetType(); Check(t==b.GetType(),name+" exact type");
        if(t.IsPrimitive || t==typeof(string)) {Check(a.Equals(b),name+" value");fields++;return;}
        var aa=a as IList; var bb=b as IList;
        if(aa!=null) {Check(aa.Count==bb.Count,name+" count");for(int i=0;i<aa.Count;i++)Same(aa[i],bb[i],name+"["+i+"]");return;}
        foreach(var f in t.GetFields(BindingFlags.Instance|BindingFlags.Public)) Same(f.GetValue(a),f.GetValue(b),name+"."+f.Name);
    }
    static RecoveredItem Row(int i)
    {
        string label=i==0?"Café":"Cafe\u0301";
        var r=new RecoveredItem {
            Name=label+".txt",Path="filesystem/files/"+label+".txt",Extension=".txt",Category="Документы",Method="FAT/exFAT",
            Status="candidate",Sha256=Sha(Bytes("synthetic-content-"+i)),Note="note-marker",
            Quality="unverified",QualityLabel=null,IntegrityDetail="Non-ASCII: 鹿; braces { [ ] }, slash / and quote \"",
            OriginalPath="/synthetic/"+label,OriginalPathStatus="fixture",OriginalPathEvidence="synthetic filename",
            SourceVolumeOffset=i==0?(long?)null:0L,SourceOffset=i==0?9007199254740993L:(long?)null,
            UnreadBytes=i==0?(long?)0:null,Bytes=5,SourceMapGroupsLimited=false,SourceMapGroupsOmitted=0
        };
        r.Copies.Add("files.1/alias"+i+".txt"); if(i==0)r.Copies.Add("files.1/ALIAS0.txt");
        r.SourceCandidatePath=r.Copies[0];
        r.OriginalLocations.Add(new OriginalLocation {Path=r.OriginalPath,Status="candidate",Evidence="synthetic",CandidatePath=r.Path,
            FileSystem="APFS",VolumeId="vol-id",SnapshotId=null,CheckpointId="",VolumeOffset=i==0?Int64.MaxValue:(long?)null,
            Components=i==0?new List<string>{null,"","caf\u00e9","cafe\u0301","𐐷","a\\b","^","<tag>"}:null});
        r.SourceRanges.Add(new FileExtent{Offset=7,Length=5});
        r.SourceRangeAlternatives.Add(new List<FileExtent>{new FileExtent{Offset=123,Length=5}});
        var g=new SourceMapGroup {SourceCandidatePath=r.Path,SourceSha256=r.Sha256,VerificationStatus="verified_fixture",Note=null,
            SourceBytes=1024,SourceScopeVerified=true,MappingComplete=true};
        g.Maps.Add(new List<FileExtent>{new FileExtent{Offset=800,Length=2},new FileExtent{Offset=200,Length=3}});
        r.SourceMapGroups.Add(g);
        return r;
    }

    static int Total(params RecoveredItem[] rows) {return rows.Sum(x=>1+x.Copies.Count);}
    static string Envelope(string row,int candidates) {return "{\"Candidates\":"+candidates.ToString(CultureInfo.InvariantCulture)+",\"Items\":["+row+"]}";}
    static void Empty(string text,bool bom,int step)
    {
        byte[] raw=Join(bom?new byte[]{239,187,191}:new byte[0],Bytes(text));
        int calls=0;
        using(var s=new Pieces(raw,step)) {
            int n=CatalogJsonReader.Read(s,(i,a,b,v)=>calls++,CancellationToken.None);
            Check(n==0 && calls==0 && s.Consumed==raw.Length,"empty catalogue/BOM/trailing ws on fragmented transport");
        }
    }
    // Raw byte positions are derived by concatenating individually encoded pieces, not by using
    // an internal scanner or by searching the document for braces inside strings.
    static void Positive()
    {
        Empty("{\"Candidates\":0,\"Items\":[]}",false,1);
        Empty(" \r\n{\"Items\": [ \t ], \"Candidates\":0}\r\n",true,1);
        var rows=new[]{Row(0),Row(1)};var raw=rows.Select(x=>Json.Serialize(x)).ToArray();
        const string decoded="delimiter ] }, comma , literal \uFEFF; 한, emoji 😀, quotes \" \\, slash /, controls \b\f\n\r\t\0";
        string escaped=@"delimiter ] }, comma , literal \uFEFF; 한, emoji \uD83D\uDE00, quotes \"" \\, slash \/, controls \b\f\n\r\t\u0000";
        raw[0]=ReplaceOnce(raw[0],"note-marker",escaped);rows[0].Note=decoded;
        raw[0]=ReplaceOnce(raw[0],"\"Name\":","\"\\u004Eame\":");
        rows[1].Note="строка без нормализации, e\u0301, 𝄞 и 😀";raw[1]=Json.Serialize(rows[1]);
        string head=" \r\n{ \"Items\" : \t[\n ",sep="\r\n ,\r\n ",tail=" \t],\n \"Candidates\" : "+Total(rows)+"}\n";
        // Place the next row far enough away to catch a parser which buffers the entire document
        // before reporting the first row. Keep this whitespace outside any single raw item.
        string pad=new string(' ',130000);
        byte[] before=Join(new byte[]{239,187,191},Bytes(head)),first=Bytes(raw[0]),between=Bytes(sep+pad),second=Bytes(raw[1]);
        byte[] data=Join(before,first,between,second,Bytes(tail));
        long[] starts={before.Length,before.Length+first.Length+between.Length};
        long[] ends={starts[0]+first.Length,starts[1]+second.Length};
        foreach(int stride in new[]{1,3,7,67,4093,65536}) {
            int calls=0;
            using(var s=new Pieces(data,stride)) {
                int count=CatalogJsonReader.Read(s,(ordinal,start,end,encoded)=>{
                    Check(ordinal==calls && ordinal<rows.Length,"0-based input order");
                    Check(start==starts[ordinal] && end==ends[ordinal],"exact raw byte boundaries including BOM, UTF8, whitespace");
                    Check(data[(int)start]==(byte)'{' && data[(int)end-1]==(byte)'}',"absolute slice characters");
                    if(ordinal==0)Check(s.Consumed<data.Length,"provisional row before full input buffered");
                    Check(encoded.SequenceEqual(CatalogMetadataAdapter.Encode(rows[ordinal])),"encoded bytes vs separately populated row");
                    Same(rows[ordinal],CatalogMetadataAdapter.Decode(encoded),"decoded/expected");
                    calls++;spans++;
                },CancellationToken.None);
                Check(count==Total(rows) && calls==rows.Length && s.Consumed==data.Length,"complete envelope validated including summary");
            }
        }
    }
    static void Reject(byte[] data,string label)
    {
        using(var s=new Pieces(data,31)) {
            try { CatalogJsonReader.Read(s,(i,a,b,v)=>{},CancellationToken.None); }
            catch(InvalidDataException){rejected++;return;}
        }
        throw new Exception("accepted invalid JSON: "+label);
    }
    static void Reject(string text,string label){Reject(Bytes(text),label);}
    static void Invalid()
    {
        string zero="{\"Candidates\":0,\"Items\":[]}";
        for(int i=0;i<zero.Length;i++)Reject(zero.Substring(0,i),"EOF empty document at "+i);
        foreach(string value in new[]{"","null","[]","{}","{\"Items\":[]}","{\"Candidates\":0}",
            "{\"Candidates\":0,\"IteMs\":[]}","{\"Candidates\":0,\"Items\":[],\"schema\":1}",
            "{\"Items\":[],\"\\u0049tems\":[],\"Candidates\":0}","{\"Candidates\":0,\"Candidates\":0,\"Items\":[]}",
            "{\"Candidates\":0,\"Items\":null}","{\"Candidates\":0,\"Items\":[null]}",
            "{\"Candidates\":0,\"Items\":[],}","{\"Candidates\":0,\"Items\":[,]}",
            "\uFEFF\uFEFF"+zero," \uFEFF"+zero,zero+"\uFEFF",zero+"\u00A0",zero+"\0",zero+"{}","//comment\n"+zero})
            Reject(value,"envelope mutation");
        foreach(string n in new[]{"01","-1","1.0","1e0","+1","null","false","\"0\"","100001","2147483648","18446744073709551616"})
            Reject("{\"Candidates\":"+n+",\"Items\":[]}","bad integer "+n);
        var r=Row(0);int nrow=Total(r);string raw=Json.Serialize(r),good=Envelope(raw,nrow);
        string[][] cases={
            new[]{"\"Name\":","\"N\\u0061me\":\"decoy\",\"Name\":"},new[]{"\"Name\":","\"name\":"},
            new[]{"\"Bytes\":5","\"Bytes\":9223372036854775808"},new[]{"\"Bytes\":5","\"Bytes\":5e0"},
            new[]{"\"Bytes\":5","\"Bytes\":\"5\""},new[]{"\"Bytes\":5","\"Bytes\":false"},
            new[]{"\"SourceOffset\":9007199254740993","\"SourceOffset\":-1"},new[]{"\"SourceOffset\":9007199254740993","\"SourceOffset\":\"9007199254740993\""},
            new[]{"\"SourceMapGroupsLimited\":false","\"SourceMapGroupsLimited\":0"},
            new[]{"\"SourceMapGroupsLimited\":false","\"SourceMapGroupsLimited\":False"},
            new[]{"\"SourceMapGroupsOmitted\":0","\"SourceMapGroupsOmitted\":2147483648"},
            new[]{"\"VolumeId\":","\"VolumeId\":\"duplicate\",\"Vol\\u0075meId\":"},
            new[]{"\"VolumeId\":","\"UnknownLocationMember\":"},
            new[]{"\"SourceSha256\":","\"SourceSha256\":null,\"SourceSha256\":"},
            new[]{"\"SourceSha256\":","\"FutureSourceSha256\":"},
            new[]{"\"Offset\":","\"Offset\":33,\"Offs\\u0065t\":"},new[]{"\"Offset\":","\"FutureOffset\":"},
            new[]{"\"Length\":5","\"Length\":0"},
            new[]{"\"QualityLabel\":null,",""},new[]{"\"Note\":","\"UnrecognizedNote\":"},
            new[]{"\"Note\":\"note-marker\"","\"Note\":null,\"Note\":\"x\""},
            new[]{"\"Note\":\"note-marker\"","\"Note\":[[[[]]]]"},
            new[]{"note-marker","\\x61"},new[]{"note-marker","\\uD83D"},new[]{"note-marker","\\uDE00"},
            new[]{"note-marker","\\uD83D\\u0041"},new[]{"note-marker","\\uD83Dz\\uDE00"},
            new[]{"note-marker","raw\nline"},new[]{"note-marker","\\u12Q4"}
        };
        foreach(string[] pair in cases)Reject(ReplaceOnce(good,pair[0],pair[1]),pair[0]+" → "+pair[1]);
        Reject(Envelope(raw,nrow-1),"fewer candidates than rows and aliases");
        Reject(Envelope(raw,nrow+1),"more candidates than rows and aliases");
        Reject(Envelope(raw+",",nrow),"trailing item comma");
        Reject(Envelope(raw+raw,nrow),"no comma between objects");
        Reject(ReplaceOnce(good,"\"Items\":[","\"Items\":"+new string('[',80)), "excess/nonschema depth");
        // Invalid encodings inside an otherwise valid field; never accept U+FFFD substitution.
        string[] pairParts=good.Split(new[]{"note-marker"},StringSplitOptions.None);
        Check(pairParts.Length==2,"single marker");
        foreach(var bad in new[]{new byte[]{0x80},new byte[]{0xC0,0xAF},new byte[]{0xE2,0x82},new byte[]{0xED,0xA0,0x80},
            new byte[]{0xF5,0x80,0x80,0x80},new byte[]{0xF4,0x90,0x80,0x80},new byte[]{0xFF},new byte[]{0xF0,0x9F,0x98}})
            Reject(Join(Bytes(pairParts[0]),bad,Bytes(pairParts[1])),"invalid UTF-8 field");
        byte[] full=Bytes(good);
        for(int i=1;i<full.Length;i+=13)Reject(full.Take(i).ToArray(),"partial nested item/envelope at byte "+i);
        for(int i=1;i<=5;i++)Reject(full.Take(full.Length-i).ToArray(),"short closing at "+i);
    }
    static void Limits()
    {
        var row=Row(0);string raw=Json.Serialize(row);int n=Total(row);
        // Exactly 65,536 decoded bytes, not UTF-16 code units. UTF-8 é occupies two bytes.
        row.Note=new string('é',32768);
        string atText=ReplaceOnce(raw,"note-marker",row.Note);
        Check(CatalogJsonReader.Read(new MemoryStream(Bytes(Envelope(atText,n)),false),(i,a,b,v)=>{
            Same(row,CatalogMetadataAdapter.Decode(v),"exact string cap");
        },CancellationToken.None)==n,"exact decoded text cap");
        Reject(Envelope(ReplaceOnce(atText,row.Note,row.Note+"a"),n),"decoded text cap + 1 byte");
        // Count raw whitespace inside the item; increasing one byte must change the outcome.
        int wanted=1024*1024;
        string atRaw="{"+new string(' ',wanted-Bytes(raw).Length)+raw.Substring(1);
        Check(Bytes(atRaw).Length==wanted,"independent raw item exact bound");
        Check(CatalogJsonReader.Read(new MemoryStream(Bytes(Envelope(atRaw,n)),false),(i,a,b,v)=>{
            Check(b-a==wanted,"raw byte bound recorded exactly");
        },CancellationToken.None)==n,"exact raw cap");
        Reject(Envelope("{ "+atRaw.Substring(1),n),"raw cap + 1 byte");
    }
    static void CancellationAndLateErrors()
    {
        var r=Row(0);var text=Json.Serialize(r);byte[] one=Bytes(Envelope(text,Total(r)));
        using(var token=new CancellationTokenSource()) {
            token.Cancel();int callbacks=0;
            try { CatalogJsonReader.Read(new MemoryStream(one,false),(i,a,b,v)=>callbacks++,token.Token); }
            catch(OperationCanceledException){Check(callbacks==0,"no rows before pre-cancel");goto next;}
            throw new Exception("pre-cancel ignored");
        }
        next:
        using(var token=new CancellationTokenSource()) {
            int callbacks=0;string extra=ReplaceOnce(text,"note-marker",new string('x',60000));
            using(var s=new Pieces(Bytes(Envelope(extra,Total(r))),127,read=>{if(read>=2000)token.Cancel();})) {
                bool canceled=false;
                try { CatalogJsonReader.Read(s,(i,a,b,v)=>callbacks++,token.Token); } catch(OperationCanceledException){canceled=true;}
                Check(canceled && callbacks==0,"cancel during long input, before first row");
            }
        }
        using(var token=new CancellationTokenSource()) {
            int callbacks=0;bool canceled=false;
            using(var s=new Pieces(Bytes(Envelope(text+","+text,2*Total(r))),1)) {
                try { CatalogJsonReader.Read(s,(i,a,b,v)=>{callbacks++;token.Cancel();},token.Token); } catch(OperationCanceledException){canceled=true;}
                Check(canceled && callbacks==1,"cancel in callback before another provisional row/finalization");
            }
        }
        foreach(string suffix in new[]{",\"Candidates\":2}",",\"Candidates\":3} trailing",",\"Candidates\":3,\"Items\":[]}",",\"Candidates\":3"}) {
            byte[] data=Bytes("{\"Items\":["+text+"]"+suffix);int calls=0;bool refused=false;
            using(var s=new Pieces(data,31))
                try{CatalogJsonReader.Read(s,(i,a,b,v)=>calls++,CancellationToken.None);}
                catch(InvalidDataException){refused=true;}
            Check(calls==1 && refused,"late invalid summary/EOF; callbacks not committed");
        }
        using(var seek=new MemoryStream(one,false)) {
            seek.Position=1;bool refused=false;
            try{CatalogJsonReader.Read(seek,(i,a,b,v)=>{},CancellationToken.None);}catch(ArgumentException){refused=true;}
            Check(refused,"seekable input must start at zero");
        }
    }
    static void WriterParity(string buildDir)
    {
        string dir=Directory.CreateDirectory(Path.Combine(buildDir,"owned-"+Guid.NewGuid().ToString("N"))).FullName;
        string fs=Path.Combine(dir,"filesystem"),files=Directory.CreateDirectory(Path.Combine(fs,"files")).FullName;
        string[] names={"Январь.txt","duplicate.txt","other.txt"};
        try {
            for(int i=0;i<3;i++)File.WriteAllBytes(Path.Combine(files,names[i]),Bytes(i<2?"fixed synthetic same bytes":"different fixture"));
            var built=RecoveryCatalog.Build(dir,CancellationToken.None,null);
            var expected=RecoveryCatalog.Load(dir);
            Check(built.Candidates==3 && expected.Candidates==3 && expected.Items.Count==2,"actual Build outputs 3 candidates/2 unique");
            Same(built,expected,"Build vs legacy Load");
            string index=Path.Combine(dir,"files-index.json");byte[] data=File.ReadAllBytes(index);string before=Sha(data);int calls=0;
            using(var s=new Pieces(data,7)){
                int result=CatalogJsonReader.Read(s,(i,a,b,v)=>{
                    Check(i==calls && i<expected.Items.Count,"writer ordering");var row=CatalogMetadataAdapter.Decode(v);
                    Same(expected.Items[i],row,"full legacy Load parity");Check(a>=0 && b>a && b<=data.Length,"writer slice bounds");
                    var fromSlice=Json.Deserialize<RecoveredItem>(Utf8.GetString(data,(int)a,(int)(b-a)));
                    Same(expected.Items[i],fromSlice,"original slice parsed with legacy serializer");calls++;spans++;
                },CancellationToken.None);
                Check(result==3 && calls==2 && before==Sha(File.ReadAllBytes(index)),"actual writer bytes unchanged");
            }
        } finally {
            // Delete only our own enumerated fixture products, then remove EMPTY directories.
            foreach(var n in names)File.Delete(Path.Combine(files,n));
            foreach(var n in new[]{"files-index.json","files-index.csv","Все файлы.html"}) File.Delete(Path.Combine(dir,n));
            Directory.Delete(files,false);Directory.Delete(fs,false);Directory.Delete(dir,false);
        }
    }
    public static int Main(string[] args)
    {
        if(args.Length!=1){Console.Error.WriteLine("Expected private build scratch directory.");return 2;}
        Suite("positive/offsets",Positive);Suite("strict negatives",Invalid);Suite("resource bounds",Limits);
        Suite("cancellation/late errors",CancellationAndLateErrors);Suite("actual writer parity",()=>WriterParity(args[0]));
        foreach(var failure in failures)Console.Error.WriteLine(failure);
        Console.WriteLine("CatalogJsonImportHoldout: checks="+checks+", scalar comparisons="+fields+
            ", rejected invalid documents="+rejected+", verified byte spans="+spans+", failed suites="+failures.Count);
        return failures.Count==0?0:1;
    }
}
