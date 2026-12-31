// Independent Wave 7: entirely synthetic memory sources; no physical media.
// --freeze prints the fixture and scenario hashes without running the implementation.
// --observe reports fairness rather than requiring it, for pinned-baseline measurement.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using UsbRecovery;
public static class ResumableCaptureWave7HoldoutTests {
    const int C=4194304, K=1024, Bound=4096, BlockBound=1024;
    const string FrozenManifest="658fc853cb922b3a28699cd049c6a431f2b0f137fdf5b1c8ec035c7b00afaa82";
    static int checks;static bool observe;static string root;
    sealed class Span { public long Offset,Length;public Span(long start,long size){Offset=start;Length=size;} }
    sealed class Case {
        public string Name;public int Sector,Size,Seed;public Span[] Permanent,Coarse;
        public Case(string name,int size,int sector,int seed,Span[] perm,Span[] coarse){Name=name;Size=size;Sector=sector;Seed=seed;Permanent=perm;Coarse=coarse;}
    }
    static readonly Case[] Cases={
        new Case("F1",C*3+27*512,512,177,new[]{new Span(64*K,2717*512L)},new[]{new Span(C+119*512,31*512),new Span(C*2+193*512,37*512),new Span(C*3+8*512,7*512)}),
        new Case("F2",C*4,512,53,new[]{new Span(7*512,4801*512L),new Span(C*2+27*512,53*512)},new[]{new Span(C+41*512,79*512),new Span(C*3+123*512,511*512)}),
        new Case("G4",C+71*4096,4096,913,new[]{new Span(C-4096,4096*2)},new[]{new Span(C+29*4096,5*4096)})
    };
    static void Check(bool b,string text){checks++;if(!b)throw new Exception(text);}
    static string Hash(byte[] bytes){using(var h=SHA256.Create())return BitConverter.ToString(h.ComputeHash(bytes)).Replace("-","").ToLowerInvariant();}
    static byte[] Data(Case c){
        byte[] bytes=new byte[c.Size];uint x=unchecked((uint)c.Seed);
        for(int i=0;i<bytes.Length;i++){x^=x<<13;x^=x>>17;x^=x<<5;bytes[i]=(byte)(x>>24);}
        // Legitimate source zeros must not be confused with placeholder zeros.
        Array.Clear(bytes,c.Size-c.Sector,c.Sector);
        return bytes;
    }
    static bool Overlap(long pos,long count,Span range){return pos<range.Offset+range.Length&&range.Offset<pos+count;}
    static string Describe(Case c){
        return String.Join("|",new[]{c.Name,c.Size.ToString(),c.Sector.ToString(),c.Seed.ToString(),Hash(Data(c)),
            String.Join(",",c.Permanent.Select(r=>r.Offset+":"+r.Length)),String.Join(",",c.Coarse.Select(r=>r.Offset+":"+r.Length))});
    }
    sealed class TraceSource:MemoryStream {
        readonly Case c;readonly Span[] perm,coarse; readonly bool[] observed; public bool Late;public int Attempts,Writes,SectorAttempts,BlockAttempts;public long BlockBytes;
        public readonly HashSet<long> LateSuccess=new HashSet<long>();public readonly HashSet<long> Retried=new HashSet<long>();public readonly HashSet<long> Repeated=new HashSet<long>();
        public TraceSource(Case c,byte[] source,bool[] known,Span[] p,Span[] f):base(source,false){this.c=c;perm=p;coarse=f;observed=known;}
        public override int Read(byte[] b,int at,int count){
            long off=Position;
            if(Late){
                // If future algorithm uses bounded batch retries instead of sectors,
                // account the entire requested extent, not only successful reads.
                Attempts+=count/c.Sector;
                if(count==c.Sector)SectorAttempts++;else{Check(count>c.Sector&&count<=65536&&count%c.Sector==0,"block geometry");BlockAttempts++;BlockBytes+=count;}
                for(long p=off;p<off+count;p+=c.Sector){if(!Retried.Add(p))Repeated.Add(p);}
            }
            if(perm.Any(r=>Overlap(off,count,r))||count>c.Sector&&coarse.Any(r=>Overlap(off,count,r)))throw new IOException("synthetic read failure");
            int n=base.Read(b,at,count);
            for(long p=off;p<off+n;p+=c.Sector){observed[p/c.Sector]=true;if(Late)LateSuccess.Add(p);}
            return n;
        }
        public override void Write(byte[] b,int at,int count){Writes++;throw new IOException("source write forbidden");}
    }
    static void Verify(Case c,byte[] src,bool[] known,ResumableCaptureResult result,string image,string head,string map){
        byte[] output=File.ReadAllBytes(image);Check(output.Length==src.Length,"full-size image");
        bool[] missing=new bool[known.Length];long prev=0,sum=0;
        foreach(var r in result.Ranges){
            Check(r.Offset>=prev&&r.Offset%c.Sector==0&&r.Length>0&&r.Length%c.Sector==0&&r.Offset<=c.Size-r.Length,"sorted non-overlapping in-bounds ranges");prev=r.Offset+r.Length;sum+=r.Length;
            for(long at=r.Offset;at<prev;at+=c.Sector)missing[at/c.Sector]=true;
        }
        Check(sum==result.UnreadBytes,"range total");Check(result.CopiedBytes==c.Size,"copy total");
        // Source sample reads do NOT prove bytes were copied. Every unmarked
        // sector must match and every unobserved one must be reported missing.
        for(int sector=0;sector<missing.Length;sector++){
            if(!missing[sector])Check(known[sector],"copied sector was not ever read");
            int at=sector*c.Sector;
            for(int i=0;i<c.Sector;i++)if(output[at+i]!=(missing[sector]?(byte)0:src[at+i]))throw new Exception("unknown range not zero-filled or known bytes changed");
        }
        Check(result.Sha256==Hash(output),"independent SHA");
        var j=new JavaScriptSerializer().Deserialize<Dictionary<string,object>>(File.ReadAllText(map));
        Check(Convert.ToInt64(j["size"])==c.Size&&Convert.ToInt64(j["copied"])==c.Size&&Convert.ToInt64(j["unreadBytes"])==sum,"map totals agree");
        Check(Convert.ToString(j["status"])==(sum==0?"complete":"complete_with_read_errors"),"map status tracks missing");
        var ranges=new JavaScriptSerializer().ConvertToType<List<ResumableRange>>(j["ranges"]);
        Check(ranges.Count==result.Ranges.Count&&ranges.Zip(result.Ranges,(a,b)=>a.Offset==b.Offset&&a.Length==b.Length).All(x=>x),"map equals returned ranges");
        var proof=ResumableCapture.VerifyCompletedImage(head,image,CancellationToken.None);
        Check(proof.Sha256==result.Sha256&&proof.UnreadBytes==sum&&proof.Ranges.Count==result.Ranges.Count&&proof.Ranges.Zip(result.Ranges,(a,b)=>a.Offset==b.Offset&&a.Length==b.Length).All(x=>x),"journal replay retains exact map");
    }
    static bool IsMissing(ResumableCaptureResult r,long p){return r.Ranges.Any(x=>p>=x.Offset&&p<x.Offset+x.Length);}
    static void Run(Case c) {
        string work=Path.Combine(root,c.Name);Directory.CreateDirectory(work);
        string image=Path.Combine(work,"usb.dd.partial"),head=Path.Combine(work,"head.json"),map=Path.Combine(work,"usb.dd.read-errors.json");
        byte[] src=Data(c);string sha=Hash(src);var known=new bool[c.Size/c.Sector];
        string identity="W7-HOLDOUT:"+c.Name;
        // First pass must establish full durable coarse map, then permit bounded repair.
        ResumableCaptureResult initial;
        using(var input=new TraceSource(c,src,known,c.Permanent,c.Coarse)){
            initial=ResumableCapture.Copy(input,image,c.Size,c.Sector,identity,head,map,CancellationToken.None,
                (a,b)=>{if(a==b)input.Late=true;},()=>true,false,true,true);
            Check(input.Writes==0,"read-only stream");Check(input.SectorAttempts<=Bound&&input.BlockAttempts<=BlockBound&&input.BlockBytes<=64L*1024*1024,"bounded single-sector and grouped retry work");
            Check(input.LateSuccess.All(p=>!IsMissing(initial,p)),"successful retry bytes become known");
            Console.WriteLine(c.Name+" late-attempts "+input.Attempts+" unique "+input.Retried.Count+" sector_attempts "+input.SectorAttempts+" block_attempts "+input.BlockAttempts+" block_bytes "+input.BlockBytes+" unread "+initial.UnreadBytes+" sha "+initial.Sha256);
        }
        Verify(c,src,known,initial,image,head,map);
        Check(c.Permanent.All(range=>Enumerable.Range(0,(int)(range.Length/c.Sector)).All(n=>IsMissing(initial,range.Offset+n*c.Sector))),"no apparent recovery of permanently inaccessible sectors");
        foreach(var region in c.Coarse){
            int regained=Enumerable.Range(0,(int)(region.Length/c.Sector)).Count(n=>!IsMissing(initial,region.Offset+n*c.Sector));
            Console.WriteLine(c.Name+" region "+region.Offset+" exact recovered "+regained+" / "+region.Length/c.Sector);
            if(!observe)Check(regained>0,"later recoverable area starved by early unreadable sectors: "+c.Name+" at "+region.Offset);
        }
        Check(!IsMissing(initial,c.Size-c.Sector),"real zero source sector remains known");
        // Reopening now-readable coarse/one late permanent region is bounded,
        // retains the already-durable bytes, and never shrinks the known set.
        var remaining=c.Permanent.Take(1).ToArray();
        ResumableCaptureResult resumed;
        using(var input=new TraceSource(c,src,known,remaining,new Span[0])){
            resumed=ResumableCapture.Copy(input,image,c.Size,c.Sector,identity,head,map,CancellationToken.None,
                (a,b)=>{if(a==b)input.Late=true;},()=>true,true,true,true);
            Check(input.Writes==0&&input.SectorAttempts<=Bound&&input.BlockAttempts<=BlockBound&&input.BlockBytes<=64L*1024*1024,"bounded read-only resume");
            Check(input.LateSuccess.All(p=>!IsMissing(resumed,p)),"successful resume bytes become known");
            Check(input.Retried.All(p=>IsMissing(initial,p)),"retry does not reread known payload sectors (identity sampling separate)");
        }
        Verify(c,src,known,resumed,image,head,map);
        Check(resumed.ResumedBytes==c.Size&&resumed.UnreadBytes<=initial.UnreadBytes,"durable resume only removes holes");
        foreach(var x in resumed.Ranges)for(long p=x.Offset;p<x.Offset+x.Length;p+=c.Sector)Check(IsMissing(initial,p),"no new hole on resume");
        Check(Hash(src)==sha,"original synthetic byte buffer unchanged");
        Console.WriteLine(c.Name+" resumed unread "+resumed.UnreadBytes+" sha "+resumed.Sha256);
    }
    #if FILE_EVIDENCE_QA
    static readonly JavaScriptSerializer Json=new JavaScriptSerializer{MaxJsonLength=4*1024*1024};
    static Dictionary<string,object> FullMap(object unread, object ranges){return new Dictionary<string,object>{{"status","complete_with_read_errors"},{"size",4096},{"copied",4096},{"unreadBytes",unread},{"ranges",ranges}};}
    static object Row(object off,object len){return new Dictionary<string,object>{{"Offset",off},{"Length",len}};}
    static void WriteJson(string path,object row){File.WriteAllText(path,Json.Serialize(row),new UTF8Encoding(false));}
    static void MapCase(string id,Dictionary<string,object> map,bool unsafeMap,long? expected,bool changedBinding=false,long? captureUnread=null,bool oversized=false) {
        string work=Path.Combine(root,id);Directory.CreateDirectory(work);
        string image=Path.Combine(work,"usb.dd"),mapPath=Path.Combine(work,"source-read-errors.json");
        var raw=new byte[4096];for(int i=0;i<raw.Length;i++)raw[i]=(byte)(i*13+1);File.WriteAllBytes(image,raw);
        string hash=Hash(raw);
        if(oversized)map["note"]=new string('x',2*1024*1024);
        WriteJson(mapPath,map);
        string mapHash=changedBinding?new string('f',64):Hash(File.ReadAllBytes(mapPath));
        WriteJson(Path.Combine(work,RecoverySession.FileName),new{Schema=1,SourceSha256=hash,SourceBytes=raw.Length,ReadMapSha256=mapHash});
        if(captureUnread.HasValue)WriteJson(Path.Combine(work,"source-image.json"),new{status="complete_with_read_errors",size=raw.Length,sha256=hash,unreadBytes=captureUnread.Value});
        // Existing user-facing path: recovered candidate receives the FileEvidence assessment.
        string itemPath="containers/synthetic.bin";byte[] payload=raw.Skip(1536).Take(512).ToArray();
        WriteJson(Path.Combine(work,"container-search.json"),new{files=new[]{new{path=itemPath,offset=1536,bytes=payload.Length}}});
        var evidence=FileEvidence.Load(work);var item=new RecoveredItem{Path=itemPath,Bytes=payload.Length,Sha256=Hash(payload),Quality="unverified",IntegrityDetail="",Status=""};
        evidence.Apply(item);
        bool gotUnsafe=FileEvidence.HasUnreadSource(work,image);
        bool ok=gotUnsafe==unsafeMap&&evidence.HasReadErrors==unsafeMap&&item.UnreadBytes==expected;
        if(expected==null&&unsafeMap)ok=ok&&evidence.Unread.Count==0;
        Console.WriteLine(id+" expected "+(expected.HasValue?expected.ToString():"unknown")+" got "+(item.UnreadBytes.HasValue?item.UnreadBytes.ToString():"unknown")+" unsafe "+gotUnsafe+" ranges "+evidence.Unread.Count+" "+(ok?"PASS":"FAIL"));
        if(!observe)Check(ok,"invalid map cannot certify exact overlap: "+id);
        Check(Hash(File.ReadAllBytes(image))==hash,"map assessment preserves image");
    }
    static void Maps(){
        MapCase("map-positive",FullMap(129,new[]{Row(1677,129)}),true,129,captureUnread:129);
        MapCase("map-overlap-legacy",new Dictionary<string,object>{{"unreadBytes",129},{"ranges",new[]{Row(1677,129),Row(1677,129)}}},true,129);
        MapCase("map-malformed-member",FullMap(129,new object[]{Row(1677,129),"not-a-range"}),true,null);
        MapCase("map-decimal-member",FullMap(129,new[]{Row(1677.2m,129)}),true,null);
        MapCase("map-string-length",FullMap(129,new[]{Row(1677,"129")}),true,null);
        MapCase("map-outside-image",FullMap(129,new[]{Row(4001,129)}),true,null);
        MapCase("map-hash-conflict",FullMap(129,new[]{Row(1677,129)}),true,null,changedBinding:true);
        MapCase("map-capture-conflict",FullMap(129,new[]{Row(1677,129)}),true,null,captureUnread:130);
        MapCase("map-size-limit",FullMap(129,new[]{Row(1677,129)}),true,null,oversized:true);
        var clean=FullMap(0,new object[0]);clean["status"]="complete";MapCase("map-clean",clean,false,null);MapCase("map-clean-stale-binding",clean,true,null,changedBinding:true);MapCase("map-clean-capture-conflict",clean,true,null,captureUnread:130);
        var invalid=FullMap(0,new object[]{false});invalid["status"]="complete";MapCase("map-nonobject-empty",invalid,true,null);
        var boolCount=FullMap(false,new object[0]);boolCount["status"]="complete";MapCase("map-false-zero",boolCount,true,null);
        var objectRanges=FullMap(0,new Dictionary<string,object>());objectRanges["status"]="complete";MapCase("map-dictionary-empty",objectRanges,true,null);
    }
    #endif
    public static int Main(string[] args) {
        try {
            string desc=String.Join("\n",Cases.Select(Describe));
            var manifest=Hash(Encoding.ASCII.GetBytes(desc));
            Check(manifest==FrozenManifest,"fixture generator changed after blind freeze");
            Console.WriteLine("manifest "+manifest);
            if(args.Contains("--freeze")){Console.WriteLine(desc);return 0;}
            observe=args.Contains("--observe");
            string project=Directory.GetCurrentDirectory();
            root=Path.Combine(project,".build","w7-capture-holdout-"+Guid.NewGuid().ToString("N").Substring(0,8));
            Directory.CreateDirectory(root);
            if(!args.Contains("--maps-only"))foreach(var c in Cases)Run(c);
            #if FILE_EVIDENCE_QA
            Maps();
            #else
            Check(!args.Contains("--maps-only"),"compile with FILE_EVIDENCE_QA for map tests");
            #endif
            Console.WriteLine("PASS "+checks+" checks; independent generated data capture/unknown ranges/resume, synthetic streams only");
            return 0;
        }catch(Exception e){Console.Error.WriteLine(e);return 1;}
    }
}
