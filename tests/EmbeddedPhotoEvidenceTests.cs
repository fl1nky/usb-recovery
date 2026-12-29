using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using UsbRecovery;

// Source confidence test with synthetic manifest and actual observed file hash.
// No claim of byte identity with an unknown original; no source device.
public static class EmbeddedPhotoEvidenceTests
{
    static void Check(bool ok,string detail)
    {
        if(!ok)throw new Exception(detail);
    }
    static string Hash(byte[] bytes)
    {
        using(var sha=SHA256.Create())return BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-","").ToLowerInvariant();
    }
    static RecoveredItem Item(string path,byte[] data,string quality)
    {
        return new RecoveredItem{Path=path,Name=Path.GetFileName(path),Bytes=data.Length,Sha256=Hash(data),
            Quality=quality,QualityLabel=quality,Status="candidate",IntegrityDetail="decoder",Note="candidate"};
    }
    public static void Main(string[] args)
    {
        string root=Path.Combine(args.Length==0?Path.GetTempPath():Path.GetFullPath(args[0]),"USB-Recovery-embedded-evidence-"+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try{
            byte[] data={1,2,3,4,5};
            const string path="extra-photos/offset-0000000000000100.jpg";
            const string png="extra-photos/offset-0000000000000200.png";
            const string legacy="extra-photos/legacy.jpg", unknown="extra-photos/unknown.jpg";
            string sha=Hash(data);
            RecoveryCore.SaveJson(Path.Combine(root,"extra-photo-search.json"),new{
                files=new object[]{
                    new{path=path,offset=100,size=data.Length,sha256=sha,method="byte-offset-structural",check="JPEG markers and EOI"},
                    new{path=png,offset=200,size=data.Length,sha256=sha,method="byte-offset-structural",check="PNG chunks and CRC32"},
                    new{path=legacy,offset=300,size=data.Length},
                    new{path=unknown,offset=400,size=data.Length,sha256=sha,method="byte-offset-structural",check="JPEG custom"}}
            });
            var ev=FileEvidence.Load(root);
            Check(ev.For(path).VerifiedSha256==sha&&ev.For(path).VerifiedBytes==data.Length,"JPEG signature proof not bound");
            Check(ev.For(png).VerificationStatus=="embedded_png_chunks_crc","Wrong format proof");
            var item=Item(path,data,"decoded");ev.Apply(item);
            Check(item.Quality=="decoded"&&item.QualityLabel.Contains("полнота неизвестна"),"Decoder status shouldn't claim original");
            Check(item.IntegrityDetail.Contains("не с исходным оригиналом"),"Must expose evidence distinction");
            Check(item.SourceRanges.Count==1&&item.SourceRanges[0].Offset==100,"Must retain reported extent");
            Check(item.OriginalLocations.Count==0&&item.OriginalPath==null,"No original path proof");
            item=Item(png,data,"unverified");ev.Apply(item);
            Check(item.Quality=="structural_candidate"&&item.QualityLabel.Contains("CRC"),"Format-only CRC");
            item=Item(path,data,"damaged");ev.Apply(item);
            Check(item.Quality=="damaged"&&item.QualityLabel=="damaged","Damage must take precedence");
            item=Item(path,new byte[]{1,2,3,4,6},"decoded");ev.Apply(item);
            Check(item.Quality=="changed"&&item.SourceRanges.Count==0,"Same-size changed candidate must not keep proof");
            item=Item(path,new byte[]{1,2,3},"decoded");ev.Apply(item);
            Check(item.Quality=="changed"&&item.SourceRanges.Count==0,"Truncated candidate must not keep proof");
            foreach(string old in new[]{legacy,unknown}){
                item=Item(old,data,"unverified");ev.Apply(item);
                Check(item.Quality=="unverified"&&item.SourceRanges.Count==1,"Legacy mapping lost or incorrectly upgraded");
                Check(item.IntegrityDetail.Contains("не связывает структурную проверку"),"Legacy/unknown explicit uncertainty required");
            }
            Console.WriteLine("PASS embedded photo evidence: format check bound to extraction bytes, legacy, changed, damaged");
        }finally{
            File.Delete(Path.Combine(root,"extra-photo-search.json")); Directory.Delete(root);
        }
    }
}
