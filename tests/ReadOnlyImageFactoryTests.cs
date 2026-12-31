using System;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Net;
using System.Runtime.Serialization;
using System.Security.Cryptography;
using System.Text;
using UsbRecovery;

// Ordinary synthetic files only; never starts a listener or touches a device.
// Independently compares the extracted factory with the old reader routing.
public static class ReadOnlyImageFactoryTests
{
    static int checks,openFailures,emptyRecognized;
    static bool webConstructorAvailable=HttpListener.IsSupported;
    static readonly byte[] E01Sig={0x45,0x56,0x46,0x09,0x0d,0x0a,0xff,0,1,1,0,0,0};
    static void Check(bool success,string label){checks++;if(!success)throw new Exception(label);}
    static string Hash(string path){using(var input=File.OpenRead(path))using(var sha=SHA256.Create())return Convert.ToBase64String(sha.ComputeHash(input));}
    static void Be32(byte[] data,int at,uint n){data[at]=(byte)(n>>24);data[at+1]=(byte)(n>>16);data[at+2]=(byte)(n>>8);data[at+3]=(byte)n;}
    static byte[] WithBadVhdFooter(byte[] prefix)
    {
        var footer=new byte[512];Encoding.ASCII.GetBytes("conectix").CopyTo(footer,0);
        Be32(footer,8,2);Be32(footer,12,0x00010000);
        Be32(footer,44,512);Be32(footer,52,512);
        Be32(footer,60,99); // Valid recognition checksum, unsupported disk type.
        Be32(footer,64,VhdImageReader.ComputeFooterChecksum(footer));
        byte[] image=new byte[prefix.Length+footer.Length];prefix.CopyTo(image,0);footer.CopyTo(image,prefix.Length);
        return image;
    }
    static string Write(string root,string name,byte[] content){string path=Path.Combine(root,name);File.WriteAllBytes(path,content);return path;}
    static Type ReaderType(ReadOnlyImageKind kind)
    {
        switch(kind){
            case ReadOnlyImageKind.E01:return typeof(E01ImageReader);
            case ReadOnlyImageKind.Vhd:return typeof(VhdImageReader);
            case ReadOnlyImageKind.Vhdx:return typeof(VhdxImageReader);
            case ReadOnlyImageKind.Vmdk:return typeof(VmdkImageReader);
            case ReadOnlyImageKind.Aff4:return typeof(Aff4ImageReader);
            case ReadOnlyImageKind.Qcow2:return typeof(Qcow2ImageReader);
            default:return typeof(FileStream);
        }
    }
    // Literal former OpenImageStream routing, deliberately not using factory.
    static Stream Legacy(string path)
    {
        if(E01ImageReader.IsE01File(path))return E01ImageReader.Open(path);
        if(VhdImageReader.IsVhdFile(path))return VhdImageReader.Open(path);
        if(VhdxImageReader.IsVhdxFile(path))return VhdxImageReader.Open(path);
        if(VmdkImageReader.IsVmdkFile(path))return VmdkImageReader.Open(path);
        if(Aff4ImageReader.IsAff4File(path))return Aff4ImageReader.Open(path);
        if(Qcow2ImageReader.IsQcow2File(path))return Qcow2ImageReader.Open(path);
        return new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite);
    }
    sealed class Observation
    {
        public Type Reader,Error;public long Length;public bool Writable;
    }
    static Observation Observe(Func<Stream> open)
    {
        try{
            using(var stream=open())return new Observation{Reader=stream.GetType(),Length=stream.Length,Writable=stream.CanWrite};
        }catch(TargetInvocationException ex){return new Observation{Error=ex.InnerException.GetType()};}
        catch(Exception ex){return new Observation{Error=ex.GetType()};}
    }
    static void Same(Observation expected,Observation actual,string label)
    {
        Check(expected.Error==actual.Error && expected.Reader==actual.Reader &&
            expected.Length==actual.Length && expected.Writable==actual.Writable,label);
    }
    static long Display(LocalWebServer form)
    {return (long)typeof(LocalWebServer).GetField("imageSize",BindingFlags.Instance|BindingFlags.NonPublic).GetValue(form);}
    static Stream WebOpen(LocalWebServer form)
    {return (Stream)typeof(LocalWebServer).GetMethod("OpenImageStream",BindingFlags.Instance|BindingFlags.NonPublic).Invoke(form,null);}
    static LocalWebServer WebInstanceForStreamOnly(string path)
    {
        // HttpListener itself can be unsupported on a test host. This
        // synthetic instance exercises only the actual private pure routing
        // method, never Start/Stop/Dispose or any network state.
        var web=(LocalWebServer)FormatterServices.GetUninitializedObject(typeof(LocalWebServer));
        typeof(LocalWebServer).GetField("imagePath",BindingFlags.Instance|BindingFlags.NonPublic).SetValue(web,path);
        return web;
    }
    static void CompareWeb(string path,string output,long expected,Observation old)
    {
        if(webConstructorAvailable){
            LocalWebServer web=null;
            try{web=new LocalWebServer(path,output,49152);}
            catch(PlatformNotSupportedException){webConstructorAvailable=false;}
            if(web!=null)using(web){
                Check(Display(web)==expected,"Web display agrees: "+Path.GetFileName(path));
                Same(old,Observe(()=>WebOpen(web)),"actual Web stream routing");
                return;
            }
        }
        // Do not claim constructor/display checks when HTTP.sys is unavailable.
        Same(old,Observe(()=>WebOpen(WebInstanceForStreamOnly(path))),"actual Web stream routing without listener");
    }
    static void Compare(string path,ReadOnlyImageKind kind,string output)
    {
        string digest=Hash(path);
        Check(ReadOnlyImageFactory.Detect(path)==kind,"probe order: "+Path.GetFileName(path));
        var old=Observe(()=>Legacy(path));
        var current=Observe(()=>ReadOnlyImageFactory.OpenRead(path));
        Same(old,current,"read behavior: "+Path.GetFileName(path));
        long expected=old.Error==null?old.Length:new FileInfo(path).Length;
        Check(ReadOnlyImageFactory.ProbeDisplayLength(path)==expected,"display size: "+Path.GetFileName(path));
        if(kind!=ReadOnlyImageKind.Raw){
            if(old.Error!=null)openFailures++;
            else {
                Check(old.Reader==ReaderType(kind)&&!current.Writable,"recognized input stays in reader");
                if(old.Length==0)emptyRecognized++;
            }
        }
        // Verify the actual Web UI constructor and private stream entrypoint
        // without listening on a port or relying on a duplicated test adapter.
        CompareWeb(path,output,expected,old);
        Check(Hash(path)==digest,"source bytes unchanged");
    }

    public static int Main(string[] args)
    {
        string repo=Path.GetFullPath(args.Length==0?Directory.GetCurrentDirectory():args[0]);
        string root=Path.Combine(repo,".build","readonly-image-factory-"+Guid.NewGuid().ToString("N").Substring(0,8));
        Directory.CreateDirectory(root);
        string output=Path.Combine(root,"output");Directory.CreateDirectory(output);
        // Extension is not a detection rule: preserved raw behavior.
        byte[] rawData=new byte[2048];for(int i=0;i<rawData.Length;i++)rawData[i]=(byte)(i%251);
        string raw=Write(root,"unrecognized.vhdx",rawData);
        Compare(raw,ReadOnlyImageKind.Raw,output);
        using(var stream=ReadOnlyImageFactory.OpenRead(raw)){
            Check(stream is FileStream && stream.CanSeek && !stream.CanWrite,"raw is read-only");
            stream.Position=710;Check(stream.ReadByte()==rawData[710],"raw bytes unchanged");
            // FileShare.ReadWrite is intentional legacy policy for RAW; do
            // not actually write even to the synthetic source.
            using(var sharing=new FileStream(raw,FileMode.Open,FileAccess.ReadWrite,FileShare.ReadWrite))
                Check(sharing.Length==rawData.Length,"former raw sharing mode retained");
        }

        string e01=Write(root,"recognized-bare.e01",E01Sig);
        Compare(e01,ReadOnlyImageKind.E01,output);
        string vhd=Write(root,"recognized-bad.vhd",WithBadVhdFooter(new byte[512]));
        Compare(vhd,ReadOnlyImageKind.Vhd,output);
        byte[] vx=new byte[65536];Encoding.ASCII.GetBytes("vhdxfile").CopyTo(vx,0);
        string vhdx=Write(root,"recognized-bad.vhdx",vx);
        Compare(vhdx,ReadOnlyImageKind.Vhdx,output);
        byte[] vd=new byte[512];Encoding.ASCII.GetBytes("KDMV").CopyTo(vd,0);
        string vmdk=Write(root,"recognized-bad.vmdk",vd);
        Compare(vmdk,ReadOnlyImageKind.Vmdk,output);
        string aff=Path.Combine(root,"recognized-empty.aff4");
        using(var file=new FileStream(aff,FileMode.CreateNew,FileAccess.ReadWrite))
        using(var zip=new ZipArchive(file,ZipArchiveMode.Create))
        using(var entry=zip.CreateEntry("information.turtle").Open())
            entry.WriteByte((byte)'\n');
        Compare(aff,ReadOnlyImageKind.Aff4,output);
        byte[] qc=new byte[72];new byte[]{0x51,0x46,0x49,0xfb}.CopyTo(qc,0);
        string qcow=Write(root,"recognized-bad.qcow2",qc);
        Compare(qcow,ReadOnlyImageKind.Qcow2,output);

        // Files deliberately matching two existing probes. The old order
        // is not an optimization hint: E01 > VHD > VHDX > VMDK > AFF4 > QCOW2.
        byte[] bothE=new byte[512];E01Sig.CopyTo(bothE,0);
        string eV=Write(root,"overlap-e01-vhd.bin",WithBadVhdFooter(bothE));
        Check(E01ImageReader.IsE01File(eV)&&VhdImageReader.IsVhdFile(eV),"overlapping probes genuinely match");
        Compare(eV,ReadOnlyImageKind.E01,output);
        string vX=Write(root,"overlap-vhd-vhdx.bin",WithBadVhdFooter(vx));
        Check(VhdImageReader.IsVhdFile(vX)&&VhdxImageReader.IsVhdxFile(vX),"VHD and VHDX overlap");
        Compare(vX,ReadOnlyImageKind.Vhd,output);
        string vQ=Write(root,"overlap-vhd-qcow.bin",WithBadVhdFooter(qc));
        Check(VhdImageReader.IsVhdFile(vQ)&&Qcow2ImageReader.IsQcow2File(vQ),"VHD and QCOW2 overlap");
        Compare(vQ,ReadOnlyImageKind.Vhd,output);

        // Missing and malformed paths do not acquire a new implicit fallback.
        string missing=Path.Combine(root,"missing.raw");
        CompareWeb(missing,output,0,Observe(()=>Legacy(missing)));
        Check(openFailures>0,"at least one recognized container rejected by its existing reader");
        if(!webConstructorAvailable)Console.WriteLine("SKIP actual Web constructor/display: HttpListener unsupported on this host; tested stream entrypoint without listener.");
        Console.WriteLine("PASS ReadOnlyImageFactory: {0} checks; recognized open failures={1}, recognized empty legacy reads={2}; exact dispatch, display fallback, real Web entrypoint, overlapping probes and read-only synthetic input.",checks,openFailures,emptyRecognized);
        return 0;
    }
}
