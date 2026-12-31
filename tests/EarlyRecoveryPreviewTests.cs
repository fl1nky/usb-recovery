// Synthetic files only. No raw disks, drive discovery, shell handlers, or visible windows.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using UsbRecovery;

static class EarlyRecoveryPreviewTests
{
    const BindingFlags Internal = BindingFlags.Instance | BindingFlags.NonPublic;
    const BindingFlags Static = BindingFlags.Static | BindingFlags.NonPublic;
    static readonly Type Window = typeof(RecoveryForm).Assembly.GetType("UsbRecovery.EarlyPreviewWindow",true);
    static readonly string Hash = new string('a',64);
    static int checks;
    static void Check(bool ok,string name) { checks++; if (!ok) throw new Exception(name); }
    static string Digest(byte[] bytes) { using(var h=SHA256.Create()) return BitConverter.ToString(h.ComputeHash(bytes)).Replace("-","").ToLowerInvariant(); }
    static string DirectoryNew(string parent,string child) { return Directory.CreateDirectory(Path.Combine(parent,child)).FullName; }
    static SessionArtifact Art(string path,long bytes) { return new SessionArtifact {Path=path, Bytes=bytes, Sha256=Hash}; }
    static EarlyPreviewSample[] Select(string key,string state,int count,params SessionArtifact[] artifacts)
    {
        var stage=new SessionStage {Key=key,Status=state,Candidates=count,Artifacts=artifacts.ToList()};
        return (EarlyPreviewSample[])typeof(EarlyPreviewSample).GetMethod("Select",Static).Invoke(null,new object[]{stage});
    }
    static RecoveryPreview Read(string root,EarlyPreviewSample sample,CancellationToken cancel)
    {
        try { return (RecoveryPreview)Window.GetMethod("ReadSample",Static).Invoke(null,new object[]{root,sample,cancel}); }
        catch(TargetInvocationException ex){throw ex.InnerException;}
    }
    static T Field<T>(object target,string field) {return (T)target.GetType().GetField(field,Internal).GetValue(target);}
    static void Set(object target,string key,object value){target.GetType().GetField(key,Internal).SetValue(target,value);}
    static void Guardrails()
    {
        foreach(string s in new[]{"running","incomplete","cancelled","failed","skipped",""}) Check(Select("fat",s,1,Art("filesystem/files/a.txt",1)).Length==0,"stage must be durably complete: "+s);
        Check(Select("fat","complete",0,Art("filesystem/files/a.txt",1)).Length==0,"no candidates published");
        foreach(string s in new[]{"filesystem/files/../report.txt","filesystem/files/x/../../source.txt","filesystem/files//a.txt",
            "C:/Windows/a.txt","/filesystem/files/a.txt","filesystem/files\\a.txt","filesystem/files/a.txt:payload.txt","filesystem/files/a.txt.partial",
            "filesystem/files/NUL.txt","filesystem/files/x/CoM¹.TXT","filesystem/files/a.. /b.txt","filesystem/files/. /b.txt",
            "filesystem/files/a.exe","filesystem/files/a.pdf","filesystem/files/a.html","filesystem/report.txt","filesystem/files/a.json"})
            Check(Select("fat","complete",1,Art(s,9)).Length==0,"reject unsafe or unsupported file: "+s);
        Check(Select("text","complete",1,Art("extra-photos/a.png",2)).Length==0,"stage-specific output only");
        Check(Select("partitions","complete",1,Art("text-fragments/hi.txt",4)).Length==0,"partition metadata excluded");
        Check(Select("text","complete",1,Art("text-fragments/a.txt",128*1024+1)).Length==0,"cap text length");
        Check(Select("photos","complete",1,Art("extra-photos/a.png",8*1024*1024+1)).Length==0,"cap image length");
        Check(Select("photos","complete",1,Art("extra-photos/a.png",0)).Length==0,"skip empty payloads");
        var bad=Art("text-fragments/a.txt",7); bad.Sha256="not a checksum";
        Check(Select("text","complete",1,bad).Length==0,"valid evidence required");
        var keep=Art("text-fragments/a.txt",8);
        var selected=Select("text","complete",1,keep)[0];keep.Path="changed";keep.Bytes=0;keep.Sha256="";
        Check(selected.RelativePath=="text-fragments/a.txt" && selected.Sha256==Hash && selected.Bytes==8,"snapshot independent of inventory");
        var many=Enumerable.Range(0,51).Select(n=>Art("extra-photos/f"+n+".jpg",4)).ToArray();
        Check(Select("photos","complete",many.Length,many).Select(x=>x.RelativePath).SequenceEqual(many.Take(4).Select(x=>x.Path)),"four references per completed stage, in order");
        var rejected=Art("extra-photos/file.exe",4);
        var distant=Enumerable.Repeat(rejected,100001).ToArray();
        distant[2048]=Art("extra-photos/outside.png",2);
        Check(Select("photos","complete",100001,distant).Length==0,"bounded to first 2048 metadata records, not a 100k-file index");
        distant[2047]=Art("extra-photos/inside.png",2);
        Check(Select("photos","complete",100001,distant).Length==1,"2048 boundary is inclusive in count");
    }

    static void PictureAndMismatch(string directory)
    {
        var root=DirectoryNew(directory,"separate samples"); var file=Path.Combine(DirectoryNew(root,"extra-photos"),"pattern.png");
        using(var b=new Bitmap(4,4)) { b.SetPixel(1,1,Color.Red); b.Save(file,ImageFormat.Png); }
        var original=File.ReadAllBytes(file);
        var art=Art("extra-photos/pattern.png",original.Length);art.Sha256=Digest(original);
        var sample=Select("photos","complete",1,art)[0];
        var preview=Read(root,sample,CancellationToken.None);
        using(preview.Image){Check(preview.Image!=null && preview.Image.Width==4 && preview.Image.Height==4,"decoded bounded thumbnail");}
        var bytes=(byte[])original.Clone();bytes[bytes.Length-1]^=1;File.WriteAllBytes(file,bytes);
        bool failed=false;try{Read(root,sample,CancellationToken.None);}catch(IOException){failed=true;}
        Check(failed,"same-size mutation blocked before display");
        File.WriteAllBytes(file,new byte[]{1,2});
        failed=false;try{Read(root,sample,CancellationToken.None);}catch(IOException){failed=true;}
        Check(failed,"size mismatch blocked");
        failed=false;try{Read(root,sample,new CancellationToken(true));}catch(OperationCanceledException){failed=true;}
        Check(failed,"pre-cancelled read");
        File.Delete(file);failed=false;try{Read(root,sample,CancellationToken.None);}catch(IOException){failed=true;}
        Check(failed,"missing file blocked");
    }

    static RecoveryOptions Options()
    {
        return new RecoveryOptions{FatMetadata=false,NtfsMetadata=false,Signatures=false,LostPartitions=false,EmbeddedPhotos=false,Containers=false,TextFragments=true,TextQuery="opalfixture"};
    }

    static void Ui(string root,RecoveryStageProgress committed)
    {
        using(var main=new RecoveryForm(false))
        {
            Set(main,"busy",true);Set(main,"lastDirectory",root);
            var menu=Field<Button>(main,"fileList");menu.Enabled=false;
            var present=typeof(RecoveryForm).GetMethod("PresentActivity",Internal);
            var fake=new RecoveryStageProgress{Key=committed.Key,Title="Тест",State="running",EarlySamples=committed.EarlySamples,EarlyPreviewDirectory=root};
            present.Invoke(main,new object[]{fake});
            Check(!menu.Enabled,"owner won't offer uncommitted samples");
            fake.State="complete";fake.EarlyPreviewDirectory=root+"-other";present.Invoke(main,new object[]{fake});
            Check(!menu.Enabled,"queued progress from another run is ignored");
            present.Invoke(main,new object[]{committed});int n=Field<List<EarlyPreviewSample>>(main,"earlySamples").Count;
            Check(menu.Enabled && menu.Text.Contains("Ранний просмотр") && n>0,"real recovery form offers read-only early preview");
            present.Invoke(main,new object[]{committed});
            Check(Field<List<EarlyPreviewSample>>(main,"earlySamples").Count==n,"duplicate progress does not duplicate rows");
            for(int i=0;i<20;i++)
            {
                var samples=Select("text","complete",4,Enumerable.Range(0,4).Select(j=>Art("text-fragments/b"+i+"-"+j+".txt",5)).ToArray());
                present.Invoke(main,new object[]{new RecoveryStageProgress{Key="text",Title="тест",State="complete",Candidates=4,EarlySamples=samples,EarlyPreviewDirectory=root}});
            }
            Check(Field<List<EarlyPreviewSample>>(main,"earlySamples").Count==32,"bounded total UI rows");
            typeof(RecoveryForm).GetMethod("ResetEarlyPreview",Internal).Invoke(main,null);
            Check(Field<List<EarlyPreviewSample>>(main,"earlySamples").Count==0,"next run has no old samples");
        }
        // Exercise the real read-button handler without displaying a window.
        using(var w=(Form)Activator.CreateInstance(Window,Internal,null,new object[]{root},null))
        {
            Window.GetMethod("AddSample",Internal).Invoke(w,new object[]{committed.EarlySamples[0]});
            var label=Field<Label>(w,"status");var content=Field<TextBox>(w,"text");
            Check(content.Text.Length==0 && label.Text.Contains("не читалось"),"adding sample never opens payload");
            var read=Field<Button>(w,"read");Check(read.Enabled,"read enabled");
            typeof(Button).GetMethod("OnClick",Internal).Invoke(read,new object[]{EventArgs.Empty});
            var timer=Stopwatch.StartNew();
            while(!read.Enabled && timer.ElapsedMilliseconds<10000){Application.DoEvents();Thread.Sleep(5);}
            Check(read.Enabled && content.Text.Contains("opalfixture") && label.Text.Contains("фрагмент"),"read-only text button verifies and shows fragment");
        }
    }

    static void Pipeline(string directory)
    {
        byte[] raw=new byte[128*1024];
        var phrase=Encoding.ASCII.GetBytes("only synthetic opalfixture string. No people or devices.");
        Buffer.BlockCopy(phrase,0,raw,4096,phrase.Length);Buffer.BlockCopy(phrase,0,raw,89088,phrase.Length);
        string source=Path.Combine(directory,"sample.img"),hash=Digest(raw);File.WriteAllBytes(source,raw);
        string checksum=source+".sha256";File.WriteAllText(checksum,hash);
        var root=DirectoryNew(directory,"complete");
        RecoveryStageProgress first=null;var sw=Stopwatch.StartNew();long earlyMs=-1;
        var done=RecoveryPipeline.Run(source,root,Options(),CancellationToken.None,null,checksum,update=>
        {
            if(update.EarlySamples==null||update.EarlySamples.Length==0)return;
            Check(update.Key=="text"&&update.State=="complete","real pipeline publishes after stage commit");
            Check(!File.Exists(Path.Combine(root,"files-index.json")),"published before final catalogue");
            Check(RecoverySession.Read(root,CancellationToken.None).Stages.Any(x=>x.Key=="text"&&x.Status=="complete"),"published after persisted stage");
            var r=Read(root,update.EarlySamples[0],CancellationToken.None);
            Check(r.Text.Contains("opalfixture"),"read safe content with no catalog");
            if(first==null){earlyMs=sw.ElapsedMilliseconds;first=update;}
        });
        Check(first!=null && done.UniqueFiles>0 && File.Exists(Path.Combine(root,"files-index.json")),"final catalog still produced");
        Console.WriteLine("Synthetic 128 KiB scan: sample available at {0} ms, final catalog at {1} ms (single run, not a speed benchmark)",earlyMs,sw.ElapsedMilliseconds);
        Ui(root,first);
        var stopped=DirectoryNew(directory,"stopped");bool canceled=false;int before=0,after=0;
        using(var cts=new CancellationTokenSource())
        {
            try { RecoveryPipeline.Run(source,stopped,Options(),cts.Token,null,checksum,u=>{
                if(u.EarlySamples!=null && u.EarlySamples.Length>0){before++;cts.Cancel();}
            }); }catch(OperationCanceledException){canceled=true;}
        }
        Check(canceled && before==1 && !File.Exists(Path.Combine(stopped,"files-index.json")),"stop before catalogue preserves run without partial index");
        var resumed=RecoveryPipeline.Resume(stopped,CancellationToken.None,null,u=>{
            if(u.EarlySamples==null||u.EarlySamples.Length==0)return;
            Check(u.State=="reused" && !File.Exists(Path.Combine(stopped,"files-index.json")),"reused verified stage available before new index");
            Check(Read(stopped,u.EarlySamples[0],CancellationToken.None).Text.Contains("opalfixture"),"resumed preview reads expected bytes");after++;
        });
        Check(after==1 && resumed.UniqueFiles==done.UniqueFiles,"resumed final outcome matches uninterrupted run");
        Check(Digest(File.ReadAllBytes(source))==hash,"synthetic source image unchanged");
    }

    [STAThread] public static int Main()
    {
        var basePath=Path.GetFullPath(AppDomain.CurrentDomain.BaseDirectory).TrimEnd(Path.DirectorySeparatorChar);
        var root=DirectoryNew(basePath,"fixture-"+Guid.NewGuid().ToString("N"));
        try { Guardrails();PictureAndMismatch(root);Pipeline(root);Console.WriteLine("PASS {0}: early stage preview, real local-image pipeline/resume and unshown WinForms.",checks);return 0; }
        catch(Exception e){Console.Error.WriteLine(e);return 1;}
        finally {if(Path.GetDirectoryName(Path.GetFullPath(root))==basePath && Path.GetFileName(root).StartsWith("fixture-",StringComparison.Ordinal)) Directory.Delete(root,true);}
    }
}
