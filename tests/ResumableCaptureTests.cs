using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using UsbRecovery;

public static class ResumableCaptureTests
{
    static int checks;static string root;static byte[] data;
    const string Identity="USB|SERIAL-SYNTHETIC|UNIQUE-SYNTHETIC|sector512";
    sealed class ReadTrace { public long Offset;public int Count; }
    sealed class TestSource:MemoryStream
    {
        public readonly List<ReadTrace> Reads=new List<ReadTrace>();
        public Func<long,int,bool> Fault,Zero;public Action<long,int> BeforeRead;public bool Misaligned;public int Writes;
        public Func<long,int,int> ShortCount;
        public TestSource(byte[] b):base(b,false){}
        public override int Read(byte[] b,int p,int n){Reads.Add(new ReadTrace{Offset=Position,Count=n});if(BeforeRead!=null)BeforeRead(Position,n);if(Fault!=null&&Fault(Position,n))throw new IOException("synthetic unreadable area");if(Zero!=null&&Zero(Position,n))return 0;if(Misaligned&&n>4096)return base.Read(b,p,257);return base.Read(b,p,ShortCount==null?n:ShortCount(Position,n));}
        public override void Write(byte[] b,int p,int n){Writes++;throw new Exception("Source write forbidden");}
    }
    sealed class Run
    {
        public string Folder,Partial,Head,Map;
        public Run(string name){Folder=Path.Combine(root,name+"-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(Folder);Partial=Path.Combine(Folder,"usb.dd.partial");Head=Path.Combine(Folder,"capture-resume.json");Map=Path.Combine(Folder,"usb.dd.read-errors.json");}
        public Run(string folder,bool existing){if(!existing||!Directory.Exists(folder))throw new IOException("Owned capture folder is missing");Folder=folder;Partial=Path.Combine(Folder,"usb.dd.partial");Head=Path.Combine(Folder,"capture-resume.json");Map=Path.Combine(Folder,"usb.dd.read-errors.json");}
    }
    static void Check(bool value,string message){checks++;if(!value)throw new Exception(message);}
    static string Hash(byte[] b){using(var sha=SHA256.Create())return BitConverter.ToString(sha.ComputeHash(b)).Replace("-","").ToLowerInvariant();}
    static string Hash(string file){return Hash(File.ReadAllBytes(file));}
    static bool Overlap(long p,int n,long bad,long length){return p<bad+length&&bad<p+n;}
    static ResumableCaptureResult Copy(TestSource input,Run run,bool resume=false,bool rescue=false,bool retry=true,Action<long,long> progress=null,CancellationToken? token=null,Func<bool> available=null,string identity=Identity)
    {return ResumableCapture.Copy(input,run.Partial,data.Length,512,identity,run.Head,run.Map,token??CancellationToken.None,progress,available??(()=>true),resume,rescue,retry);}
    static Run Cancelled(string name)
    {
        var run=new Run(name);using(var input=new TestSource(data))using(var cancel=new CancellationTokenSource()){
            bool stopped=false;try{Copy(input,run,progress:(done,total)=>{if(done>=ResumableCapture.ChunkBytes)cancel.Cancel();},token:cancel.Token);}catch(OperationCanceledException){stopped=true;}
            Check(stopped,"cancellation propagated");Check(new FileInfo(run.Partial).Length==ResumableCapture.ChunkBytes,"only durable chunk retained");Check(ResumableCapture.Inspect(run.Head).Status=="cancelled","cancel status persisted");Check(input.Writes==0,"source never written");
        }return run;
    }
    static void ExactAndResume()
    {
        var run=new Run("exact");using(var input=new TestSource(data)){
            long last=-1;var result=Copy(input,run,progress:(done,total)=>{Check(done>=last&&done<=total,"bounded monotonic progress");last=done;});
            Check(result.Sha256==Hash(data)&&Hash(run.Partial)==Hash(data),"exact output digest independently matches");Check(result.UnreadBytes==0&&result.Ranges.Count==0&&result.CopiedBytes==data.Length,"exact capture no invented gaps");Check(ResumableCapture.Inspect(run.Head).CompletedBytes==data.Length&&ResumableCapture.Inspect(run.Head).Status=="complete","completed checkpoint can survive promotion interruption");Check(input.Writes==0,"exact source remains read only");
        }
        run=Cancelled("resume");using(var input=new TestSource(data)){
            var result=Copy(input,run,true);Check(result.ResumedBytes==ResumableCapture.ChunkBytes&&result.Sha256==Hash(data),"resume starts from completed chunk and matches exact digest");Check(!input.Reads.Any(x=>x.Offset==0&&x.Count==ResumableCapture.ChunkBytes),"resume does not reread completed source body");Check(input.Reads.Count(x=>x.Count<=4096)>=ResumableCapture.MaximumSamples,"source identity samples rechecked");
        }
        using(var input=new TestSource(data)){var result=Copy(input,run,true);Check(result.ResumedBytes==data.Length&&result.Sha256==Hash(data),"completed checkpoint resumes without recopy");Check(input.Reads.All(x=>x.Count<=4096),"completed image only rereads source samples");}
        var noOverwrite=Hash(run.Partial);using(var input=new TestSource(data)){bool rejected=false;try{Copy(input,run);}catch(IOException){rejected=true;}Check(rejected&&Hash(run.Partial)==noOverwrite,"new mode never overwrites existing copy");}
        var cancelled=new Run("pre-cancel");using(var input=new TestSource(data))using(var token=new CancellationTokenSource()){token.Cancel();bool rejected=false;try{Copy(input,cancelled,token:token.Token);}catch(OperationCanceledException){rejected=true;}Check(rejected&&Directory.GetFiles(cancelled.Folder).Length==0&&input.Reads.Count==0,"pre-cancel touches neither source nor working files");}
        var relocated=Cancelled("move");string moved=Path.Combine(root,"moved-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(moved);foreach(string file in Directory.GetFiles(relocated.Folder))File.Copy(file,Path.Combine(moved,Path.GetFileName(file)));relocated.Folder=moved;relocated.Partial=Path.Combine(moved,"usb.dd.partial");relocated.Head=Path.Combine(moved,"capture-resume.json");relocated.Map=Path.Combine(moved,"usb.dd.read-errors.json");using(var input=new TestSource(data))Check(Copy(input,relocated,true).Sha256==Hash(data),"entire run folder can move without losing resume");
    }
    static void Rejections()
    {
        var run=Cancelled("identity");string head=Hash(run.Head),partial=Hash(run.Partial);using(var input=new TestSource(data)){bool rejected=false;try{Copy(input,run,true,identity:"OTHER USB");}catch(IOException){rejected=true;}Check(rejected&&input.Reads.Count==0&&Hash(run.Head)==head&&Hash(run.Partial)==partial,"wrong identity rejected without writes or source reads");}
        byte[] changed=(byte[])data.Clone();changed[0]^=1;using(var input=new TestSource(changed)){bool rejected=false;try{Copy(input,run,true);}catch(IOException){rejected=true;}Check(rejected&&Hash(run.Head)==head&&Hash(run.Partial)==partial,"changed source sample prevents mixing captures");}
        run=Cancelled("output-tamper");using(var file=new FileStream(run.Partial,FileMode.Open,FileAccess.ReadWrite)){file.Position=8192;file.WriteByte(77);}partial=Hash(run.Partial);head=Hash(run.Head);using(var input=new TestSource(data)){bool rejected=false;try{Copy(input,run,true);}catch(IOException){rejected=true;}Check(rejected&&Hash(run.Partial)==partial&&Hash(run.Head)==head,"modified durable output rejected before resume mutation");}
        run=Cancelled("journal-tamper");string journal=run.Head+".chunks.jsonl";byte[] bytes=File.ReadAllBytes(journal);bytes[20]^=1;File.WriteAllBytes(journal,bytes);partial=Hash(run.Partial);using(var input=new TestSource(data)){bool rejected=false;try{Copy(input,run,true);}catch(IOException){rejected=true;}Check(rejected&&input.Reads.Count==0&&Hash(run.Partial)==partial,"journal chain tamper rejected before source reads");}
        run=Cancelled("head-tamper");File.WriteAllText(run.Head,File.ReadAllText(run.Head).Replace("\"SectorSize\":512","\"SectorSize\":4096"));using(var input=new TestSource(data)){bool rejected=false;try{Copy(input,run,true);}catch(IOException){rejected=true;}Check(rejected&&input.Reads.Count==0,"header checksum catches geometry edit");}
        run=Cancelled("uncommitted-tail");using(var file=new FileStream(run.Partial,FileMode.Append))file.Write(new byte[]{1,2,3,4,5},0,5);File.AppendAllText(run.Head+".chunks.jsonl","uncommitted invalid JSON");using(var input=new TestSource(data)){Check(Copy(input,run,true).Sha256==Hash(data),"uncommitted output/journal tails discarded only after verification");Check(new FileInfo(run.Partial).Length==data.Length,"tail cannot leak into final digest");}
        var same=new Run("samepath");string sourceFile=Path.Combine(same.Folder,"source.dd");File.WriteAllBytes(sourceFile,data);using(var input=new FileStream(sourceFile,FileMode.Open,FileAccess.Read,FileShare.ReadWrite)){bool rejected=false;try{ResumableCapture.Copy(input,sourceFile,data.Length,512,Identity,same.Head,same.Map,CancellationToken.None,null,null);}catch(IOException){rejected=true;}Check(rejected&&Hash(sourceFile)==Hash(data),"source/output path alias rejected");}
        run=Cancelled("hardlink");sourceFile=Path.Combine(run.Folder,"source.dd");File.WriteAllBytes(sourceFile,data);File.Delete(run.Partial);if(CreateHardLink(run.Partial,sourceFile,IntPtr.Zero))using(var input=new FileStream(sourceFile,FileMode.Open,FileAccess.Read,FileShare.ReadWrite)){bool rejected=false;try{ResumableCapture.Copy(input,run.Partial,data.Length,512,Identity,run.Head,run.Map,CancellationToken.None,null,null,true);}catch(IOException){rejected=true;}Check(rejected&&Hash(sourceFile)==Hash(data),"hardlink source/output alias rejected by file identity");}else throw new Exception("Synthetic hardlink setup failed");
    }
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern bool CreateHardLink(string path,string existing,IntPtr reserved);
    static void ReadErrors()
    {
        var run=new Run("permanent-sector");using(var input=new TestSource(data){Fault=(p,n)=>Overlap(p,n,1024,512)}){
            var result=Copy(input,run,rescue:true);byte[] expected=(byte[])data.Clone();Array.Clear(expected,1024,512);Check(result.UnreadBytes==512&&result.Ranges.Count==1&&result.Ranges[0].Offset==1024,"exact permanent bad sector mapped after late retry");Check(Hash(run.Partial)==Hash(expected)&&result.Sha256==Hash(expected),"only unread sector replaced with explicit zeros");int sectorAt=input.Reads.FindIndex(x=>x.Count==512);Check(sectorAt>=0&&input.Reads.Take(sectorAt).Any(x=>x.Offset>=ResumableCapture.ChunkBytes&&x.Count>4096),"healthy later data copied before sector retries");Check(ResumableCapture.Inspect(run.Head).Status=="complete_with_read_errors"&&File.ReadAllText(run.Map).Contains("zero-filled"),"holes never reported as intact original");Check(input.Writes==0,"rescue never writes source");
        }
        run=new Run("transient-large-read");using(var input=new TestSource(data){Fault=(p,n)=>n>=65536&&Overlap(p,n,1024,512)}){var result=Copy(input,run,rescue:true);Check(result.UnreadBytes==0&&result.Sha256==Hash(data),"late sector reads recover transient/coarse read failures exactly");}
        run=new Run("retry-budget");using(var input=new TestSource(data){Fault=(p,n)=>Overlap(p,n,0,ResumableCapture.ChunkBytes)}){var result=Copy(input,run,rescue:true);Check(result.CopiedBytes==data.Length&&result.UnreadBytes==ResumableCapture.ChunkBytes,"large bad region cannot prevent later healthy blocks");Check(input.Reads.Count(x=>x.Count==512&&x.Offset<ResumableCapture.ChunkBytes)==ResumableCapture.MaximumRetrySectors,"sector retry work bounded without infinite retry");}
        run=new Run("disconnect");using(var input=new TestSource(data){Fault=(p,n)=>n>4096}){bool failed=false;try{Copy(input,run,rescue:true,available:()=>false);}catch(IOException){failed=true;}Check(failed&&new FileInfo(run.Partial).Length==0&&ResumableCapture.Inspect(run.Head).Status=="incomplete","disconnect is hard failure, not fabricated all-zero image");}
        run=new Run("exact-read-error");using(var input=new TestSource(data){Fault=(p,n)=>n>4096&&p>=ResumableCapture.ChunkBytes}){bool failed=false;try{Copy(input,run);}catch(IOException){failed=true;}Check(failed&&new FileInfo(run.Partial).Length==ResumableCapture.ChunkBytes,"exact error retains only completed blocks");}using(var input=new TestSource(data))Check(Copy(input,run,true).Sha256==Hash(data),"exact error can resume once source is readable");
        run=new Run("short-read");using(var input=new TestSource(data){Zero=(p,n)=>n>4096&&p>=ResumableCapture.ChunkBytes}){bool failed=false;try{Copy(input,run,rescue:true);}catch(EndOfStreamException){failed=true;}Check(failed&&ResumableCapture.Inspect(run.Head).Status=="incomplete","EOF never silently zero-filled");}
        run=new Run("misaligned");using(var input=new TestSource(data){Misaligned=true}){bool failed=false;try{Copy(input,run,rescue:true);}catch(EndOfStreamException){failed=true;}Check(failed&&new FileInfo(run.Partial).Length==0,"misaligned sector return is a hard failure");}
        run=new Run("probe-read-error");using(var input=new TestSource(data){Fault=(p,n)=>n==4096}){var result=Copy(input,run,rescue:true,retry:false);Check(result.Sha256==Hash(data),"rescue may acquire while sample probes fail");}using(var input=new TestSource(data))Check(Copy(input,run,true).Sha256==Hash(data),"successful bulk copy derives previously unreadable sample fingerprints");
        run=new Run("all-samples-unreadable");var sampleOffsets=Enumerable.Range(0,16).Select(i=>(long)(data.Length-4096)*i/15/4096*4096).Distinct().ToArray();using(var input=new TestSource(data){Fault=(p,n)=>sampleOffsets.Any(at=>Overlap(p,n,at,4096))})Copy(input,run,rescue:true,retry:false);using(var input=new TestSource(data)){bool failed=false;try{Copy(input,run,true);}catch(IOException){failed=true;}Check(failed,"zero retained readable fingerprints cannot authorize resume");}
        run=new Run("change-during-capture");byte[] changed=(byte[])data.Clone();bool changedOnce=false;using(var input=new TestSource(changed){BeforeRead=(p,n)=>{if(n==ResumableCapture.ChunkBytes&&!changedOnce){changedOnce=true;changed[0]^=1;}}}){bool failed=false;try{Copy(input,run);}catch(IOException){failed=true;}Check(failed&&new FileInfo(run.Partial).Length==0,"sampled source mutation during acquisition prevents publishing mixed chunk");}
    }
    static void FairBoundedRetry()
    {
        const int block=64*1024,chunk=ResumableCapture.ChunkBytes;long late=chunk+block;
        var run=new Run("early-permanent-late-transient");int retryStart=-1;
        using(var input=new TestSource(data)){
            input.Fault=(p,n)=>Overlap(p,n,0,chunk)||(retryStart<0&&Overlap(p,n,late,block));
            var result=Copy(input,run,rescue:true,progress:(done,total)=>{if(done==total&&retryStart<0)retryStart=input.Reads.Count;});
            byte[] expected=(byte[])data.Clone();Array.Clear(expected,0,chunk);
            var retry=input.Reads.Skip(retryStart).ToArray();
            Console.WriteLine("DEV fairness retry calls={0}; sector={1}; block={2}; unread={3}; sha256={4}",
                retry.Length,retry.Count(x=>x.Count==512),retry.Count(x=>x.Count>512),result.UnreadBytes,result.Sha256);
            Check(result.Sha256==Hash(expected)&&Hash(run.Partial)==Hash(expected),"permanent early gap cannot starve the later readable gap");
            Check(result.UnreadBytes==chunk&&result.Ranges.Count==1&&result.Ranges[0].Offset==0&&result.Ranges[0].Length==chunk,"late recovered data removed from error map exactly");
            Check(retry.All(x=>x.Offset>=0&&x.Offset+x.Count<=chunk||x.Offset>=late&&x.Offset+x.Count<=late+block),"retry reads only journal missing ranges");
            Check(retry.Count(x=>x.Count==512)<=ResumableCapture.MaximumRetrySectors&&retry.Count(x=>x.Count>512)<=1024&&retry.Any(x=>x.Offset==late&&x.Count==block),"bounded fair block and sector probe stages");
            Check(input.Writes==0,"fair retry never writes source");
        }
        var verified=ResumableCapture.VerifyCompletedImage(run.Head,run.Partial,CancellationToken.None);
        Check(verified.UnreadBytes==chunk&&verified.Ranges.Count==1&&verified.Sha256==Hash(run.Partial),"fair repair journal replays exactly");
        using(var input=new TestSource(data)) {
            var result=Copy(input,run,true,true);
            Check(result.UnreadBytes==0&&result.Sha256==Hash(data)&&Hash(run.Partial)==Hash(data),"previously permanent ranges can be filled from the same verified source");
            Check(input.Reads.All(x=>x.Count<=4096||x.Offset+x.Count<=chunk),"resume avoids reading already captured body except identity samples");
        }
        run=new Run("two-readable-gaps");retryStart=-1;
        using(var input=new TestSource(data)){
            input.Fault=(p,n)=>retryStart<0&&(Overlap(p,n,block,block)||Overlap(p,n,chunk+block,block));
            var result=Copy(input,run,rescue:true,progress:(done,total)=>{if(done==total&&retryStart<0)retryStart=input.Reads.Count;});
            var retry=input.Reads.Skip(retryStart).ToArray();
            Console.WriteLine("DEV coarse-only retry calls={0}, bytes={1}, unread={2}, sha256={3}",retry.Length,retry.Sum(x=>x.Count),result.UnreadBytes,result.Sha256);
            Check(result.UnreadBytes==0&&result.Sha256==Hash(data),"transient gaps recover exact bytes");
            Check(retry.Length==2&&retry.All(x=>x.Count==block),"two recovered 64 KiB gaps take two source probes, not 256 sector probes");
        }
        run=new Run("partial-error-buffer");retryStart=-1;int damaged=block+512;
        using(var input=new TestSource(data)){
            input.Fault=(p,n)=>retryStart<0?Overlap(p,n,block,block):Overlap(p,n,damaged,512)&&!(p==block&&n==block);
            input.ShortCount=(p,n)=>retryStart>=0&&p==block&&n==block?512:n;
            var result=Copy(input,run,rescue:true,progress:(done,total)=>{if(done==total&&retryStart<0)retryStart=input.Reads.Count;});
            byte[] expected=(byte[])data.Clone();Array.Clear(expected,damaged,512);
            Check(result.UnreadBytes==512&&result.Ranges.Single().Offset==damaged&&result.Sha256==Hash(expected),"failed partially read coarse probe cannot leak scratch bytes");
        }
        run=new Run("cancel-coarse");retryStart=-1;using(var input=new TestSource(data))using(var token=new CancellationTokenSource()){
            input.Fault=(p,n)=>retryStart<0&&Overlap(p,n,block,block);
            input.BeforeRead=(p,n)=>{if(retryStart>=0&&p==block&&n==block)token.Cancel();};
            bool cancelled=false;
            try{Copy(input,run,rescue:true,progress:(done,total)=>{if(done==total&&retryStart<0)retryStart=input.Reads.Count;},token:token.Token);}
            catch(OperationCanceledException){cancelled=true;}
            Check(cancelled&&ResumableCapture.Inspect(run.Head).Status=="cancelled","cancellation during coarse repair cannot publish a success");
        }
        using(var input=new TestSource(data))Check(Copy(input,run,true,true).Sha256==Hash(data),"interrupted coarse repair resumes to exact original");
    }
    static object PrivateLoad(string file){return typeof(ResumableCapture).GetMethod("Load",BindingFlags.Static|BindingFlags.NonPublic).Invoke(null,new object[]{file});}
    static void Set(object value,string field,object dataValue){value.GetType().GetField(field).SetValue(value,dataValue);}
    static void SavePrivateHead(string file,object head){typeof(ResumableCapture).GetMethod("SaveHead",BindingFlags.Static|BindingFlags.NonPublic).Invoke(null,new object[]{file,head});}
    static void FreshProcessInspect(string checkpoint)
    {
        var start=new System.Diagnostics.ProcessStartInfo(typeof(ResumableCaptureTests).Assembly.Location,"--inspect \""+checkpoint+"\""){UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true};
        using(var process=System.Diagnostics.Process.Start(start)){if(!process.WaitForExit(5000)){process.Kill();throw new Exception("Fresh process inspect timeout");}Check(process.ExitCode==0&&process.StandardOutput.ReadToEnd().Contains("INSPECT OK"),"checkpoint checksum stable across fresh process/reflection order");}
    }
    static void PendingRepair(bool corrupt,bool sourceChanged)
    {
        var run=new Run("pending-repair");using(var input=new TestSource(data){Fault=(p,n)=>Overlap(p,n,0,65536)})Copy(input,run,rescue:true,retry:false);
        string oldSha=Hash(File.ReadAllBytes(run.Partial).Take(ResumableCapture.ChunkBytes).ToArray());byte[] repaired=File.ReadAllBytes(run.Partial).Take(ResumableCapture.ChunkBytes).ToArray();Buffer.BlockCopy(data,1024,repaired,1024,512);
        var chunkType=typeof(ResumableCapture).GetNestedType("Chunk",BindingFlags.NonPublic);object chunk=Activator.CreateInstance(chunkType,true);Set(chunk,"Kind","repair");Set(chunk,"Offset",0L);Set(chunk,"Length",ResumableCapture.ChunkBytes);Set(chunk,"Sha256",Hash(repaired));Set(chunk,"Missing",new List<ResumableRange>{new ResumableRange{Offset=0,Length=1024},new ResumableRange{Offset=1536,Length=65536-1536}});
        var pendingType=typeof(ResumableCapture).GetNestedType("Pending",BindingFlags.NonPublic);object pending=Activator.CreateInstance(pendingType,true);Set(pending,"OldSha256",oldSha);Set(pending,"Next",chunk);object head=PrivateLoad(run.Head);Set(head,"Pending",pending);SavePrivateHead(run.Head,head);FreshProcessInspect(run.Head);
        string patch=run.Head+".repair.partial";File.WriteAllBytes(patch,repaired);using(var file=new FileStream(run.Partial,FileMode.Open,FileAccess.Write)){file.Position=1024;file.Write(repaired,1024,137);}if(corrupt){repaired[9000]^=17;File.WriteAllBytes(patch,repaired);}
        bool pendingRejected=false;try{ResumableCapture.VerifyCompletedImage(run.Head,run.Partial,CancellationToken.None);}catch(IOException){pendingRejected=true;}Check(pendingRejected,"pending repair cannot masquerade as completed image verification");
        byte[] source=(byte[])data.Clone();if(sourceChanged)source[1024]^=3;
        using(var input=new TestSource(source)){
            if(corrupt||sourceChanged){bool failed=false;try{Copy(input,run,true,true,false);}catch(IOException){failed=true;}Check(failed&&File.Exists(patch),"corrupt or changed-source pending repair cannot publish success");}
            else{var result=Copy(input,run,true,true,false);byte[] expected=(byte[])data.Clone();Array.Clear(expected,0,65536);Buffer.BlockCopy(data,1024,expected,1024,512);Check(result.Sha256==Hash(expected)&&Hash(run.Partial)==Hash(expected),"torn pending repair resumes transaction exactly");Check(result.UnreadBytes==65536-512&&!File.Exists(patch),"pending commit updates gap map and removes staging file");}
        }
    }
    // Let the real acquisition code stage a pending repair, then fail its
    // output write using a lock on our own ordinary generated file. No
    // fabricated checkpoint or device access is needed for these controls.
    static Run InterruptedGroupedRepair(bool leaveOneMissing=false)
    {
        const int block=64*1024;var run=new Run("grouped-pending");
        int retryStart=-1;FileStream held=null;bool failed=false;
        using(var input=new TestSource(data)){
            input.Fault=(p,n)=>retryStart<0?(Overlap(p,n,block,block)||Overlap(p,n,3*block,block)):
                leaveOneMissing&&Overlap(p,n,block+17*512,512);
            input.BeforeRead=(p,n)=>{
                if(retryStart<0||held!=null||p!=block||n!=block)return;
                held=new FileStream(run.Partial,FileMode.Open,FileAccess.Read,FileShare.ReadWrite);
                held.Lock(block,512);
            };
            try{Copy(input,run,rescue:true,progress:(done,total)=>{if(done==total&&retryStart<0)retryStart=input.Reads.Count;});}
            catch(IOException){failed=true;}
            finally{if(held!=null){held.Unlock(block,512);held.Dispose();}}
            Check(failed&&held!=null&&File.Exists(run.Head+".repair.partial"),"real output failure leaves a staged grouped repair transaction");
            Check(input.Writes==0,"interrupted acquisition source unchanged");
        }
        bool rejected=false;try{ResumableCapture.VerifyCompletedImage(run.Head,run.Partial,CancellationToken.None);}catch(IOException){rejected=true;}
        Check(rejected,"interrupted transaction never passes the completed verifier");
        return run;
    }
    static void GroupedPendingReplay()
    {
        const int block=64*1024;
        for(int mode=0;mode<6;mode++){
            var run=InterruptedGroupedRepair();
            byte[] source=(byte[])data.Clone();if(mode==2)source[block+171]^=7;
            string stagedHash=Hash(run.Head+".repair.partial");
            string previousOutput=Hash(run.Partial);using(var input=new TestSource(source))using(var token=new CancellationTokenSource()){
                if(mode==1){
                    // Fail a coarse verification after one aligned sector was
                    // already read; the complete group has to be reread.
                    input.ShortCount=(p,n)=>p==block&&n==block?512:n;
                    input.Fault=(p,n)=>p==block+512&&n>512;
                }
                if(mode==3)input.Fault=(p,n)=>Overlap(p,n,3*block+512,512);
                if(mode==4)input.Zero=(p,n)=>p==block&&n>512;
                if(mode==5)input.BeforeRead=(p,n)=>{if(p==block&&n==block)token.Cancel();};
                bool rejected=false;
                try{
                    var result=Copy(input,run,true,true,false,token:token.Token);
                    Check(mode<=1,"damaged-source or incomplete pending repair must be rejected");
                    Check(result.UnreadBytes==0&&result.Sha256==Hash(data)&&Hash(run.Partial)==Hash(data),"grouped pending replay verifies all original bytes exactly");
                    Check(!File.Exists(run.Head+".repair.partial"),"verified pending transaction is completed and staging removed");
                }catch(IOException){rejected=true;}
                catch(OperationCanceledException){Check(mode==5,"unexpected pending replay cancellation");rejected=true;}
                Check(rejected==(mode>=2),"only verified pending bytes can be committed");
                // Offset-aligned identity probes are <=4096; gaps 64 and
                // 192 KiB do not intersect those 16 samples in this fixture.
                var repair=input.Reads.Where(x=>Overlap(x.Offset,x.Count,block,block)||Overlap(x.Offset,x.Count,3*block,block)).ToArray();
                Check(repair.All(x=>x.Offset>=block&&x.Offset+x.Count<=2*block||x.Offset>=3*block&&x.Offset+x.Count<=4*block),"pending verification never reads across unrelated ranges");
                if(mode==0){
                    Console.WriteLine("DEV grouped-pending: {0} calls / {1} requested bytes; source verify including samples {2} calls",repair.Length,repair.Sum(x=>x.Count),input.Reads.Count);
                    Check(repair.Length==2&&repair.All(x=>x.Count==block),"two recovered 64KiB ranges are verified in two requests");
                }
                if(mode==1)Check(repair.Count(x=>x.Count==512)==128&&repair.Count(x=>x.Offset==block&&x.Count==512)==1,"failed partially-read group is fully rechecked sector by sector");
                if(mode>=2)Check(Hash(run.Partial)==previousOutput&&File.Exists(run.Head+".repair.partial")&&Hash(run.Head+".repair.partial")==stagedHash,"rejected repair preserves prior output and staged evidence");
                Check(input.Writes==0,"pending replay never writes source");
            }
        }
        var partial=InterruptedGroupedRepair(true);long missingAt=block+17*512;
        using(var input=new TestSource(data){Fault=(p,n)=>Overlap(p,n,missingAt,512)}){
            var result=Copy(input,partial,true,true,false);
            byte[] expected=(byte[])data.Clone();Array.Clear(expected,(int)missingAt,512);
            var gap=result.Ranges.Single();
            Check(result.Sha256==Hash(expected)&&Hash(partial.Partial)==Hash(expected)&&result.UnreadBytes==512&&gap.Offset==missingAt&&gap.Length==512,
                "remaining unknown sector splits replay ranges and keeps its exact placeholder");
            Check(!input.Reads.Any(x=>Overlap(x.Offset,x.Count,missingAt,512)),"pending replay does not query the still-unknown sector");
            Check(ResumableCapture.VerifyCompletedImage(partial.Head,partial.Partial,CancellationToken.None).UnreadBytes==512,"partial transaction preserves verified map");
        }
        // A structurally consistent tampered staged record describes a
        // surviving unknown range as zero placeholders but actually stores
        // nonzero bytes. It is not safe even when its self-hashes agree.
        var tampered=InterruptedGroupedRepair();string patch=tampered.Head+".repair.partial";
        object head=PrivateLoad(tampered.Head);
        object pending=head.GetType().GetField("Pending").GetValue(head);
        object next=pending.GetType().GetField("Next").GetValue(pending);
        byte[] bytes=File.ReadAllBytes(patch);bytes[block]=0x7d;
        Set(next,"Missing",new List<ResumableRange>{new ResumableRange{Offset=block,Length=512}});Set(next,"Sha256",Hash(bytes));
        File.WriteAllBytes(patch,bytes);SavePrivateHead(tampered.Head,head);
        string previous=Hash(tampered.Partial);using(var input=new TestSource(data)){
            bool rejected=false;try{Copy(input,tampered,true,true,false);}catch(IOException){rejected=true;}
            Check(rejected&&Hash(tampered.Partial)==previous&&File.Exists(patch),"nonzero bytes marked unknown cannot masquerade as repaired output");
            Check(!input.Reads.Any(x=>Overlap(x.Offset,x.Count,block,block)||Overlap(x.Offset,x.Count,3*block,block)),"bad staged placeholders rejected before source repair probes");
        }
    }
    static Exception AtomicFailure(string path,string text,CancellationToken token)
    {
        try{typeof(ResumableCapture).GetMethod("Atomic",BindingFlags.Static|BindingFlags.NonPublic).Invoke(null,new object[]{path,text,token});return null;}
        catch(TargetInvocationException error){return error.InnerException;}
    }
    static string NextHead(Run run)
    {
        object head=PrivateLoad(run.Head);Set(head,"Status","copying");string candidate=Path.Combine(run.Folder,"candidate.json");SavePrivateHead(candidate,head);return File.ReadAllText(candidate,Encoding.UTF8);
    }
    static string[] AtomicPartials(Run run){return Directory.GetFiles(run.Folder,Path.GetFileName(run.Head)+".*.partial");}
    static Thread AfterFlushedAtomic(Run run,ManualResetEvent stop,ManualResetEvent observed,Action after)
    {
        var worker=new Thread(()=>{
            var clock=System.Diagnostics.Stopwatch.StartNew();
            while(clock.ElapsedMilliseconds<2000&&!stop.WaitOne(1)){
                foreach(string file in AtomicPartials(run))try{
                    // The production writer uses FileShare.None until fsync.
                    using(var input=new FileStream(file,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete)){}
                    observed.Set();after();return;
                }catch(IOException){}
            }
        });worker.IsBackground=true;worker.Start();return worker;
    }
    static void AtomicReaders()
    {
        var run=Cancelled("atomic-transient");string next=NextHead(run),old=Hash(run.Head);
        var held=new FileStream(run.Head,FileMode.Open,FileAccess.Read,FileShare.Read);
        string probe=Path.Combine(run.Folder,"reader-block-probe.tmp");File.WriteAllText(probe,next,Encoding.UTF8);
        bool blocked=false;try{File.Replace(probe,run.Head,null);}catch(IOException){blocked=true;}
        Check(blocked&&Hash(run.Head)==old&&File.Exists(probe),"controlled reader denies atomic replacement without changing either file");
        using(var stop=new ManualResetEvent(false))using(var observed=new ManualResetEvent(false)){
            var release=AfterFlushedAtomic(run,stop,observed,()=>{Thread.Sleep(60);held.Dispose();});
            Exception error;var clock=System.Diagnostics.Stopwatch.StartNew();
            try{error=AtomicFailure(run.Head,next,CancellationToken.None);}finally{stop.Set();Check(release.Join(3000),"transient reader worker exits within bound");held.Dispose();}
            Check(error==null&&observed.WaitOne(0),"atomic write survives a real transient reader after its new file was flushed");
            Check(clock.ElapsedMilliseconds<3000&&File.ReadAllText(run.Head,Encoding.UTF8)==next,"transient atomic replacement publishes the exact new checkpoint within bound");
            Check(ResumableCapture.Inspect(run.Head).Status=="copying"&&AtomicPartials(run).Length==0,"successful atomic replacement is valid and leaves no GUID partial");
        }
        run=Cancelled("atomic-permanent");next=NextHead(run);old=Hash(run.Head);string payload=Hash(run.Partial),journal=Hash(run.Head+".chunks.jsonl");
        using(held=new FileStream(run.Head,FileMode.Open,FileAccess.Read,FileShare.Read)){
            var clock=System.Diagnostics.Stopwatch.StartNew();var error=AtomicFailure(run.Head,next,CancellationToken.None);
            Check(error is IOException&&clock.ElapsedMilliseconds>=100&&clock.ElapsedMilliseconds<3000,"permanent reader fails after bounded atomic retries");
            Check(Hash(run.Head)==old&&ResumableCapture.Inspect(run.Head).Status=="cancelled","permanent reader cannot damage or replace the old valid checkpoint");
            Check(Hash(run.Partial)==payload&&Hash(run.Head+".chunks.jsonl")==journal,"permanent replacement failure leaves captured payload and durable journal unchanged");
            var staging=AtomicPartials(run);Check(staging.Length==1&&File.ReadAllText(staging[0],Encoding.UTF8)==next,"failed new checkpoint bytes remain only in a non-authoritative GUID partial");
        }
        run=Cancelled("atomic-cancel");next=NextHead(run);old=Hash(run.Head);
        using(held=new FileStream(run.Head,FileMode.Open,FileAccess.Read,FileShare.Read))
        using(var token=new CancellationTokenSource())using(var stop=new ManualResetEvent(false))using(var observed=new ManualResetEvent(false)){
            var cancel=AfterFlushedAtomic(run,stop,observed,()=>{Thread.Sleep(10);token.Cancel();});Exception error;
            var clock=System.Diagnostics.Stopwatch.StartNew();
            try{error=AtomicFailure(run.Head,next,token.Token);}finally{stop.Set();Check(cancel.Join(3000),"atomic cancellation worker exits within bound");}
            Check(error is OperationCanceledException&&observed.WaitOne(0)&&clock.ElapsedMilliseconds<2000,"cancellation interrupts a real atomic reader retry wait");
            Check(Hash(run.Head)==old&&AtomicPartials(run).Length==0,"cancelled atomic write preserves old proof and cleans its own new stage");
        }
        using(var token=new CancellationTokenSource()){
            token.Cancel();Check(AtomicFailure(run.Head,next,token.Token) is OperationCanceledException&&AtomicPartials(run).Length==0,"pre-cancelled atomic operation creates no staging file");
        }
        var retry=typeof(ResumableCapture).GetMethod("RetryAtomic",BindingFlags.Static|BindingFlags.NonPublic);
        foreach(uint code in new uint[]{0x80070020U,0x80070021U,0x80070497U})Check((bool)retry.Invoke(null,new object[]{new IOException("owned safe Windows retry",unchecked((int)code))}),"safe unchanged-name Windows error may retry "+code);
        foreach(uint code in new uint[]{0x80070498U,0x80070499U,0x80070005U})Check(!(bool)retry.Invoke(null,new object[]{new IOException("owned non-retryable Windows error",unchecked((int)code))}),"changed-name/permission Windows error is never blindly retried "+code);
    }
    static void CaptureAtomicCancellation()
    {
        var run=Cancelled("capture-atomic-cancel");FileStream held=null;Thread worker=null;
        using(var input=new TestSource(data))using(var token=new CancellationTokenSource())
        using(var stop=new ManualResetEvent(false))using(var observed=new ManualResetEvent(false)){
            OperationCanceledException cancelled=null;
            try{Copy(input,run,true,progress:(done,total)=>{
                if(held==null){held=new FileStream(run.Head,FileMode.Open,FileAccess.Read,FileShare.Read);
                    worker=AfterFlushedAtomic(run,stop,observed,()=>{Thread.Sleep(10);token.Cancel();});}
            },token:token.Token);}catch(OperationCanceledException error){cancelled=error;}
            finally{stop.Set();if(worker!=null)Check(worker.Join(3000),"capture cancellation worker terminates");if(held!=null)held.Dispose();}
            Check(cancelled!=null&&observed.WaitOne(0)&&cancelled.Data.Contains("CheckpointStatusNotSaved"),"failure to save final cancelled status cannot replace the original cancellation");
            var info=ResumableCapture.Inspect(run.Head);
            Check(info.CompletedBytes==ResumableCapture.ChunkBytes&&info.Status=="copying","held checkpoint retains its last valid durable prefix instead of false completion");
            Check(input.Writes==0&&AtomicPartials(run).Length==1,"interrupted capture never writes source and retains failed status only as non-authoritative staging");
        }
        using(var input=new TestSource(data))Check(Copy(input,run,true).Sha256==Hash(data),"capture safely resumes from old proof after a cancelled atomic update");
    }
    static void CaptureAtomicFailure()
    {
        var run=Cancelled("capture-atomic-failure");FileStream held=null;string oldHead=null;
        using(var input=new TestSource(data)){
            IOException failure=null;var clock=System.Diagnostics.Stopwatch.StartNew();
            try{Copy(input,run,true,progress:(done,total)=>{
                if(held==null){oldHead=Hash(run.Head);held=new FileStream(run.Head,FileMode.Open,FileAccess.Read,FileShare.Read);}
            });}catch(IOException error){failure=error;}finally{if(held!=null)held.Dispose();}
            Check(failure!=null&&failure.Data.Contains("AtomicCheckpointWriteFailed")&&clock.ElapsedMilliseconds<3000,"capture reports a bounded atomic checkpoint failure without a status-write fallback");
            Check(Hash(run.Head)==oldHead&&ResumableCapture.Inspect(run.Head).CompletedBytes==ResumableCapture.ChunkBytes,"failed capture checkpoint keeps its previous valid durable prefix");
            Check(AtomicPartials(run).Length==1&&input.Writes==0,"failed capture does not retry through final status saving or write the source");
        }
        using(var input=new TestSource(data))Check(Copy(input,run,true).Sha256==Hash(data),"persistent reader failure can safely resume after the reader closes");
    }
    static void IncompleteAtomicReaderPreservesOriginalError()
    {
        var run=Cancelled("capture-incomplete-held");FileStream held=null;bool triggerEof=false;
        using(var input=new TestSource(data){Zero=(p,n)=>triggerEof&&p>=ResumableCapture.ChunkBytes}){
            EndOfStreamException failure=null;
            try{Copy(input,run,true,progress:(done,total)=>{
                if(held==null&&done>=ResumableCapture.ChunkBytes){
                    held=new FileStream(run.Head,FileMode.Open,FileAccess.Read,FileShare.Read);
                    triggerEof=true;
                }
            });}catch(EndOfStreamException error){failure=error;}finally{if(held!=null)held.Dispose();}
            Check(failure!=null&&failure.Data.Contains("CheckpointStatusNotSaved"),"failure to save incomplete status cannot mask the original stream exception");
            Check(ResumableCapture.Inspect(run.Head).Status=="copying","held checkpoint retains previous valid durable status");
        }
    }
    static void KilledCaptureProcess()
    {
        var run=new Run("process-kill");string source=Path.Combine(run.Folder,"source.bin"),ready=Path.Combine(run.Folder,"ready.txt");
        File.WriteAllBytes(source,data);string original=Hash(source);
        var start=new System.Diagnostics.ProcessStartInfo(typeof(ResumableCaptureTests).Assembly.Location,
            "--capture-worker \""+source+"\" \""+run.Folder+"\" \""+ready+"\"")
            {UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true};
        using(var child=System.Diagnostics.Process.Start(start))
        {
            try
            {
                var timer=System.Diagnostics.Stopwatch.StartNew();
                while(!File.Exists(ready)&&!child.HasExited&&timer.Elapsed<TimeSpan.FromSeconds(30))Thread.Sleep(10);
                Check(File.Exists(ready),"owned capture worker reaches a flushed and committed chunk");
                child.Kill();Check(child.WaitForExit(10000),"owned capture worker terminates without graceful cleanup");
            }
            finally{if(!child.HasExited){child.Kill();child.WaitForExit(10000);}}
        }
        Check(ResumableCapture.Inspect(run.Head).CompletedBytes==ResumableCapture.ChunkBytes,"process crash preserves the exact durable capture prefix");
        using(var input=new TestSource(data))
        {
            var result=Copy(input,run,true);
            Check(result.ResumedBytes==ResumableCapture.ChunkBytes&&result.Sha256==original,"fresh parent resumes killed capture to exact source SHA");
            Check(!input.Reads.Any(x=>x.Offset==0&&x.Count==ResumableCapture.ChunkBytes),"crash resume does not copy the acknowledged source body again");
            Check(input.Writes==0,"crash resume keeps the source read-only");
        }
        Check(Hash(source)==original&&ResumableCapture.VerifyCompletedImage(run.Head,run.Partial,CancellationToken.None).Sha256==original,
            "killed capture verifies its completed image and preserves the owned source file");
    }
    static void OutputWriteFailure()
    {
        var run=new Run("output-write-denied");FileStream held=null;bool failed=false;
        using(var input=new TestSource(data))
        {
            input.BeforeRead=(at,count)=>
            {
                if(held!=null||at!=ResumableCapture.ChunkBytes||count!=ResumableCapture.ChunkBytes)return;
                held=new FileStream(run.Partial,FileMode.Open,FileAccess.Read,FileShare.ReadWrite);
                held.Lock(ResumableCapture.ChunkBytes,512);
            };
            try{Copy(input,run);}catch(IOException){failed=true;}
            finally{if(held!=null){held.Unlock(ResumableCapture.ChunkBytes,512);held.Dispose();}}
            Check(failed&&held!=null,"real OS output range lock interrupts capture writing");
            Check(input.Writes==0,"output write failure never writes source bytes");
        }
        var info=ResumableCapture.Inspect(run.Head);
        Check(info.CompletedBytes==ResumableCapture.ChunkBytes&&info.Status=="incomplete","failed output write cannot acknowledge an unfinished chunk");
        using(var input=new TestSource(data))
        {
            var result=Copy(input,run,true);
            Check(result.ResumedBytes==ResumableCapture.ChunkBytes&&result.Sha256==Hash(data),"capture resumes exactly after the OS output lock closes");
            Check(!input.Reads.Any(x=>x.Offset==0&&x.Count==ResumableCapture.ChunkBytes),"output failure resume retains confirmed source progress");
        }
    }
    public static int Main(string[] args)
    {
        try{
            if(args.Length==2&&args[0]=="--inspect"){var info=ResumableCapture.Inspect(args[1]);Console.WriteLine("INSPECT OK "+info.Status);return 0;}
            if(args.Length==4&&args[0]=="--capture-worker")
            {
                var run=new Run(args[2],true);
                using(var source=new FileStream(args[1],FileMode.Open,FileAccess.Read,FileShare.Read))
                    ResumableCapture.Copy(source,run.Partial,source.Length,512,Identity,run.Head,run.Map,CancellationToken.None,
                        (done,total)=>{if(done==ResumableCapture.ChunkBytes){File.WriteAllText(args[3],"committed");Thread.Sleep(Timeout.Infinite);}},()=>true);
                return 3;
            }
            string project=Path.GetFullPath(args.Length>0?args[0]:Directory.GetCurrentDirectory());root=Path.Combine(project,".build","resume-capture-tests-"+DateTime.UtcNow.ToString("yyyyMMddTHHmmssfffZ"));Directory.CreateDirectory(root);data=new byte[ResumableCapture.ChunkBytes*2+512];new Random(3301).NextBytes(data);string original=Hash(data);
            ExactAndResume();Rejections();ReadErrors();FairBoundedRetry();PendingRepair(false,false);PendingRepair(true,false);PendingRepair(false,true);GroupedPendingReplay();SmallGeometry();CompletedVerification();AtomicReaders();CaptureAtomicCancellation();CaptureAtomicFailure();IncompleteAtomicReaderPreservesOriginalError();KilledCaptureProcess();OutputWriteFailure();Check(Hash(data)==original,"all synthetic source bytes remain unchanged");
            string summary="PASS ResumableCapture: "+checks+" checks; exact/rescue resume, output hashes and journal/source identity,16x4KiB sampled source checks (not arbitrary-write detection), good-first late bounded retry, bad ranges, transactional torn repair, cancellation/disconnect/EOF/alignment, tamper/path/hardlink rejection, owned worker kill, OS output range-lock, bounded atomic reader retries/cancellation and unchanged durable data; synthetic regular files/streams only. Results: "+root;
            Console.WriteLine(summary);File.WriteAllText(Path.Combine(project,"tests","ResumableCaptureTests.result.txt"),summary,Encoding.UTF8);return 0;
        }catch(Exception ex){
            if(Environment.GetEnvironmentVariable("GITHUB_ACTIONS")=="true"){
                var frames=new System.Diagnostics.StackTrace(ex,false).GetFrames()??new System.Diagnostics.StackFrame[0];
                Console.WriteLine("::error title=Capture check failure location::"+ex.GetType().Name+"; hr="+ex.HResult.ToString("x8")+"; "+String.Join(" > ",frames.Take(6).Select(frame=>frame.GetMethod()==null?"unknown":frame.GetMethod().Name)));
            }
            Console.Error.WriteLine(ex);return 1;
        }
    }
    static void SmallGeometry()
    {
        foreach(int sector in new[]{512,1024,2048,4096}){
            var run=new Run("geometry"+sector);byte[] bytes=new byte[sector];new Random(sector).NextBytes(bytes);using(var input=new TestSource(bytes)){
                var result=ResumableCapture.Copy(input,run.Partial,bytes.Length,sector,Identity,run.Head,run.Map,CancellationToken.None,null,null);Check(result.Sha256==Hash(bytes)&&new FileInfo(run.Partial).Length==bytes.Length,"small aligned source "+sector+" exact");Check(ResumableCapture.Inspect(run.Head).SectorSize==sector,"geometry stored "+sector);
            }
        }
        foreach(int sector in new[]{0,256,513,8192}){var run=new Run("invalid-geometry"+sector);using(var input=new TestSource(data)){bool failed=false;try{ResumableCapture.Copy(input,run.Partial,data.Length,sector,Identity,run.Head,run.Map,CancellationToken.None,null,null);}catch(IOException){failed=true;}Check(failed&&Directory.GetFiles(run.Folder).Length==0,"invalid geometry rejected before files "+sector);}}
    }
    static void CompletedVerification()
    {
        var run=new Run("verify-promoted");using(var input=new TestSource(data))Copy(input,run);string image=Path.Combine(run.Folder,"usb.dd");File.Move(run.Partial,image);var snapshots=Directory.GetFiles(run.Folder).ToDictionary(x=>x,Hash);var result=ResumableCapture.VerifyCompletedImage(run.Head,image,CancellationToken.None);Check(result.Sha256==Hash(data)&&result.CopiedBytes==data.Length&&result.UnreadBytes==0,"promoted complete image verified without source device or loose SHA sidecar");Check(snapshots.All(x=>File.Exists(x.Key)&&Hash(x.Key)==x.Value),"completed verifier writes no image/control file");
        using(var input=new FileStream(image,FileMode.Open,FileAccess.Write)){input.Position=9000;input.WriteByte(123);}string changed=Hash(image),head=Hash(run.Head);bool rejected=false;try{ResumableCapture.VerifyCompletedImage(run.Head,image,CancellationToken.None);}catch(IOException){rejected=true;}Check(rejected&&Hash(image)==changed&&Hash(run.Head)==head,"changed completed image rejected without overwriting proof");
        using(var input=new FileStream(image,FileMode.Open,FileAccess.Write))input.SetLength(data.Length-512);changed=Hash(image);rejected=false;try{ResumableCapture.VerifyCompletedImage(run.Head,image,CancellationToken.None);}catch(IOException){rejected=true;}Check(rejected&&Hash(image)==changed,"truncated promoted image rejected unchanged");
        run=Cancelled("verify-incomplete");rejected=false;try{ResumableCapture.VerifyCompletedImage(run.Head,run.Partial,CancellationToken.None);}catch(IOException){rejected=true;}Check(rejected,"cancelled/incomplete capture cannot be verified as complete");
        run=new Run("verify-holes");using(var input=new TestSource(data){Fault=(p,n)=>Overlap(p,n,1024,512)})Copy(input,run,rescue:true);result=ResumableCapture.VerifyCompletedImage(run.Head,run.Partial,CancellationToken.None);byte[] expected=(byte[])data.Clone();Array.Clear(expected,1024,512);Check(result.Sha256==Hash(expected)&&result.UnreadBytes==512&&result.Ranges.Count==1,"completed verification retains holes instead of claiming intact image");
        using(var token=new CancellationTokenSource()){token.Cancel();rejected=false;try{ResumableCapture.VerifyCompletedImage(run.Head,run.Partial,token.Token);}catch(OperationCanceledException){rejected=true;}Check(rejected,"completed verification cancels before reads");}
    }
}
