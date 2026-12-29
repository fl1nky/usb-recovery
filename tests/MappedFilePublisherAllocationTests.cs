using System;
using System.Collections;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Threading;
using UsbRecovery;

// Use the actual managed engine; all paths are owned fixtures in the supplied
// fresh .build directory. No raw device, native worker, or GUI is involved.
public static class MappedFilePublisherAllocationTests
{
    const int Unit = 1024 * 1024;
    const int Length = 8 * Unit + 73;
    const int SourceLength = 6 * Unit + 73;
    const string Method = "fragmented-media";
    static int checks;
    static string root, image, sourceHash, expectedHash;
    static byte[] expectedSource;
    static readonly Assembly App = typeof(RecoverySession).Assembly;
    static void Check(bool ok, string detail) { checks++; if (!ok) throw new Exception(detail); }
    static string Hex(byte[] data) { using (var sha=SHA256.Create()) return BitConverter.ToString(sha.ComputeHash(data)).Replace("-","").ToLowerInvariant(); }
    static string Hash(string path) { using (var sha=SHA256.Create()) using(var fs=File.OpenRead(path)) return BitConverter.ToString(sha.ComputeHash(fs)).Replace("-","").ToLowerInvariant(); }
    static object New(string name) { return Activator.CreateInstance(App.GetType("UsbRecovery."+name,true),true); }
    static void Set(object owner, string name, object value) { owner.GetType().GetField(name).SetValue(owner,value); }

    static object Plan(string path)
    {
        var plan=New("RecoveryMappedFilePlan");
        Set(plan,"ArchiveRoot",path);Set(plan,"OutputRoot",Path.Combine(path,"payloads"));
        Set(plan,"RelativeOutput","candidate-{sha256}.bin"); Set(plan,"Provenance","allocation-test-v1");Set(plan,"Length",(long)Length);
        Set(plan,"ExpectedSha256",expectedHash);Set(plan,"ContentAddressed",true);
        var ranges=(IList)plan.GetType().GetField("Ranges").GetValue(plan);
        // Include sparse ranges in mid-unit and at unit boundaries, plus short final unit.
        AddRange(ranges,0,0,Unit+103); AddRange(ranges,-1,Unit+103,Unit-103);
        AddRange(ranges,Unit+103,2L*Unit,3*Unit);
        AddRange(ranges,-1,5L*Unit,Unit);
        AddRange(ranges,0,6L*Unit,2*Unit+73);
        return plan;
    }
    static void AddRange(IList list, long imageAt,long logicalAt,long length)
    {
        var range=New("RecoveryMappedRange");Set(range,"ImageOffset",imageAt);Set(range,"LogicalOffset",logicalAt);Set(range,"Length",length);list.Add(range);
    }
    static void Fixture()
    {
        expectedSource=new byte[SourceLength];new Random(8035).NextBytes(expectedSource);
        image=Path.Combine(root,"owned.bin");File.WriteAllBytes(image,expectedSource);sourceHash=Hash(image);
        byte[] expected=new byte[Length];
        Buffer.BlockCopy(expectedSource,0,expected,0,Unit+103);
        Buffer.BlockCopy(expectedSource,Unit+103,expected,2*Unit,3*Unit);
        Buffer.BlockCopy(expectedSource,0,expected,6*Unit,2*Unit+73);
        expectedHash=Hex(expected);
    }

    sealed class State
    {
        public readonly string Path;
        public RecoveryMethodCheckpoint Anchor;
        public State(string name) { Path=System.IO.Path.Combine(root,name);Directory.CreateDirectory(Path); }
        public string Output { get { return System.IO.Path.Combine(Path,"payloads","candidate-"+expectedHash+".bin"); } }
    }

    static string Run(State state, CancellationToken token, Action<string> progress)
    {
        var checkpoint=New("RecoveryCheckpointContext");
        Set(checkpoint,"Directory",state.Path);Set(checkpoint,"Method",Method);Set(checkpoint,"Settings","allocation-test-v1");
        Set(checkpoint,"SourceSha256",sourceHash);Set(checkpoint,"Resume",state.Anchor);
        Set(checkpoint,"Commit",(Action<RecoveryMethodCheckpoint>)(a=>state.Anchor=a));
        using(var input=new FileStream(image,FileMode.Open,FileAccess.Read,FileShare.Read))
        {
            object publisher=null;
            try {
                publisher=Activator.CreateInstance(App.GetType("UsbRecovery.RecoveryMappedFilePublisher",true),
                    new object[]{input,Plan(state.Path),checkpoint,token,null,progress,null});
                return (string)publisher.GetType().GetMethod("Run").Invoke(publisher,null);
            } catch(TargetInvocationException ex){throw ex.InnerException;}
            finally { if(publisher!=null)((IDisposable)publisher).Dispose(); }
        }
    }

    static long Measure(State state, string label)
    {
        var timer=Stopwatch.StartNew();
        long before=GC.GetAllocatedBytesForCurrentThread();
        var result=Run(state,CancellationToken.None,null);
        long count=GC.GetAllocatedBytesForCurrentThread()-before;
        timer.Stop();
        Check(result==expectedHash&&Hash(state.Output)==expectedHash,"exact mapped source and logical zero fill: "+label);
        Console.WriteLine("{0}: {1:N0} managed allocation bytes; {2} ms after warm-up; exact sha256 {3}",label,count,timer.ElapsedMilliseconds,result);
        return count;
    }

    static State Interrupt(string name)
    {
        var state=new State(name);bool stopped=false;
        using(var cts=new CancellationTokenSource()) {
            try { Run(state,cts.Token,m=>{if(m.Contains("mapped bytes "+(6*Unit)+" "))cts.Cancel();}); }
            catch(OperationCanceledException){stopped=true;}
        }
        Check(stopped&&state.Anchor!=null&&!File.Exists(state.Output),"real interrupted and checkpointed publisher");
        var partials=Directory.GetFiles(Path.Combine(state.Path,Method+".state","work"),"*.partial");
        Check(partials.Length==1&&new FileInfo(partials[0]).Length==6*Unit,"exact durable prefix size");
        // Model the checkpoint-tail case: source bytes written after the previous
        // anchor, not yet acknowledged. The resumed writer must verify each byte.
        using(var tail=new FileStream(partials[0],FileMode.Append,FileAccess.Write,FileShare.None))
            tail.Write(expectedSource,0,731);
        // Verify that the exact same checkpoint rejects a single changed tail byte.
        // Leave the owned fixture in its original state and resume normally.
        long last=new FileInfo(partials[0]).Length-1;
        using(var tail=new FileStream(partials[0],FileMode.Open,FileAccess.ReadWrite,FileShare.None))
        {
            tail.Position=last;tail.WriteByte((byte)(expectedSource[730]^1));
        }
        string wrongHash=Hash(partials[0]);
        long sequence=state.Anchor.Sequence;
        bool rejected=false;
        try { Run(state,CancellationToken.None,null); }
        catch(IOException error) { rejected=error.Message=="MAPPED_FILE_WORK_CHANGED"; }
        Check(rejected&&state.Anchor.Sequence==sequence&&!File.Exists(state.Output)&&Hash(partials[0])==wrongHash,
            "changed unacknowledged tail rejected without advancing or writing");
        using(var tail=new FileStream(partials[0],FileMode.Open,FileAccess.ReadWrite,FileShare.None))
        {
            tail.Position=last;tail.WriteByte(expectedSource[730]);
        }
        return state;
    }

    static void SourceImmutableAndReleased()
    {
        using(var source=new FileStream(image,FileMode.Open,FileAccess.ReadWrite,FileShare.None))
            Check(source.Length==SourceLength,"source read lease closed");
        Check(Hash(image)==sourceHash,"source unchanged");
    }

    public static int Main(string[] args)
    {
        try {
            root=Path.GetFullPath(args[0]);
            if(Directory.Exists(root)) throw new IOException("Fresh owned fixture directory required.");
            Directory.CreateDirectory(root);
            Fixture();
            // The first complete real assembly call also warms JSON reflection/cache.
            Measure(new State("warm"),"warm");
            long fresh=Measure(new State("fresh"),"fresh");
            long resume=Measure(Interrupt("resume"),"resume+verified prefix and unacknowledged tail");
            SourceImmutableAndReleased();
            // The threshold is based on the measured cold-allocation budget
            // documented by the baseline/after comparison, not retained heap size.
            if(args.Length<2||args[1]!="measure-only") {
                Check(fresh<12L*Unit,"fresh allocation budget");
                Check(resume<12L*Unit,"resume allocation budget");
            }
            Console.WriteLine("PASS MappedFilePublisherAllocationTests: "+checks+" checks; read-only source, sparse slices, short last unit, resume and tail parity");
            return 0;
        } catch(Exception error){Console.Error.WriteLine(error);return 1;}
    }
}
