using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Threading;
using UsbRecovery;

// Bounded regular-file test of the actual shared range-output implementation
// used by the photo, container and user-signature recovery engines. The only
// work is performed in this process; there is no GUI, child worker or device.
internal static class RecoveryRangeAllocationTests
{
    const int Cycles=20;
    const int SmallRecords=16;
    const string Folder="owned";
    static string root,image;
    static byte[] input;
    static readonly Type Output=typeof(RecoveryRangeRecord).Assembly.GetType("UsbRecovery.RecoveryRangeOutput",true);
    static readonly MethodInfo PlanMethod=Output.GetMethod("Plan"), RestoreMethod=Output.GetMethod("Restore"), RestoreAllMethod=Output.GetMethod("RestoreAll");
    static readonly string[] Expected=new string[SmallRecords+1];
    static int checks;
    static void Check(bool ok,string detail){checks++;if(!ok)throw new Exception(detail);}
    static string Hash(byte[] bytes,int offset,int length)
    { using(var sha=SHA256.Create())return BitConverter.ToString(sha.ComputeHash(bytes,offset,length)).Replace("-","").ToLowerInvariant(); }
    static string HashFile(string path)
    { using(var f=File.OpenRead(path))using(var sha=SHA256.Create())return BitConverter.ToString(sha.ComputeHash(f)).Replace("-","").ToLowerInvariant(); }
    static long Offset(int i){return i==SmallRecords?4099:11+i*79;}
    static int Length(int i){return i==SmallRecords?70003:1+i*3;}
    static string Target(string directory,RecoveryRangeRecord plan){return Path.Combine(directory,plan.Path);}
    static object New(string directory,FileStream file,CancellationToken cancel)
    {return Activator.CreateInstance(Output,new object[]{directory,Folder,file,131072L,cancel,null});}
    static object Call(MethodInfo method,object owner,params object[] args)
    {try{return method.Invoke(owner,args);}catch(TargetInvocationException ex){throw ex.InnerException;}}
    static RecoveryRangeRecord Plan(object owner,int i)
    {return (RecoveryRangeRecord)Call(PlanMethod,owner,Offset(i),(long)Length(i),".bin",null);}
    static long Run(int cycle)
    {
        string directory=Directory.CreateDirectory(Path.Combine(root,"r"+cycle)).FullName;
        var records=new List<RecoveryRangeRecord>();
        var timer=Stopwatch.StartNew();
        long start=GC.GetAllocatedBytesForCurrentThread();
        long allocated;
        using(var file=new FileStream(image,FileMode.Open,FileAccess.Read,FileShare.Read))
        {
            object owner=New(directory,file,CancellationToken.None);
            // Plan and publish every range, including one spanning the 64 KiB
            // chunk boundary. Verify the actual saved prefix on resumed output.
            for(int i=0;i<Expected.Length;i++)
            {
                var record=Plan(owner,i);
                Check(record.Sha256==Expected[i],"planned source digest");
                records.Add(record);
                Call(RestoreMethod,owner,record);
            }
            // Fresh owner = separate logical resume binding the same source.
            object resumed=New(directory,file,CancellationToken.None);
            Call(RestoreAllMethod,resumed,records,(long)input.Length);
            allocated=GC.GetAllocatedBytesForCurrentThread()-start;
            timer.Stop();
            // The token is cancelled after planning. No named file may be
            // published by that interrupted Restore; source remains caller-owned.
            string cancelledDirectory=Directory.CreateDirectory(Path.Combine(directory,"cancel")).FullName;
            using(var cancel=new CancellationTokenSource())
            {
                object interruption=New(cancelledDirectory,file,cancel.Token);
                RecoveryRangeRecord pending=Plan(interruption,0);cancel.Cancel();
                bool cancelled=false;
                try{Call(RestoreMethod,interruption,pending);}catch(OperationCanceledException){cancelled=true;}
                Check(cancelled&&!File.Exists(Target(cancelledDirectory,pending))&&file.CanRead,"cancelled without publication or source closure");
            }
        }
        // Independent source digests and complete output hashes are checked
        // outside the allocation measurement.
        for(int i=0;i<Expected.Length;i++)
        {
            string target=Target(directory,records[i]);
            Check(new FileInfo(target).Length==Length(i)&&HashFile(target)==Expected[i],"published bytes match synthetic source");
        }
        using(var lease=new FileStream(image,FileMode.Open,FileAccess.ReadWrite,FileShare.None))
            Check(lease.Length==input.Length,"read leases released after cycle");
        Console.WriteLine("cycle {0}: {1:N0} allocated bytes; {2} ms; {3} verified files",cycle,allocated,timer.ElapsedMilliseconds,records.Count);
        return allocated;
    }

    static void Sample(Process proc,out long managed,out long privateBytes,out long working,out int handles)
    {
        GC.Collect();GC.WaitForPendingFinalizers();GC.Collect();
        managed=GC.GetTotalMemory(true);
        proc.Refresh();
        privateBytes=proc.PrivateMemorySize64;working=proc.WorkingSet64;handles=proc.HandleCount;
    }
    static int Main(string[] args)
    {
        try {
            root=Path.GetFullPath(args[0]);if(Directory.Exists(root))throw new IOException("Fresh owned fixture directory required.");
            Directory.CreateDirectory(root);
            input=new byte[128*1024];new Random(44321).NextBytes(input);image=Path.Combine(root,"source.dd");File.WriteAllBytes(image,input);
            string sourceHash=Hash(input,0,input.Length);
            for(int i=0;i<Expected.Length;i++)Expected[i]=Hash(input,(int)Offset(i),Length(i));
            Run(-1);Run(0);
            long allocMin=long.MaxValue,allocMax=0,managedMin=long.MaxValue,managedMax=0,privateMin=long.MaxValue,privateMax=0,workingMin=long.MaxValue,workingMax=0;
            using(var proc=Process.GetCurrentProcess()){
                long initialManaged,initialPrivate,initialWorking;int initialHandles;
                Sample(proc,out initialManaged,out initialPrivate,out initialWorking,out initialHandles);
                Console.WriteLine("warm post-GC: managed {0}, private {1}, working {2}, handles {3}",initialManaged,initialPrivate,initialWorking,initialHandles);
                long managed=0,privateBytes=0,working=0;int handles=0,handlesMin=int.MaxValue,handlesMax=0;
                for(int n=1;n<=Cycles;n++){
                    long allocated=Run(n);
                    allocMin=Math.Min(allocated,allocMin);allocMax=Math.Max(allocated,allocMax);
                    Sample(proc,out managed,out privateBytes,out working,out handles);
                    managedMin=Math.Min(managedMin,managed);managedMax=Math.Max(managedMax,managed);
                    privateMin=Math.Min(privateMin,privateBytes);privateMax=Math.Max(privateMax,privateBytes);
                    workingMin=Math.Min(workingMin,working);workingMax=Math.Max(workingMax,working);
                    handlesMin=Math.Min(handlesMin,handles);handlesMax=Math.Max(handlesMax,handles);
                    Console.WriteLine("post-GC {0}: managed {1}, private {2}, working {3}, handles {4}",n,managed,privateBytes,working,handles);
                }
                Console.WriteLine("20-cycle allocation range: {0:N0}..{1:N0} bytes",allocMin,allocMax);
                Console.WriteLine("20-cycle retained managed range: {0:N0}..{1:N0}, final minus warm {2:N0}",managedMin,managedMax,managed-initialManaged);
                Console.WriteLine("20-cycle private range: {0:N0}..{1:N0}, final minus warm {2:N0}",privateMin,privateMax,privateBytes-initialPrivate);
                Console.WriteLine("20-cycle working-set range: {0:N0}..{1:N0}, final minus warm {2:N0}, peak {3:N0}",workingMin,workingMax,working-initialWorking,proc.PeakWorkingSet64);
                Console.WriteLine("20-cycle process handles range: {0}..{1}; final minus warm {2}",handlesMin,handlesMax,handles-initialHandles);
                if(args.Length<2||args[1]!="measure-only"){
                    Check(allocMax<2L*1024*1024,"range copy scratch must not allocate 64 KiB per plan/restore/verify");
                    Check(managedMax-initialManaged<8L*1024*1024,"bounded test post-GC managed growth budget");
                }
            }
            Check(HashFile(image)==sourceHash,"original synthetic source unchanged over all cycles");
            Console.WriteLine("PASS RecoveryRangeAllocationTests: "+checks+" checks; 20 measured cycles + warm-up");return 0;
        }catch(Exception error){Console.Error.WriteLine(error);return 1;}
    }
}
