using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading;
using System.Web.Script.Serialization;
using UsbRecovery;

// Only opens manifest-listed regular files. Never enumerates drives.
public static class MediaBenchmark
{
    const int BudgetMilliseconds = 5 * 60 * 1000;
    static string Hash(string path){return RecoveryCore.HashFile(path,CancellationToken.None,(a,b)=>{});}
    static readonly JavaScriptSerializer Json=new JavaScriptSerializer{MaxJsonLength=32*1024*1024};

    // A case is only complete when every recorded engine stage completed. Before
    // this verdict existed, a run whose media stage failed was still reported as
    // "completed" with no candidates, which reads like a product miss.
    class StageSummary
    {
        public List<object> Rows = new List<object>();
        public bool AllComplete = true;

        public static StageSummary Read(string runDirectory)
        {
            var summary = new StageSummary();
            string path = Path.Combine(runDirectory, "scan-stages.json");
            if (!File.Exists(path))
            {
                summary.AllComplete = false;
                summary.Rows.Add(new { method = "unknown", status = "missing_evidence", reason = "scan-stages.json was not written" });
                return summary;
            }
            var document = Json.Deserialize<Dictionary<string, object>>(File.ReadAllText(path));
            object raw;
            if (document == null || !document.TryGetValue("stages", out raw) || raw == null)
            {
                summary.AllComplete = false;
                summary.Rows.Add(new { method = "unknown", status = "missing_evidence", reason = "scan-stages.json has no stages" });
                return summary;
            }
            foreach (Dictionary<string, object> row in (IEnumerable)raw)
            {
                string method = Convert.ToString(row.ContainsKey("method") ? row["method"] : "");
                string status = Convert.ToString(row.ContainsKey("status") ? row["status"] : "");
                string reason = Convert.ToString(row.ContainsKey("reason") ? row["reason"] :
                    row.ContainsKey("message") ? row["message"] : "");
                summary.Rows.Add(new { method = method, status = status, reason = reason });
                if (status != "complete" && status != "reused") summary.AllComplete = false;
            }
            return summary;
        }
    }

    static string OptionsHash(object options)
    {
        using (var hash = System.Security.Cryptography.SHA256.Create())
        {
            byte[] digest = hash.ComputeHash(System.Text.Encoding.UTF8.GetBytes(Json.Serialize(options)));
            return BitConverter.ToString(digest).Replace("-", "").ToLowerInvariant();
        }
    }

    public static int Main(string[] args)
    {
        try{
            if(args.Length<3)throw new ArgumentException("Usage: corpus-directory output-directory run-label [case-name]");
            string corpus=Path.GetFullPath(args[0]),output=Path.GetFullPath(args[1]);
            if(Directory.Exists(output)||File.Exists(output))throw new IOException("Benchmark output already exists");
            Directory.CreateDirectory(output);
            string manifestPath=Path.Combine(corpus,"manifest.json"),manifestBefore=Hash(manifestPath);
            var manifest=Json.Deserialize<Dictionary<string,object>>(File.ReadAllText(manifestPath));
            string applicationBefore=Hash(typeof(RecoveryCore).Assembly.Location);
            string helperBefore=File.Exists(HelperClient.Executable)?Hash(HelperClient.Executable):null;
            string carver=Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"tools","testdisk-7.2","photorec_win.exe");
            string carverBefore=File.Exists(carver)?Hash(carver):null;
            var results=new List<object>();
            foreach(Dictionary<string,object> item in (IEnumerable)manifest["cases"]){
                string name=(string)item["name"];if(args.Length>3&&name!=args[3])continue;
                string image=RecoveryCatalog.SafeFile(corpus,(string)item["image"]);
                if((File.GetAttributes(image)&FileAttributes.ReparsePoint)!=0)throw new IOException("Image is a link");
                string before=Hash(image);if(before!=(string)item["sha256"])throw new IOException("Corpus image checksum mismatch");
                string run=Path.Combine(output,name);Directory.CreateDirectory(run);
                string baseline=Path.Combine(run,"baseline.sha256");File.WriteAllText(baseline,before);
                var options=new RecoveryOptions{FatMetadata=true,NtfsMetadata=true,LostPartitions=true,AlternateFat=true,OrphanDirectories=true,MetadataRescue=true,Signatures=true,EmbeddedPhotos=true,Containers=true,ArchiveMembers=true,SmallBlocks=true,JpegFragments=true,KeepCorrupted=true};
                // Add future optional media stages without requiring the old baseline
                // assembly to know those fields. Actual configuration is serialized.
                foreach(string field in new[]{"FragmentedPhotos","FragmentedMedia","FragmentedVideo"}){
                    var property=typeof(RecoveryOptions).GetField(field);if(property!=null&&property.FieldType==typeof(bool))property.SetValue(options,true);
                }
                if (args.Length > 4)
                {
                    if (args.Length != 5 || args[4] != "--include-surviving-records")
                        throw new ArgumentException("Unknown benchmark option");
                    foreach (string nameOfOption in new[] { "UnknownNtfsAllocation", "IncludeLiveFatFiles" })
                    {
                        var field = typeof(RecoveryOptions).GetField(nameOfOption);
                        if (field != null && field.FieldType == typeof(bool)) field.SetValue(options, true);
                    }
                }
                var clock=Stopwatch.StartNew();string failure=null;var candidates=new List<object>();StageSummary stages=new StageSummary();
                try{
                    using(var cancel=new CancellationTokenSource(TimeSpan.FromMilliseconds(BudgetMilliseconds)))RecoveryPipeline.Run(image,run,options,cancel.Token,s=>{},baseline);
                    var catalog=RecoveryCatalog.Load(run);
                    foreach(var candidate in catalog.Items){
                        string file=RecoveryCatalog.SafeFile(run,candidate.Path);
                        candidates.Add(new{path=file,sha256=Hash(file),bytes=new FileInfo(file).Length,method=candidate.Method,status=candidate.Status,category=candidate.Category,original_path=candidate.OriginalPath});
                    }
                }catch(Exception error){failure=error.GetType().Name+": "+error.Message;}
                stages=StageSummary.Read(run);
                clock.Stop();string after=Hash(image);if(before!=after)throw new IOException("Recovery modified corpus image");
                string verdict=failure!=null?"failed":(stages.AllComplete?"completed":"incomplete");
                if(verdict=="incomplete")Console.Error.WriteLine(name+": incomplete — an engine stage did not complete; see stages in run.json");
                var stateDirectories=Directory.Exists(run)?Directory.GetDirectories(run,"*.state").Select(Path.GetFileName).OrderBy(x=>x,StringComparer.Ordinal).ToArray():new string[0];
                results.Add(new{name=name,image=(string)item["image"],image_sha256=before,source_unchanged=true,elapsed_ms=clock.ElapsedMilliseconds,status=failure==null?"completed":"failed",verdict=verdict,error=failure,configuration=options,options_sha256=OptionsHash(options),budget_ms=BudgetMilliseconds,stages=stages.Rows,stage_state_directories=stateDirectories,files=candidates});
                Console.WriteLine(name+": "+(failure??("verdict="+verdict+", candidates="+candidates.Count)));
            }
            if(results.Count==0)throw new IOException("No selected corpus case");
            string manifestAfter=Hash(manifestPath),applicationAfter=Hash(typeof(RecoveryCore).Assembly.Location);
            string helperAfter=File.Exists(HelperClient.Executable)?Hash(HelperClient.Executable):null;
            string carverAfter=File.Exists(carver)?Hash(carver):null;
            if(manifestBefore!=manifestAfter)throw new IOException("Corpus manifest changed during benchmark");
            if(applicationBefore!=applicationAfter||helperBefore!=helperAfter)throw new IOException("Runtime changed during benchmark");
            if(carverBefore!=carverAfter)throw new IOException("Signature carver changed during benchmark");
            File.WriteAllText(Path.Combine(output,"run.json"),Json.Serialize(new{
                schema=2,label=args[2],tool="Recovery",edition="source build",
                application_sha256=applicationAfter,application_sha256_before=applicationBefore,application_sha256_after=applicationAfter,
                helper_sha256=helperAfter,helper_sha256_before=helperBefore,helper_sha256_after=helperAfter,
                carver_sha256_before=carverBefore,carver_sha256_after=carverAfter,
                manifest_sha256=manifestBefore,manifest_sha256_before=manifestBefore,manifest_sha256_after=manifestAfter,
                harness_sha256=Hash(Assembly.GetExecutingAssembly().Location),started_from_regular_files_only=true,results=results
            }));
            return 0;
        }catch(Exception error){Console.Error.WriteLine(error);return 1;}
    }
}
