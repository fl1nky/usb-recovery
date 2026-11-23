using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Web.Script.Serialization;
using UsbRecovery;

// The same image and the same options must produce the same candidates and the
// same stage statuses. The media benchmark used to write only a candidate list,
// so a run whose media stage did not complete looked identical to a clean one.
public static class MediaDeterminismTests
{
    static int checks;
    static readonly List<string> failures = new List<string>();

    static void Check(string name, Action verify)
    {
        checks++;
        try { verify(); }
        catch (Exception error) { failures.Add(name + ": " + error.Message); }
    }

    static RecoveryOptions MediaOptions()
    {
        return new RecoveryOptions
        {
            FatMetadata = false, NtfsMetadata = false, LostPartitions = false, AlternateFat = false,
            Ext4Metadata = false, RefsMetadata = false, ApfsMetadata = false,
            // Signatures drives the external PhotoRec stage. It is disabled here so
            // the determinism check does not depend on process elevation.
            Signatures = false,
            SmallBlocks = false, JpegFragments = true, KeepCorrupted = true,
            EmbeddedPhotos = false, Containers = false, MetadataRescue = false,
            ArchiveMembers = false, FragmentedPhotos = true, FragmentedVideo = true,
            Photos = false, Video = false, Audio = false, Documents = false,
            Archives = false, Other = false
        };
    }

    static string PickImage(string fixtures)
    {
        string[] images = Directory.GetFiles(fixtures, "*.dd", SearchOption.TopDirectoryOnly);
        if (images.Length == 0) throw new IOException("No .dd image in " + fixtures);
        string preferred = images.FirstOrDefault(x => Path.GetFileName(x).Equals("avc-scattered.dd", StringComparison.OrdinalIgnoreCase));
        return (preferred ?? images.OrderBy(x => Path.GetFileName(x), StringComparer.Ordinal).First());
    }

    static string Hash(string path)
    {
        using (var sha = SHA256.Create())
        using (var stream = File.OpenRead(path))
            return BitConverter.ToString(sha.ComputeHash(stream)).Replace("-", "").ToLowerInvariant();
    }

    // Signature of one run: stage keys and statuses plus every recovered candidate
    // and its hash. recovery-session.json carries stable stage keys; scan-stages.json
    // carries the human-readable report.
    static string Signature(string directory)
    {
        var rows = new List<string>();
        string sessionPath = Path.Combine(directory, "recovery-session.json");
        if (File.Exists(sessionPath))
        {
            var session = (Dictionary<string, object>)new JavaScriptSerializer { MaxJsonLength = 16 * 1024 * 1024 }
                .DeserializeObject(File.ReadAllText(sessionPath));
            object raw;
            if (session.TryGetValue("Stages", out raw) && raw != null)
                foreach (Dictionary<string, object> row in (System.Collections.IEnumerable)raw)
                    rows.Add("stage:" + Convert.ToString(row["Key"]) + "=" + Convert.ToString(row["Status"]));
        }
        else rows.Add("stage:session=missing");
        string stagesPath = Path.Combine(directory, "scan-stages.json");
        rows.Add("scan-stages=" + (File.Exists(stagesPath) ? "present" : "missing"));
        foreach (string file in RecoveryCore.RecoveredFiles(directory))
            rows.Add("file:" + file.Substring(directory.Length).Replace('\\', '/') + "=" + Hash(file));
        rows.Sort(StringComparer.Ordinal);
        return String.Join("\n", rows.ToArray());
    }

    static string RunOnce(string image, string work, string label)
    {
        string run = Path.Combine(work, label);
        Directory.CreateDirectory(run);
        string copy = Path.Combine(run, Path.GetFileName(image));
        File.Copy(image, copy, true);
        string checksum = copy + ".sha256";
        File.WriteAllText(checksum, Hash(copy).ToUpperInvariant(), System.Text.Encoding.ASCII);
        RecoveryPipeline.Run(copy, Path.Combine(run, "results"), MediaOptions(), CancellationToken.None,
            message => { }, checksum);
        return Path.Combine(run, "results");
    }

    public static int Main(string[] args)
    {
        // `powershell -File` can deliver "a,b" as one argument, so accept both.
        var argv = new List<string>();
        foreach (string argument in args)
            foreach (string part in argument.Split(','))
                if (part.Trim().Length > 0) argv.Add(part.Trim());
        Console.WriteLine("argc=" + argv.Count + " fixtures-arg=" + (argv.Count > 1));
        string root = argv.Count > 0 ? argv[0] : Directory.GetCurrentDirectory();
        string fixtures = argv.Count > 1 ? argv[1] : Path.Combine(root, ".build", "fragmented-media-fixtures");
        root = Path.GetFullPath(root);
        fixtures = Path.GetFullPath(fixtures);
        Console.WriteLine("fixtures=" + fixtures + " exists=" + Directory.Exists(fixtures));
        string work = Path.Combine(root, ".build", "media-determinism-tests", Guid.NewGuid().ToString("N"));
        try
        {
            if (!Directory.Exists(fixtures)) throw new IOException("Fixture directory not found: " + fixtures);
            string image = PickImage(fixtures);
            Check("two runs of the same image agree", () =>
            {
                string first = RunOnce(image, work, "run1");
                string second = RunOnce(image, work, "run2");
                string a = Signature(first), b = Signature(second);
                if (a != b)
                    throw new InvalidOperationException("runs differ for " + Path.GetFileName(image) + "\n--- run1 ---\n" + a + "\n--- run2 ---\n" + b);
                if (a.IndexOf("stage:fragmented-media", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("the media stage is missing from both runs: " + a);
            });
            Check("media stage reaches a terminal status", () =>
            {
                string signature = Signature(RunOnce(image, work, "run3"));
                if (signature.IndexOf("stage:fragmented-media=complete", StringComparison.Ordinal) < 0 &&
                    signature.IndexOf("stage:fragmented-media=partial", StringComparison.Ordinal) < 0 &&
                    signature.IndexOf("stage:fragmented-media=limited", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("media stage did not reach a terminal status: " + signature);
            });
        }
        finally
        {
            try { if (Directory.Exists(work)) Directory.Delete(work, true); } catch (Exception) { }
        }
        if (failures.Count != 0)
        {
            foreach (string failure in failures) Console.WriteLine("FAIL " + failure);
            Console.WriteLine("FAIL MediaDeterminism: " + failures.Count + " of " + checks + " checks failed");
            return 1;
        }
        Console.WriteLine("PASS MediaDeterminism: " + checks + " checks; identical candidates and stage statuses across repeated runs of one generated image, no devices");
        return 0;
    }
}
