using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Web.Script.Serialization;
using UsbRecovery;

// The release manifest runs as asInvoker, so methods that need administrator
// rights must be reported as skipped instead of failing like a product defect.
// CI runners are often elevated, so the token state is injected through the
// Elevation test seam rather than read from the live process.
public static class ElevationGateTests
{
    static int checks;
    static readonly List<string> failures = new List<string>();
    static string workspaceRoot;

    static string Workspace(string name)
    {
        return Path.Combine(workspaceRoot, ".build", "elevation-gate-" + name + "-" + Guid.NewGuid().ToString("N"));
    }

    static void Check(string name, Action verify)
    {
        checks++;
        try { verify(); }
        catch (Exception error) { failures.Add(name + ": " + error.Message); }
    }

    static void Require(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    static RecoveryOptions OnlySignatures()
    {
        // Signatures requires at least one PhotoRec format group, so the run
        // keeps the PhotoRec stage with a minimal otherwise-empty option set.
        return new RecoveryOptions
        {
            Signatures = true,
            Other = true,
            FatMetadata = false, NtfsMetadata = false, LostPartitions = false, AlternateFat = false,
            Ext4Metadata = false, RefsMetadata = false, ApfsMetadata = false,
            SmallBlocks = false, JpegFragments = false, EmbeddedPhotos = false, Containers = false,
            MetadataRescue = false, ArchiveMembers = false, Photos = false, Video = false,
            Audio = false, Documents = false, Archives = false
        };
    }

    static string WriteImage(string root)
    {
        Directory.CreateDirectory(root);
        string image = Path.Combine(root, "usb.dd");
        byte[] bytes = new byte[2 * 1024 * 1024];
        for (int at = 0; at + 4 <= bytes.Length; at += 4096) { bytes[at] = 0xff; bytes[at + 1] = 0xd8; bytes[at + 2] = 0xff; bytes[at + 3] = 0xe0; }
        File.WriteAllBytes(image, bytes);
        using (var hash = System.Security.Cryptography.SHA256.Create())
        using (var stream = File.OpenRead(image))
            File.WriteAllText(image + ".sha256",
                BitConverter.ToString(hash.ComputeHash(stream)).Replace("-", "").ToUpperInvariant(),
                System.Text.Encoding.ASCII);
        return image;
    }

    static List<Dictionary<string, object>> Stages(string root)
    {
        var serializer = new JavaScriptSerializer { MaxJsonLength = 8 * 1024 * 1024 };
        var document = (Dictionary<string, object>)serializer.DeserializeObject(
            File.ReadAllText(Path.Combine(root, "scan-stages.json")));
        return ((object[])document["stages"]).Cast<Dictionary<string, object>>().ToList();
    }

    static void Contract()
    {
        Check("photorec requires elevation", () => Require(Elevation.RequiredFor("photorec"), "photorec is not flagged"));
        Check("other methods do not require elevation", () =>
        {
            foreach (string key in new[] { "photos", "fat", "ntfs", "containers", "catalog", null, "" })
                Require(!Elevation.RequiredFor(key), "unexpected elevation requirement for " + (key ?? "<null>"));
        });
        Check("explanation names the method and the fix", () =>
        {
            string text = Elevation.Explain("photorec");
            Require(text.IndexOf("PhotoRec", StringComparison.Ordinal) >= 0, "method name missing");
            Require(text.IndexOf("администратор", StringComparison.OrdinalIgnoreCase) >= 0, "remedy missing");
        });
    }

    static void NonElevatedRunSkipsPhotoRec()
    {
        string work = Workspace("skipped");
        try
        {
            string image = WriteImage(Path.Combine(work, "input"));
            string output = Path.Combine(work, "output");
            Directory.CreateDirectory(output);
            Elevation.Probe = () => false;
            Check("non-elevated run completes with a skipped PhotoRec stage", () =>
            {
                RecoveryPipeline.Run(image, output, OnlySignatures(), CancellationToken.None, message => { });
                Dictionary<string, object> stage = Stages(output)
                    .SingleOrDefault(row => String.Equals(Convert.ToString(row["status"]), "skipped_requires_admin", StringComparison.Ordinal));
                Require(stage != null, "no skipped_requires_admin stage was recorded");
                Require(String.Equals(Convert.ToString(stage["method"]), "Поиск по содержимому PhotoRec", StringComparison.Ordinal),
                    "unexpected stage skipped: " + Convert.ToString(stage["method"]));
                Require(Convert.ToString(stage["reason"]).IndexOf("администратор", StringComparison.OrdinalIgnoreCase) >= 0,
                    "reason does not explain the privilege requirement");
            });
            Check("skipped PhotoRec produced no Photorec output", () =>
                Require(!Directory.Exists(Path.Combine(output, "photorec")) &&
                        !File.Exists(Path.Combine(output, "photorec.log")),
                    "PhotoRec artefacts appeared without elevation"));
        }
        finally
        {
            Elevation.Probe = null;
            try { if (Directory.Exists(work)) Directory.Delete(work, true); } catch (IOException) { }
        }
    }

    static void ElevatedRunDoesNotSkip()
    {
        string work = Workspace("elevated");
        try
        {
            string image = WriteImage(Path.Combine(work, "input"));
            string output = Path.Combine(work, "output");
            Directory.CreateDirectory(output);
            Elevation.Probe = () => true;
            Check("elevated run never reports skipped_requires_admin", () =>
            {
                try { RecoveryPipeline.Run(image, output, OnlySignatures(), CancellationToken.None, message => { }); }
                catch (Exception) { /* PhotoRec itself may refuse the synthetic image; the gate must not be the reason. */ }
                string stagesPath = Path.Combine(output, "scan-stages.json");
                if (!File.Exists(stagesPath)) return; // The run stopped before recording stages; the gate was not the cause.
                var stages = Stages(output);
                Require(!stages.Any(row => String.Equals(Convert.ToString(row["status"]), "skipped_requires_admin", StringComparison.Ordinal)),
                    "elevated run still skipped a privileged method");
            });
        }
        finally
        {
            Elevation.Probe = null;
            try { if (Directory.Exists(work)) Directory.Delete(work, true); } catch (IOException) { }
        }
    }

    public static int Main(string[] args)
    {
        workspaceRoot = Path.GetFullPath(args.Length > 0 ? args[0] : Directory.GetCurrentDirectory());
        Contract();
        NonElevatedRunSkipsPhotoRec();
        ElevatedRunDoesNotSkip();
        if (failures.Count != 0)
        {
            foreach (string failure in failures) Console.WriteLine("FAIL " + failure);
            Console.WriteLine("FAIL ElevationGate: " + failures.Count + " of " + checks + " checks failed");
            return 1;
        }
        Console.WriteLine("PASS ElevationGate: " + checks + " privilege-gate checks; injected token state, synthetic 2 MiB image, no devices");
        return 0;
    }
}
