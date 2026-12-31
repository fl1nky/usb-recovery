using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using UsbRecovery;

// Uses fresh generated regular files only: real carving, GDI+ decoding and the public catalog.
// The known original exists only in this test, never in the extraction or gallery report.
public static class PhotoDecodeEvidenceTests
{
    static int checks;
    static readonly CancellationToken None = CancellationToken.None;
    static void Check(bool value, string why) { checks++; if (!value) throw new Exception(why); }
    static string Hash(byte[] bytes)
    {
        using (var h = SHA256.Create()) return BitConverter.ToString(h.ComputeHash(bytes)).Replace("-", "").ToLowerInvariant();
    }
    static byte[] Jpeg()
    {
        using (var bitmap = new Bitmap(72, 48))
        using (var stream = new MemoryStream())
        {
            for (int y = 0; y < bitmap.Height; ++y)
                for (int x = 0; x < bitmap.Width; ++x)
                    bitmap.SetPixel(x, y, Color.FromArgb((x * 19) & 255, (y * 17) & 255, ((x + y) * 7) & 255));
            bitmap.Save(stream, ImageFormat.Jpeg);
            return stream.ToArray();
        }
    }
    static void Carving(string root, byte[] original)
    {
        string run = Path.Combine(root, "carve");
        Directory.CreateDirectory(run);
        // Add a legal COM segment carrying unrelated bytes before EOI. Pixel rendering
        // can still succeed; it must not become an oracle for original JPEG bytes.
        byte[] comment = new byte[] { 255, 254, 0, 7, 85, 82, 33, 63, 42 };
        byte[] amended = original.Take(original.Length - 2).Concat(comment).Concat(original.Skip(original.Length - 2)).ToArray();
        byte[] source = new byte[81].Concat(original).Concat(new byte[113]).Concat(amended).Concat(new byte[17]).ToArray();
        string image = Path.Combine(root, "owned.img");
        File.WriteAllBytes(image, source);
        Check(ExtraPhotoSearch.Recover(image, run, None, null) == 2, "carving should preserve both candidates");
        var structural = RecoveryCatalog.Build(run, None, null);
        Check(structural.Items.Count == 2 && structural.Items.All(i => i.Quality == "structural_candidate"), "markers alone do not claim a decode");
        PhotoCatalog.Build(run, None, null);
        var decoded = RecoveryCatalog.Build(run, None, null);
        Check(decoded.Items.Count == 2 && decoded.Items.All(i => i.Quality == "decoded" && i.QualityLabel.Contains("полнота неизвестна")), "real decode is not an exact-original assertion");
        int exact = 0, other = 0;
        foreach (var item in decoded.Items)
        {
            byte[] candidate = File.ReadAllBytes(RecoveryCatalog.SafeFile(run, item.Path));
            Check(item.Sha256 == Hash(candidate) && item.Bytes == candidate.Length && item.OriginalPath == null, "candidate binding, not original identity");
            if (candidate.SequenceEqual(original)) exact++;
            if (candidate.SequenceEqual(amended)) other++;
        }
        Check(exact == 1 && other == 1 && !original.SequenceEqual(amended), "only the independent byte oracle disambiguates these two decoded outputs");
        Check(File.ReadAllBytes(image).SequenceEqual(source), "carving and both catalogs leave the generated source untouched");
    }
    static RecoveredItem One(string run) { return RecoveryCatalog.Build(run, None, null).Items.Single(); }
    static void CheckUnbound(string run, string reason)
    {
        var item = One(run);
        Check(item.Quality == "unverified" && item.Status == "Требует проверки", reason + ": " + item.Quality + " / " + item.Status);
    }
    static object Row(string path, string state, object bytes, string sha)
    {
        return new { Path = path, Status = state, Bytes = bytes, Sha256 = sha };
    }
    static void Rows(string cache, params object[] rows)
    {
        RecoveryCore.SaveJson(cache, new { schema = 1, items = rows });
    }
    static void Cache(string root, byte[] original)
    {
        string run = Path.Combine(root, "catalog-only");
        const string relative = "files.1/f0000001.jpg";
        Directory.CreateDirectory(Path.Combine(run, "files.1"));
        string file = RecoveryCatalog.SafeFile(run, relative), cache = Path.Combine(run, "photo-catalog.json");
        File.WriteAllBytes(file, original);
        PhotoCatalog.Build(run, None, null);
        byte[] genuineCache = File.ReadAllBytes(cache);
        Check(One(run).Quality == "decoded", "genuine decoded gallery entry must survive");
        byte[] changed = Enumerable.Repeat((byte)90, original.Length).ToArray();
        File.WriteAllBytes(file, changed);
        CheckUnbound(run, "same path and same size but different bytes must not inherit stale decode");
        File.WriteAllBytes(file, changed.Take(42).ToArray());
        CheckUnbound(run, "same path and different size must not inherit stale decode");
        File.WriteAllBytes(file, original);
        string sha = Hash(original);
        Rows(cache, Row(relative, "decoded", original.Length + 1, sha));
        CheckUnbound(run, "matching hash but mismatched recorded size");
        Rows(cache, new { Path = relative, Status = "decoded" });
        CheckUnbound(run, "unbound legacy path-only observation");
        Rows(cache, Row(relative, "decoded", original.Length.ToString(), sha));
        CheckUnbound(run, "string is not a recorded byte count");
        Rows(cache, Row(relative, "partial", original.Length, Hash(changed)));
        CheckUnbound(run, "obsolete damage claim must not attach to repaired bytes");
        Rows(cache, Row(relative, "decoded", original.Length, sha), Row(relative, "partial", original.Length, sha));
        CheckUnbound(run, "conflicting duplicate path rows do not choose a verdict by order");
        File.WriteAllText(cache, "{invalid");
        CheckUnbound(run, "malformed optional gallery must not hide intact recovered files");
        File.WriteAllBytes(cache, genuineCache);
        var current = One(run);
        Check(current.Quality == "decoded" && current.Sha256 == sha && File.ReadAllBytes(file).SequenceEqual(original), "restoring a valid gallery gives only current-byte decode evidence");
    }
    static byte[] PartialProgressive()
    {
        // Original 8x8, one DC scan at Al=1, no AC and no refinement scans. A
        // decoder can render gray pixels, but the missing coefficients are unknown.
        var data = new List<byte> { 255,216, 255,219,0,67,0 };
        data.AddRange(Enumerable.Repeat((byte)1, 64));
        data.AddRange(new byte[] { 255,194,0,11,8,0,8,0,8,1,1,17,0, 255,196,0,20,0,1 });
        data.AddRange(new byte[15]);
        data.AddRange(new byte[] { 0, 255,218,0,8,1,1,0,0,0,1,127,255,217 });
        return data.ToArray();
    }
    static void ProgressiveGallery(string root)
    {
        string run = Path.Combine(root, "precision");
        const string relative = "fragmented-photos/gray.jpg";
        Directory.CreateDirectory(Path.Combine(run, "fragmented-photos"));
        Directory.CreateDirectory(Path.Combine(run, "files.1"));
        byte[] partial = PartialProgressive();
        File.WriteAllBytes(RecoveryCatalog.SafeFile(run, relative), partial);
        File.WriteAllBytes(RecoveryCatalog.SafeFile(run, "files.1/f0000001.jpg"), partial);
        var json = new System.Web.Script.Serialization.JavaScriptSerializer();
        string gallery = Path.Combine(run, "photo-catalog.json");
        PhotoCatalog.Build(run, None, null);
        var raw = json.Deserialize<System.Collections.Generic.Dictionary<string, object>>(File.ReadAllText(gallery));
        Check((int)raw["decoded"] == 1, "control: real decoder accepts low-detail DC-only image");
        RecoveryCore.SaveJson(Path.Combine(run, "fragmented-photo-search.json"), new {
            Schema = 1, Files = new[] { new {
                Path = relative, Status = "progressive_partial_precision_candidate", Bytes = partial.Length,
                Sha256 = Hash(partial), Extents = new[] {new { ImageOffset = 0, LogicalOffset = 0, Length = partial.Length }}
            }}
        });
        string html = PhotoCatalog.Build(run, None, null);
        raw = json.Deserialize<System.Collections.Generic.Dictionary<string, object>>(File.ReadAllText(gallery));
        var entry = ((System.Collections.IEnumerable)raw["items"]).Cast<Dictionary<string, object>>().Single();
        Check((string)entry["Status"] == "partial_precision" && (int)entry["Copies"] == 2, "byte-verified partial precision survives deduplication with a normally named decoded copy");
        Check((int)raw["decoded"] == 0 && (int)raw["partialPrecision"] == 1, "dc-only result is not counted as ordinary decoded");
        Check(((string)entry["Detail"]).Contains("точност") && File.ReadAllText(html).Contains("i.Status==='partial_precision'"), "gallery explanation and default usable filter include partial precision");
        var indexed = One(run);
        Check(indexed.Quality == "structural_candidate" && indexed.QualityLabel.Contains("частичной точностью"), "main catalog retains the separately proven partial-precision label");
        byte[] unrelated = Jpeg();
        File.WriteAllBytes(RecoveryCatalog.SafeFile(run, relative), unrelated);
        PhotoCatalog.Build(run, None, null);
        raw = json.Deserialize<System.Collections.Generic.Dictionary<string, object>>(File.ReadAllText(gallery));
        Check((int)raw["partialPrecision"] == 0 && (int)raw["decoded"] == 2, "old path-bound assembly report does not transfer to unrelated current bytes");
    }
    public static int Main(string[] args)
    {
        try
        {
            string root = Path.Combine(Path.GetFullPath(args[0]), ".build", "photo-evidence-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(root);
            byte[] generated = Jpeg();
            Carving(root, generated);
            Cache(root, generated);
            ProgressiveGallery(root);
            Console.WriteLine("PASS PhotoDecodeEvidence: " + checks + " checks; generated JPEG, structural carving vs original oracle, GDI+ gallery and current-byte cache.");
            return 0;
        }
        catch (Exception ex) { Console.Error.WriteLine(ex); return 1; }
    }
}
