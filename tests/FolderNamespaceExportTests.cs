using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using UsbRecovery;

// On-disk tests use regular, generated outputs and the actual hierarchy export.
// In particular, path metadata belongs to the source case-sensitive namespace.
public static class FolderNamespaceExportTests
{
    static int checks, sequence;
    static string source, destination;
    static void Check(bool value, string why) { checks++; if (!value) throw new Exception(why); }
    static string Hash(string file)
    {
        using (var stream = File.OpenRead(file))
        using (var hash = SHA256.Create())
            return BitConverter.ToString(hash.ComputeHash(stream)).Replace("-", "").ToLowerInvariant();
    }
    static RecoveredItem Item(string name, string contents)
    {
        string path = (++sequence).ToString("D6") + ".bin";
        string file = Path.Combine(source, path);
        File.WriteAllText(file, contents, new UTF8Encoding(false));
        return new RecoveredItem { Name = name, Path = path, Bytes = new FileInfo(file).Length, Sha256 = Hash(file) };
    }
    static OriginalLocation Location(RecoveredItem item, string path)
    {
        return new OriginalLocation { Path = path, Status = "verified_parent_chain", Evidence = "owned synthetic path", VolumeOffset = 0, CandidatePath = item.Path };
    }
    static RecoveredItem At(string path)
    {
        var item = Item(path.Split('/').Last(), path + " #" + sequence);
        item.OriginalLocations.Add(Location(item, path));
        return item;
    }
    static Dictionary<string, string> Export(params RecoveredItem[] items)
    {
        string output = RecoveryCatalog.ExportFilesPreservingFolders(source, destination, items, CancellationToken.None);
        var document = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(File.ReadAllText(Path.Combine(output, "export-manifest.json")));
        Check((string)document["status"] == "complete", "hierarchy export not complete");
        var rows = ((IEnumerable)document["files"]).Cast<Dictionary<string, object>>().ToList();
        var paths = rows.ToDictionary(r => (string)r["exportedOriginalPath"], r => (string)r["file"], StringComparer.Ordinal);
        Check(rows.Count == items.Sum(i => i.OriginalLocations.Count), "must retain all requested original aliases");
        Check(paths.Values.Distinct(StringComparer.OrdinalIgnoreCase).Count() == paths.Count, "Windows paths collide");
        foreach (var row in rows)
        {
            string target = RecoveryCatalog.SafeFile(output, (string)row["file"]);
            Check(File.Exists(target) && Hash(target) == (string)row["sha256"], "all bytes preserved");
            var item = items.Single(i => i.Path == (string)row["source"]);
            Check(item.OriginalLocations.Any(o => o.Path == (string)row["exportedOriginalPath"]), "exact original path retained in manifest");
        }
        foreach (var item in items) Check(Hash(Path.Combine(source, item.Path)) == item.Sha256, "generated source unchanged");
        return paths;
    }
    static string Parent(string relative) { return relative.Substring(0, relative.LastIndexOf('/')); }
    static string Name(string relative) { return relative.Substring(relative.LastIndexOf('/') + 1); }
    static bool Same(string left, string right) { return String.Equals(left, right, StringComparison.OrdinalIgnoreCase); }

    static void CaseSensitiveDirectories()
    {
        var items = new[] { At("/Case/Sub/a.txt"), At("/case/Sub/b.txt"), At("/Case/sub/c.txt"),
                            At("/case/Sub/d.txt"), At("/Case/Sub/e.txt") };
        var exported = Export(items);
        Check(!Same(Parent(Parent(exported["/Case/Sub/a.txt"])), Parent(Parent(exported["/case/Sub/b.txt"]))), "case-only parent names are different original trees");
        Check(!Same(Parent(exported["/Case/Sub/a.txt"]), Parent(exported["/Case/sub/c.txt"])), "nested case-only directories are different original trees");
        Check(Same(Parent(exported["/case/Sub/b.txt"]), Parent(exported["/case/Sub/d.txt"])), "same original lower-case directory must reuse its alias");
        Check(Same(Parent(exported["/Case/Sub/a.txt"]), Parent(exported["/Case/Sub/e.txt"])), "same original upper-case directory must reuse its alias");
        var repeat = Export(items);
        Check(exported.All(entry => repeat[entry.Key] == entry.Value), "fixed order yields deterministic directory aliases");
    }

    static void CollidingAliases()
    {
        var file = At("/node"); var child = At("/node/one.txt");
        string first = Name(Parent(Export(file, child)["/node/one.txt"]));
        Check(first != "node", "baseline file-to-folder collision must allocate an alias");

        // A real source can contain a chosen suffix as a literal directory or filename.
        // Discover the deterministic preferred alias once, then occupy it before export.
        var existing = At("/" + first + "/existing.txt"); var sibling = At("/node/two.txt");
        var paths = Export(file, existing, child, sibling);
        Check(!Same(Parent(paths[child.OriginalLocations[0].Path]), Parent(paths[existing.OriginalLocations[0].Path])),
            "suffix collision with an actual directory requires another alias");
        Check(Same(Parent(paths["/node/one.txt"]), Parent(paths["/node/two.txt"])), "retried directory alias reused");

        string second = Name(Parent(paths["/node/one.txt"]));
        var secondFile = At("/" + second);
        paths = Export(file, existing, secondFile, child, sibling);
        Check(!Same(Parent(paths["/node/one.txt"]), paths[secondFile.OriginalLocations[0].Path]), "second occupied alias also retried");
        Check(!Same(Parent(paths["/node/one.txt"]), Parent(paths[existing.OriginalLocations[0].Path])), "multiple retries never merge unrelated tree");
        Check(Same(Parent(paths["/node/one.txt"]), Parent(paths["/node/two.txt"])), "third alias stable for true siblings");

        var existingFile = At("/" + first);
        paths = Export(file, existingFile, child, sibling);
        Check(!Same(Parent(paths["/node/one.txt"]), paths[existingFile.OriginalLocations[0].Path]), "suffix collision with an actual file requires another alias");
        Check(Same(Parent(paths["/node/one.txt"]), Parent(paths["/node/two.txt"])), "file collision retry reused");
    }

    static void SanitizedIdentity()
    {
        var escaped = At("/bad?dir/a.txt");
        string sanitized = Name(Parent(Export(escaped)["/bad?dir/a.txt"]));
        // A real path that already looks like our sanitized spelling must not be
        // merged with the original name containing an unsupported Windows character.
        var literal = At("/" + sanitized + "/b.txt");
        var sibling = At("/bad?dir/c.txt");
        var result = Export(escaped, literal, sibling);
        Check(!Same(Parent(result[escaped.OriginalLocations[0].Path]), Parent(result[literal.OriginalLocations[0].Path])), "sanitized names are not original-directory identity");
        Check(Same(Parent(result["/bad?dir/a.txt"]), Parent(result["/bad?dir/c.txt"])), "sanitized alias stable for true siblings");
    }

    static OriginalLocation Apfs(RecoveredItem item, string folder, string file, string snapshot, long offset)
    {
        return new OriginalLocation { Path = "/" + folder + "/" + file, Components = new List<string> { folder, file },
            Status = "apfs_snapshot_path", Evidence = "owned checksum-validated metadata fixture", FileSystem = "APFS",
            VolumeId = "case-sensitive-test-volume", SnapshotId = snapshot, VolumeOffset = offset, CandidatePath = item.Path };
    }
    static void ApfsAliases()
    {
        var item = Item("same.txt", "duplicate original aliases with exactly matching bytes");
        item.OriginalLocations.Add(Apfs(item, "Photos", "same.txt", "s1", 4096));
        item.OriginalLocations.Add(Apfs(item, "photos", "same.txt", "s1", 4096));
        var b = Item("b.txt", "different original snapshot");
        b.OriginalLocations.Add(Apfs(b, "Photos", "b.txt", "S1", 4096));
        var c = Item("c.txt", "same textual volume identifier at another source offset");
        c.OriginalLocations.Add(Apfs(c, "Photos", "c.txt", "s1", 8192));
        var result = Export(item, b, c);
        Check(!Same(Parent(result["/Photos/same.txt"]), Parent(result["/photos/same.txt"])), "case-sensitive APFS aliases of same bytes remain separate folders");
        Check(!Same(Parent(Parent(result["/Photos/same.txt"])), Parent(Parent(result["/Photos/b.txt"]))), "distinct APFS snapshot identifiers don't merge");
        Check(!Same(Parent(Parent(Parent(result["/Photos/same.txt"]))), Parent(Parent(Parent(result["/Photos/c.txt"])))), "distinct APFS volume origins don't merge");
    }

    public static int Main(string[] args)
    {
        try {
            string run = Path.Combine(Path.GetFullPath(args[0]), ".build", "folder-namespace-" + Guid.NewGuid().ToString("N"));
            source = Path.Combine(run, "source");
            destination = Path.Combine(run, "destination");
            Directory.CreateDirectory(source); Directory.CreateDirectory(destination);
            CaseSensitiveDirectories(); CollidingAliases(); SanitizedIdentity(); ApfsAliases();
            Console.WriteLine("PASS FolderNamespaceExport: " + checks + " checks. Generated hierarchy, aliases, collision retries, metadata and byte hashes; no source devices.");
            return 0;
        } catch (Exception ex) { Console.Error.WriteLine(ex); return 1; }
    }
}
