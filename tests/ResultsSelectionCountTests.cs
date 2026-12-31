// Pure selection-summary regression and bounded allocation benchmark.
// Run: powershell -File tests/ResultsSelectionCountTests.ps1 [-VerifyForm]
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Linq;
using UsbRecovery;
#if VERIFY_RESULTS_FORM
using System.IO;
using System.Reflection;
using System.Web.Script.Serialization;
using System.Windows.Forms;
#endif

internal static class ResultsSelectionCountTests
{
    sealed class Row
    {
        public string Path;
        public Row(string path) { Path = path; }
    }

    struct Answers
    {
        public int Hidden;
        public bool All;
    }

    struct Run
    {
        public long InitialBytes, ClickBytes, Ticks, Digest;
    }

    static int checks;
    static void Check(bool ok, string error)
    {
        checks++;
        if (!ok) throw new Exception(error);
    }

    // Literal former UpdateCount algorithm, with control updates excluded.
    static Answers Old(IList<Row> rows, HashSet<string> selected)
    {
        var visible = new HashSet<string>(rows.Select(x => x.Path), StringComparer.Ordinal);
        return new Answers {
            Hidden = selected.Count(x => !visible.Contains(x)),
            All = rows.Count != 0 && rows.All(x => selected.Contains(x.Path))
        };
    }

    static ResultSelectionSnapshot Capture(IList<Row> rows, HashSet<string> selected)
    {
        return ResultSelectionSnapshot.Capture(rows.Select(x => x.Path), selected);
    }

    static void Same(ResultSelectionSnapshot s, IList<Row> rows, HashSet<string> selected, string label)
    {
        Answers old = Old(rows, selected);
        Check(s.Hidden == old.Hidden && s.AllSelected(selected.Count) == old.All, label);
    }

    static void Regression()
    {
        var chosen = new HashSet<string>(StringComparer.Ordinal) { "hidden", "A" };
        var rows = new[] { new Row("A"), new Row("a"), new Row("A"), new Row(null) };
        var snap = Capture(rows, chosen);
        Same(snap, rows, chosen, "duplicates and case sensitivity");
        chosen.Add("a"); chosen.Add(null);
        Same(snap, rows, chosen, "all distinct visible selected, hidden remains");
        chosen.Add("A"); chosen.Remove("A"); chosen.Remove("A");
        Same(snap, rows, chosen, "idempotent toggles and duplicates");
        var empty = new Row[0];
        Same(Capture(empty, chosen), empty, chosen, "empty filter");
        var only = rows.Where(x => chosen.Contains(x.Path)).ToArray();
        Same(Capture(only, chosen), only, chosen, "only selected view retains hidden count");
        chosen.Remove("a");
        only = rows.Where(x => chosen.Contains(x.Path)).ToArray();
        Same(Capture(only, chosen), only, chosen, "only selected view after unchecking");
        chosen.Clear();
        Same(Capture(rows, chosen), rows, chosen, "clear all");

        var random = new Random(17241);
        var all = Enumerable.Range(0, 100).Select(i => new Row("p/" + (i % 71))).ToArray();
        for (int f = 0; f < 120; f++) {
            // Includes filter changes, resort, select-all, clear and hidden paths.
            if (f % 9 == 0) chosen.Clear();
            if (f % 11 == 0) chosen.Add("not-in-catalogue");
            var view = all.Where(x => random.Next(4) != 0).OrderBy(x => random.Next()).ToArray();
            if (f % 7 == 0) foreach (var row in view) chosen.Add(row.Path);
            if (f % 13 == 0) view = view.Where(x => chosen.Contains(x.Path)).ToArray();
            snap = Capture(view, chosen);
            Same(snap, view, chosen, "refilter " + f);
            if (view.Length == 0) continue;
            for (int n = 0; n < 28; n++) {
                string path = view[random.Next(view.Length)].Path;
                if (random.Next(2) != 0) chosen.Add(path); else chosen.Remove(path);
                Same(snap, view, chosen, "visible toggle");
            }
        }
    }

    static long Digest(Answers value, int selectedCount)
    {
        return 3 * selectedCount + 7 * value.Hidden + (value.All ? 11 : 0);
    }

    static Run Measure(Row[] rows, int clicks, bool optimized)
    {
        var chosen = new HashSet<string>(StringComparer.Ordinal) { "hidden-a", "hidden-b" };
        for (int i = 0; i < rows.Length; i += 199) chosen.Add(rows[i].Path);
        var snap = default(ResultSelectionSnapshot);
        long start = Stopwatch.GetTimestamp(), b0 = GC.GetAllocatedBytesForCurrentThread();
        Answers a;
        if (optimized) {
            snap = Capture(rows, chosen);
            a = new Answers { Hidden = snap.Hidden, All = snap.AllSelected(chosen.Count) };
        } else a = Old(rows, chosen);
        long sum = Digest(a, chosen.Count), b1 = GC.GetAllocatedBytesForCurrentThread();
        for (int n = 0; n < clicks; n++) {
            string path = rows[((n / 2) * 7919) % rows.Length].Path;
            if (!chosen.Add(path)) chosen.Remove(path);
            if (optimized) {
                a = new Answers { Hidden = snap.Hidden, All = snap.AllSelected(chosen.Count) };
            } else a = Old(rows, chosen);
            sum += Digest(a, chosen.Count);
        }
        long b2 = GC.GetAllocatedBytesForCurrentThread(), end = Stopwatch.GetTimestamp();
        return new Run { InitialBytes = b1 - b0, ClickBytes = b2 - b1, Ticks = end - start, Digest = sum };
    }

    static void Print(string label, Run r)
    {
        Console.WriteLine(string.Format(CultureInfo.InvariantCulture,
            "{0}: initial_bytes={1}, 100_toggle_bytes={2}, total_ms={3:F2}, digest={4}",
            label, r.InitialBytes, r.ClickBytes, 1000.0 * r.Ticks / Stopwatch.Frequency, r.Digest));
    }

#if VERIFY_RESULTS_FORM
    static T Field<T>(RecoveryFilesForm form, string name)
    {
        return (T)typeof(RecoveryFilesForm).GetField(name, BindingFlags.Instance | BindingFlags.NonPublic).GetValue(form);
    }

    static void Press(Button button)
    {
        // Dispatch the program event only; no real window or cursor.
        typeof(Button).GetMethod("OnClick", BindingFlags.Instance | BindingFlags.NonPublic)
            .Invoke(button, new object[] { EventArgs.Empty });
    }

    static void FormWiring()
    {
        string fixture = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "selection-fixture");
        Directory.CreateDirectory(fixture);
        var index = new RecoveryFileIndex { Candidates = 121 };
        for (int i = 0; i < 121; i++) {
            string name = (i % 2 == 0 ? "zoneA" : "zoneB") + i.ToString("D3") + ".txt";
            index.Items.Add(new RecoveredItem { Name = name, Path = name, Sha256 = new string('a', 64),
                Method = "synthetic", Category = "Документы", Extension = ".txt", Status = "synthetic" });
        }
        // Only a synthetic manifest is needed: the window is never shown and
        // preview must not start, so none of the synthetic payloads need exist.
        File.WriteAllText(Path.Combine(fixture, "files-index.json"), new JavaScriptSerializer().Serialize(index));
        using (var form = new RecoveryFilesForm(fixture)) {
            var grid = Field<DataGridView>(form, "grid");
            var query = Field<TextBox>(form, "query");
            var all = Field<CheckBox>(form, "all");
            var only = Field<CheckBox>(form, "onlySelected");
            var count = Field<Label>(form, "count");
            var selected = Field<HashSet<string>>(form, "selected");
            var export = Field<Button>(form, "export");
            Action<string, int, int, int, bool> expect = (stage, rows, picked, hidden, complete) => {
                string caption = "Найдено " + rows + " · выбрано " + picked + (hidden == 0 ? "" : " · вне фильтра " + hidden);
                Check(!form.Visible && !Field<bool>(form, "previewReady") && count.Text == caption &&
                    selected.Count == picked && all.Checked == complete && export.Enabled == (picked != 0),
                    stage + " [actual: " + count.Text + "]");
            };
            expect("initial", 121, 0, 0, false);
            Check(grid.Rows.Count == 100, "page shows only 100 results");
            grid.Rows[0].Cells[0].Value = true;
            grid.Rows[1].Cells[0].Value = true;
            expect("two visible toggles", 121, 2, 0, false);
            query.Text = "zoneB";
            expect("two became hidden", 60, 2, 2, false);
            grid.Rows[0].Cells[0].Value = true;
            expect("toggle leaves hidden unchanged", 60, 3, 2, false);
            all.Checked = true;
            expect("select all filtered", 60, 62, 2, true);
            only.Checked = true;
            grid.Rows[0].Cells[0].Value = false;
            expect("uncheck while filtered to selected", 59, 61, 2, true);
            query.Text = "";
            expect("reveal all marked", 61, 61, 0, true);
            query.Text = "unmatched";
            expect("empty results with hidden marks", 0, 61, 61, false);
            Press(Field<Button>(form, "clear"));
            expect("clear", 0, 0, 0, false);
            only.Checked = false;
            query.Text = "";
            Press(Field<Button>(form, "next"));
            Check(grid.Rows.Count == 21, "next page contains 21 results");
            grid.Rows[0].Cells[0].Value = true;
            expect("page-two toggle", 121, 1, 0, false);
            Press(Field<Button>(form, "previous"));
            expect("first page still reports the full filter", 121, 1, 0, false);
        }
        Console.WriteLine("PASS: real form event wiring (unshown), synthetic manifest, no device or export.");
    }
#endif

    [STAThread]
    public static void Main()
    {
#if VERIFY_RESULTS_FORM
        FormWiring();
#endif
        Regression();
        var rows = Enumerable.Range(0, 10000).Select(i => new Row("synthetic/" + i + ".jpg")).ToArray();
        var warm = rows.Take(17).ToArray();
        Measure(warm, 4, false); Measure(warm, 4, true);
        Run old = Measure(rows, 100, false), current = Measure(rows, 100, true);
        Print("old", old); Print("current", current);
        Check(old.Digest == current.Digest, "benchmark results changed");
        // Allocation guard only. Timings are descriptive, never pass/fail.
        Check(current.ClickBytes < old.ClickBytes / 8, "visible toggles allocated proportionally to all rows again");
        Console.WriteLine("PASS: " + checks + " checks; 10000 synthetic rows, 100 checkbox toggles. Benchmark excludes file I/O and UI rendering.");
    }
}
