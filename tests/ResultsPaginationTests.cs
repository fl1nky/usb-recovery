// Real WinForms pagination regression; fabricated catalogue, window never shown.
// Run: powershell -File tests/ResultsPaginationTests.ps1
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Text;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using UsbRecovery;

internal static class ResultsPaginationTests
{
    const BindingFlags Flags = BindingFlags.Instance | BindingFlags.NonPublic;
    static readonly MethodInfo Click = typeof(Button).GetMethod("OnClick", Flags);
    static readonly MethodInfo Refresh = typeof(RecoveryFilesForm).GetMethod("RefreshRows", Flags);
    static readonly FieldInfo Page = typeof(RecoveryFilesForm).GetField("page", Flags);
    static readonly object[] EmptyEvent = { EventArgs.Empty };
    static int checks;
    static void Check(bool ok,string label) { checks++; if (!ok) throw new Exception(label); }

    static T Field<T>(RecoveryFilesForm form,string name)
    { return (T)typeof(RecoveryFilesForm).GetField(name,Flags).GetValue(form); }

    // Do not display a form, move the cursor, open previews or touch devices.
    static void Press(Button b) { Check(b.Enabled,"navigation button enabled"); Click.Invoke(b,EmptyEvent); }
    static string Name(int id) { return "row-"+id.ToString("D5",CultureInfo.InvariantCulture)+".txt"; }
    static string Fixture(int n)
    {
        string dir=Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"fixture-"+n);
        Directory.CreateDirectory(dir);
        var json=new JavaScriptSerializer();
        using(var output=new StreamWriter(Path.Combine(dir,"files-index.json"),false,new UTF8Encoding(false))) {
            output.Write("{\"Candidates\":"+n+",\"Items\":[");
            for(int j=0;j<n;j++) {
                // Interleave high/low IDs: scan order differs from display order.
                int i=(j%2==0)?n-1-j/2:j/2;
                if(j!=0)output.Write(',');
                output.Write(json.Serialize(new { Name=Name(i),Path=Name(i),Sha256=i.ToString("x64"),
                    Bytes=i+1, Extension=".txt", Category="Документы", Method=(i%2==0?"even":"odd"),Status="synthetic" }));
            }
            output.Write("]}");
        }
        return dir;
    }
    static object View(RecoveryFilesForm f) { return Field<object>(f,"filtered"); }
    static void PageState(RecoveryFilesForm f, int first, int last, int rows, string status)
    {
        var g=Field<DataGridView>(f,"grid");
        Check(g.Rows.Count==rows && Field<Label>(f,"pageStatus").Text==status,"row count and page indicator: "+status);
        if(rows!=0) {
            Check(((RecoveredItem)g.Rows[0].Tag).Name==Name(first),"first visible row: "+status);
            Check(((RecoveredItem)g.Rows[rows-1].Tag).Name==Name(last),"last visible row: "+status);
            Check(g.CurrentCell.RowIndex==0,"current cell follows page: "+status);
        }
    }

    static void Regression(string path,bool expectReuse)
    {
        using(var form=new RecoveryFilesForm(path)) {
            var next=Field<Button>(form,"next");var back=Field<Button>(form,"previous");
            var grid=Field<DataGridView>(form,"grid");var query=Field<TextBox>(form,"query");
            var only=Field<CheckBox>(form,"onlySelected");var method=Field<ComboBox>(form,"method");
            var filtered=View(form);
            Check(!form.Visible&&!Field<bool>(form,"previewReady"),"no real preview");
            PageState(form,0,99,100,"1 / 3");Check(!back.Enabled&&next.Enabled,"initial page buttons");
            grid.Rows[1].Cells[0].Value=true;Press(next);
            PageState(form,100,199,100,"2 / 3");
            if(expectReuse)Check(Object.ReferenceEquals(filtered,View(form)),"page turn reuses ordered filter");
            grid.Rows[2].Cells[0].Value=true;Press(next);
            PageState(form,200,256,57,"3 / 3");Check(!next.Enabled&&back.Enabled,"last page buttons");
            Press(back);Check(Convert.ToBoolean(grid.Rows[2].Cells[0].Value),"page two retained its mark");
            Press(back);Check(Convert.ToBoolean(grid.Rows[1].Cells[0].Value),"page one retained its mark");

            method.SelectedItem="even";
            Check(!Object.ReferenceEquals(filtered,View(form)),"method invalidates previous view");
            PageState(form,0,198,100,"1 / 2");Press(next);PageState(form,200,256,29,"2 / 2");
            // Column-header click uses application wiring, not a standalone sorter.
            var headerClick=typeof(DataGridView).GetMethod("OnColumnHeaderMouseClick",Flags);
            var e=new DataGridViewCellMouseEventArgs(3,-1,0,0,new MouseEventArgs(MouseButtons.Left,1,1,1,0));
            filtered=View(form);headerClick.Invoke(grid,new object[]{e});headerClick.Invoke(grid,new object[]{e});
            Check(!Object.ReferenceEquals(filtered,View(form)),"sort invalidates previous view");
            PageState(form,256,58,100,"1 / 2");Press(next);PageState(form,56,0,29,"2 / 2");

            query.Text="ROW-00102";PageState(form,102,102,1,"1 / 1");
            Check(Field<Label>(form,"count").Text.EndsWith("вне фильтра 1"),"off-filter selection preserved");
            query.Text="missing";PageState(form,0,0,0,"0 / 1");Check(!next.Enabled&&!back.Enabled,"empty view cannot navigate");
            query.Text="";method.SelectedIndex=0;only.Checked=true;
            PageState(form,102,1,2,"1 / 1");grid.Rows[0].Cells[0].Value=false;
            PageState(form,1,1,1,"1 / 1");grid.Rows[0].Cells[0].Value=false;PageState(form,0,0,0,"0 / 1");
        }
    }

    static void CheckPageBoundary(string path)
    {
        using(var form=new RecoveryFilesForm(path)) {
            var next=Field<Button>(form,"next");var back=Field<Button>(form,"previous");
            Field<CheckBox>(form,"all").Checked=true;
            Field<CheckBox>(form,"onlySelected").Checked=true;
            Press(next);PageState(form,100,100,1,"2 / 2");
            // Removing the final row under the active selection filter must
            // discard the old view and clamp page two to the sole remaining page.
            Field<DataGridView>(form,"grid").Rows[0].Cells[0].Value=false;
            PageState(form,0,99,100,"1 / 1");
            Check(!next.Enabled&&!back.Enabled,"100 exact rows: no phantom page");
            Check((int)View(form).GetType().GetProperty("Count").GetValue(View(form),null)==100,"selection-only results rebuilt on removal");
        }
    }

    struct Stats { public long Bytes, Ticks, Digest; }
    // Same controls and contents on both paths. The reference explicitly takes
    // the old complete refresh route; delegate/reflection overhead is included.
    static Stats Measure(RecoveryFilesForm f,bool forceRebuild,int iterations)
    {
        Page.SetValue(f,0);Refresh.Invoke(f,null); // exclude initial build, for both
        var next=Field<Button>(f,"next");var back=Field<Button>(f,"previous");
        var grid=Field<DataGridView>(f,"grid");long digest=0;
        long bytes=GC.GetAllocatedBytesForCurrentThread(),start=Stopwatch.GetTimestamp();
        for(int i=0;i<iterations;i++) {
            // Visit multiple pages and return; never try a disabled button.
            int step=i%8;
            int destination=step<4?step+1:7-step;
            if(forceRebuild){Page.SetValue(f,destination);Refresh.Invoke(f,null);}
            else Click.Invoke(step<4?next:back,EmptyEvent);
            foreach(DataGridViewRow row in grid.Rows)digest=unchecked(digest*31+((RecoveredItem)row.Tag).Bytes);
        }
        return new Stats {Bytes=GC.GetAllocatedBytesForCurrentThread()-bytes,Ticks=Stopwatch.GetTimestamp()-start,Digest=digest};
    }
    static void Report(string label,Stats s)
    {
        Console.WriteLine("{0}: bytes={1} ms={2:F1} digest={3}",label,s.Bytes,
            s.Ticks*1000.0/Stopwatch.Frequency,s.Digest);
    }
    [STAThread] public static int Main(string[] args)
    {
        bool legacy=args.Length>0&&args[0]=="--legacy";
        Regression(Fixture(257),!legacy);
        CheckPageBoundary(Fixture(101));
        using(var form=new RecoveryFilesForm(Fixture(10000))) {
            Measure(form,true,8);Measure(form,false,8); // JIT + controls warm
            const int turns=16;
            // Alternate order; do not make a scheduling-sensitive timing gate.
            Stats reference1=Measure(form,true,turns),click1=Measure(form,false,turns);
            Stats click2=Measure(form,false,turns),reference2=Measure(form,true,turns);
            Check(reference1.Digest==click1.Digest && click1.Digest==click2.Digest && click2.Digest==reference2.Digest,"same 1600 displayed rows in order");
            if(!legacy)Check(click1.Bytes<reference1.Bytes/2 && click2.Bytes<reference2.Bytes/2,"paginating allocated like a full-catalog rebuild");
            Report("reference 1",reference1);Report("click 1",click1);
            Report("click 2",click2);Report("reference 2",reference2);
        }
        Console.WriteLine("PASS: {0} checks. 10,000 synthetic files, 16 page turns (100 rows/page); full WinForms binding, no preview/IO in timed path.",checks);
        return 0;
    }
}
