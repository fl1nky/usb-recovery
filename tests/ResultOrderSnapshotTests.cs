// Independent former filtering/sorting reference and real application wiring.
// Only a small synthetic manifest is written; scale benchmark is in-memory.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using UsbRecovery;

internal static class ResultOrderSnapshotTests
{
    const BindingFlags Flags=BindingFlags.Instance|BindingFlags.NonPublic;
    static int checks;
    static void Check(bool value,string label){checks++;if(!value)throw new Exception(label);}
    static object Field(object instance,string name){return instance.GetType().GetField(name,Flags).GetValue(instance);}
    static T Field<T>(object instance,string name){return (T)Field(instance,name);}

    // Exact former production semantics, not an alternative comparator.
    static string Quality(RecoveredItem x){return String.IsNullOrEmpty(x.QualityLabel)?x.Status:x.QualityLabel;}
    static List<RecoveredItem> Old(IEnumerable<RecoveredItem> source,int column,bool ascending,Func<RecoveredItem,bool> matches)
    {
        var filtered=source.Where(matches);
        Func<RecoveredItem,object> key=x=>column==3?(object)x.Bytes:column==2?RecoveryResultsSnapshot.DisplayCategory(x.Category):column==4?x.Method:column==5?Quality(x):x.Name;
        return (ascending?filtered.OrderBy(key):filtered.OrderByDescending(key)).ThenBy(x=>x.Path,StringComparer.OrdinalIgnoreCase).ToList();
    }
    static bool TextMatch(RecoveredItem x,string term)
    {
        return x.Name.IndexOf(term,StringComparison.OrdinalIgnoreCase)>=0||x.Path.IndexOf(term,StringComparison.OrdinalIgnoreCase)>=0||
            x.Sha256.IndexOf(term,StringComparison.OrdinalIgnoreCase)>=0||
            x.Copies.Any(y=>y.IndexOf(term,StringComparison.OrdinalIgnoreCase)>=0)||
            x.OriginalLocations.Any(y=>y!=null&&!String.IsNullOrEmpty(y.Path)&&y.Path.IndexOf(term,StringComparison.OrdinalIgnoreCase)>=0);
    }
    static List<RecoveredItem> Data(int n,bool special)
    {
        var rows=new List<RecoveredItem>(n);
        for(int j=0;j<n;j++){
            // The adversarial interleave is covered by the small parity
            // fixtures. At scale use a fixed permutation coprime to both
            // supported sizes instead of a pathological QuickSort ordering.
            int i=special?((j%2==0)?n-1-j/2:j/2):(int)(((long)j*7919)%n);
            string name="row-"+(i%25000).ToString("D5")+".jpg";
            string path="group-"+(i%100).ToString("D2")+"/row-"+i.ToString("D5");
            if(special&&i<6)name=new[]{"Å","z","a","ä","Å","Å"}[i];
            // Two records with equal primary and ordinal-ignore-case path
            // keys; stable ordering must retain input order when filtered.
            if(special&&i==4)path="Tie/CASE";
            if(special&&i==5)path="tie/case";
            var row=new RecoveredItem{Name=name,Path=path,Sha256=i.ToString("x64"),SourceOffset=i,
                Bytes=special&&i%7==0?Int64.MaxValue:(long)(i/3)*5,
                Category=i%3==0?"Фотографии":i%3==1?"Документы":null,
                Method=i%4==0?"FAT":i%4==1?"fat":i%4==2?"NTFS":null,
                QualityLabel=i%3==0?"Проверено":i%3==1?"":null,
                Status=i%2==0?"Требует проверки":null};
            if(special&&i%13==0)row.Copies.Add("copy-alias-"+i);
            if(special&&i%17==0)row.OriginalLocations.Add(new OriginalLocation{Path="/original/alias-"+i,Status="verified_parent_chain",VolumeOffset=0});
            rows.Add(row);
        }
        // i=4/5 share Name; the test uses sort-by-name path tie.
        return rows;
    }
    static List<RecoveredItem> Cached(ResultOrderSnapshot snapshot){return (List<RecoveredItem>)Field(snapshot,"ordered");}
    static void Equal(IEnumerable<RecoveredItem> expected,IEnumerable<RecoveredItem> actual,string label)
    {Check(expected.SequenceEqual(actual),label);}

    static void Parity()
    {
        var rows=Data(513,true);
        var selected=new HashSet<string>(rows.Where(x=>x.SourceOffset.Value%3==0).Select(x=>x.Path),StringComparer.Ordinal);
        int[] columns={1,2,3,4,5};
        Func<RecoveredItem,bool>[] predicates={ x=>true, x=>TextMatch(x,"ROW"),x=>TextMatch(x,"row-0001"),
            x=>TextMatch(x,"copy-alias-"),x=>TextMatch(x,"original/alias-"),x=>x.Bytes>=20,
            x=>x.Path.StartsWith("group-1",StringComparison.OrdinalIgnoreCase),
            x=>RecoveryResultsSnapshot.DisplayCategory(x.Category)=="Прочее",
            x=>String.Equals(x.Method,"fat",StringComparison.Ordinal),
            x=>Quality(x)=="Требует проверки",x=>selected.Contains(x.Path),x=>false,
            x=>x.SourceOffset==4||x.SourceOffset==5 };
        var snapshot=new ResultOrderSnapshot(rows);
        foreach(var culture in new[]{"en-US","sv-SE","ru-RU"}){
            Thread.CurrentThread.CurrentCulture=new CultureInfo(culture);
            foreach(int column in columns)foreach(bool ascending in new[]{true,false}){
                foreach(var predicate in predicates){
                    var expected=Old(rows,column,ascending,predicate);
                    var actual=snapshot.Filter(column,ascending,predicate);
                    Equal(expected,actual,culture+" col="+column+" ascending="+ascending);
                    var cache=Cached(snapshot);
                    if(cache!=null)Check(cache.Count==rows.Count&&cache.Capacity==rows.Count,"bounded one-order cache");
                    actual.Clear(); // cannot edit the cached list through returned result
                }
                var existing=Cached(snapshot);
                selected.Clear();selected.Add(rows[0].Path);
                Equal(Old(rows,column,ascending,predicates[10]),snapshot.Filter(column,ascending,predicates[10]),"selection edits do not make results stale");
                Check(Object.ReferenceEquals(existing,Cached(snapshot)),"same order retained through mutable predicate state");
            }
        }

        // Cold selective sort should not allocate/retain the full sort.
        var cold=new ResultOrderSnapshot(rows);
        Equal(Old(rows,3,true,predicates[2]),cold.Filter(3,true,predicates[2]),"cold narrow");
        Check(Cached(cold)==null,"cold narrow avoids full order");
        cold.Filter(3,true,predicates[0]);Check(Cached(cold)!=null,"broad query builds cache");
        Equal(Old(rows,5,false,predicates[2]),cold.Filter(5,false,predicates[2]),"new sort under narrow filter");
        Check(Cached(cold)==null,"old order dropped when cold new sort is selective");
        var empty=new ResultOrderSnapshot(new List<RecoveredItem>());
        Check(empty.Filter(1,true,predicates[0]).Count==0&&Cached(empty)==null,"empty archive");

        // Explicit culture switch where the relative order actually changes.
        Thread.CurrentThread.CurrentCulture=new CultureInfo("en-US");
        cold.Filter(1,true,x=>true);var firstCache=Cached(cold);
        Thread.CurrentThread.CurrentCulture=new CultureInfo("sv-SE");
        var expectedSwedish=Old(rows,1,true,x=>true);
        // The Framework object comparer can retain its originally captured
        // culture. Compare against the former algorithm, not a different
        // comparer whose sorting semantics would silently change.
        Check(new CultureInfo("en-US").CompareInfo.Compare("Å","z")!=new CultureInfo("sv-SE").CompareInfo.Compare("Å","z"),
            "fixture distinguishes English and Swedish locale collation");
        Equal(expectedSwedish,cold.Filter(1,true,x=>true),"culture switch rebuilds and follows old comparator");
        Check(!Object.ReferenceEquals(firstCache,Cached(cold)),"cache invalidated by culture switch");
    }

    static void FormWiring()
    {
        string fixture=Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"filter-fixture");
        Directory.CreateDirectory(fixture);
        var rows=Data(257,true);
        var index=new RecoveryFileIndex{Candidates=rows.Count,Items=rows};
        // Some values deliberately null for sorting, but Path/Name/SHA valid.
        File.WriteAllText(Path.Combine(fixture,"files-index.json"),new JavaScriptSerializer().Serialize(index));
        Thread.CurrentThread.CurrentCulture=new CultureInfo("en-US");
        using(var form=new RecoveryFilesForm(fixture)){
            Check(!form.Visible&&!Field<bool>(form,"previewReady"),"no actual file preview");
            var snapshot=Field(Field(form,"queryProvider"),"order");
            var initialOrder=Field(snapshot,"ordered");
            var loaded=Field<IList<RecoveredItem>>(Field(form,"queryProvider"),"items");
            var grid=Field<DataGridView>(form,"grid");
            var query=Field<TextBox>(form,"query");
            var only=Field<CheckBox>(form,"onlySelected");
            var method=Field<ComboBox>(form,"method");
            var selected=Field<HashSet<string>>(form,"selected");
            var count=Field<Label>(form,"count");
            Func<List<RecoveredItem>> view=()=>{
                object activeView=Field(form,"filtered");var type=activeView.GetType();
                int total=(int)type.GetProperty("Count").GetValue(activeView,null);
                var result=new List<RecoveredItem>();
                for(int at=0;at<total;at+=100)result.AddRange((IReadOnlyList<RecoveredItem>)type.GetMethod("ReadPage").Invoke(activeView,new object[]{at,100,CancellationToken.None}));
                return result;
            };
            Equal(Old(loaded,1,true,x=>true),view(),"initial order");
            grid.Rows[0].Cells[0].Value=true;Check(selected.Count==1,"mark");
            query.Text="ROW-0001";
            Equal(Old(loaded,1,true,x=>TextMatch(x,"ROW-0001")),view(),"query matches exact former text logic");
            Check(Object.ReferenceEquals(initialOrder,Field(snapshot,"ordered")),"query retained full order");
            Check(count.Text.EndsWith("вне фильтра 1"),"hidden mark caption");
            method.SelectedItem="NTFS";
            Equal(Old(loaded,1,true,x=>x.Method=="NTFS"&&TextMatch(x,"ROW-0001")),view(),"method filtered without reorder");
            Check(Object.ReferenceEquals(initialOrder,Field(snapshot,"ordered")),"method retained full order");
            method.SelectedIndex=0;query.Text="";only.Checked=true;
            Equal(Old(loaded,1,true,x=>selected.Contains(x.Path)),view(),"selection revealed");
            grid.Rows[0].Cells[0].Value=false;
            Check(view().Count==0&&selected.Count==0&&count.Text=="Найдено 0 · выбрано 0","selection-only invalidation and no stale rows");
            only.Checked=false;
            Thread.CurrentThread.CurrentCulture=new CultureInfo("sv-SE");
            query.Text=" "; // Trim() -> all, but TextChanged refreshes
            Equal(Old(loaded,1,true,x=>true),view(),"real form rebuild under changed culture");
            Check(!Object.ReferenceEquals(initialOrder,Field(snapshot,"ordered")),"form cache changed culture");
            var sortedOrder=Field(snapshot,"ordered");
            // Actual column-header event: sort by byte length descending.
            var headerClick=typeof(DataGridView).GetMethod("OnColumnHeaderMouseClick",Flags);
            var e=new DataGridViewCellMouseEventArgs(3,-1,0,0,new MouseEventArgs(MouseButtons.Left,1,1,1,0));
            headerClick.Invoke(grid,new object[]{e});headerClick.Invoke(grid,new object[]{e});
            Equal(Old(loaded,3,false,x=>true),view(),"form sorts byte numerically descending");
            Check(!Object.ReferenceEquals(sortedOrder,Field(snapshot,"ordered")),"new form sort replaced cached order");
        }
    }

    struct Stats{public long Bytes,Ticks,Digest,Results;}
    static Stats Measure(List<RecoveredItem> source,int column,bool ascending,bool reuse,string[] terms)
    {
        long start=Stopwatch.GetTimestamp(),before=GC.GetAllocatedBytesForCurrentThread(),digest=0,total=0;
        var snapshot=reuse?new ResultOrderSnapshot(source):null;
        foreach(string term in terms){
            Func<RecoveredItem,bool> matches=x=>TextMatch(x,term);
            List<RecoveredItem> result=reuse?snapshot.Filter(column,ascending,matches):Old(source,column,ascending,matches);
            unchecked{digest=digest*31+result.Count;foreach(var row in result)digest=digest*31+row.SourceOffset.Value;}
            total+=result.Count;
        }
        return new Stats{Bytes=GC.GetAllocatedBytesForCurrentThread()-before,Ticks=Stopwatch.GetTimestamp()-start,Digest=digest,Results=total};
    }
    static void Print(string label,Stats s)
    {Console.WriteLine("{0}: allocated={1} ms={2:F1} rows={3} digest={4}",label,s.Bytes,1000.0*s.Ticks/Stopwatch.Frequency,s.Results,s.Digest);}
    static void Bench(int n)
    {
        var warm=Data(1000,false);var empty=new[]{""};
        Measure(warm,1,true,false,empty);Measure(warm,1,true,true,empty);
        var rows=Data(n,false);Console.WriteLine("Benchmark: "+n+" in-memory rows (no file I/O).");
        string[] queries={"","r","ROW","row-00","no-match","row-"};
        foreach(int col in new[]{1,3}){
            bool asc=col==1;
            var a=Measure(rows,col,asc,false,queries);Print("old "+col,a);
            var b=Measure(rows,col,asc,true,queries);Print("snapshot "+col,b);
            Check(a.Digest==b.Digest&&a.Results==b.Results,"same filtered row sequences");
            Check(b.Bytes<a.Bytes*0.9,"allocation regression col "+col);
        }
        // Negative control: cold, narrow filter followed by no match.
        string[] tiny={"group-01/row-00001","no-match"};
        var oldTiny=Measure(rows,3,false,false,tiny);var newTiny=Measure(rows,3,false,true,tiny);
        Print("old cold narrow",oldTiny);Print("snapshot cold narrow",newTiny);
        Check(oldTiny.Digest==newTiny.Digest&&oldTiny.Results==newTiny.Results,"narrow matched");
        Check(newTiny.Bytes<oldTiny.Bytes+16384,"cold selective filter allocated a whole catalogue order");
    }

    [STAThread] public static int Main(string[] args)
    {
        var saved=Thread.CurrentThread.CurrentCulture;
        try{
            if(!args.Contains("--bench-only")){
                Parity();Console.WriteLine("PASS parity/culture/cache: "+checks+" checks.");
                FormWiring();Console.WriteLine("PASS actual form wiring: "+checks+" cumulative checks.");
            }
            if(!args.Contains("--regression-only")){
                Thread.CurrentThread.CurrentCulture=new CultureInfo("en-US");Bench(args.Contains("--quick-benchmark")?10000:100000);
            }
            Console.WriteLine("PASS {0} checks; requested regression/benchmark mode complete.",checks);
            return 0;
        }finally{Thread.CurrentThread.CurrentCulture=saved;}
    }
}
