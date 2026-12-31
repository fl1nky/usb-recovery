// Standalone query-contract regression. No forms, filesystem, devices or I/O.
// Run on synthetic metadata: 100k rows and prior independent LINQ semantics.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Threading;
using UsbRecovery;

static class CatalogQueryProviderTests
{
    static int checks;
    static long matchedRows;
    static readonly string[] Categories={"Фотографии","Видео","Аудио","Документы","Архивы","Прочее"};
    static void Check(bool ok,string name){checks++;if(!ok)throw new Exception(name);}
    static void Throws<T>(Action action,string name) where T:Exception
    {bool failed=false;try{action();}catch(T){failed=true;}Check(failed,name);}
    static string Category(string category){return Array.IndexOf(Categories,category)<0?"Прочее":category;}
    static string Quality(RecoveredItem x){return String.IsNullOrEmpty(x.QualityLabel)?x.Status:x.QualityLabel;}

    // Copy of former form-side semantics, not calls to the new query rules.
    static IEnumerable<OriginalLocation> Locations(RecoveredItem x)
    {
        if(x.OriginalLocations!=null&&x.OriginalLocations.Any(o=>o!=null&&!String.IsNullOrEmpty(o.Path)))
            return x.OriginalLocations.Where(o=>o!=null&&!String.IsNullOrEmpty(o.Path));
        return String.IsNullOrEmpty(x.OriginalPath)?Enumerable.Empty<OriginalLocation>():new[]{new OriginalLocation{Path=x.OriginalPath,Status=x.OriginalPathStatus,VolumeOffset=x.SourceVolumeOffset}};
    }
    static string Folder(OriginalLocation loc)
    {
        string path=loc.FileSystem=="APFS"&&loc.Components!=null?String.Join("/",loc.Components.Select(x=>x.Replace("%","%25").Replace("\\","%5C"))):loc.Path.Replace('\\','/');
        int end=path.LastIndexOf('/');string folder=end<=0?"":path.Substring(0,end).TrimEnd('/');
        return (loc.FileSystem=="APFS"?"APFS:"+loc.VolumeId+":"+loc.SnapshotId+":"+loc.CheckpointId:loc.Status=="verified_parent_chain"?"NTFS":"FAT-exFAT")+":"+(loc.VolumeOffset.HasValue?loc.VolumeOffset.Value.ToString():"unknown")+folder;
    }
    static bool FolderMatches(RecoveredItem x,string key)
    {
        if(key=="")return true;var keys=Locations(x).Select(Folder).ToArray();
        if(key=="unknown")return keys.Length==0;
        return keys.Any(k=>k==key||k.StartsWith(key+"/",StringComparison.OrdinalIgnoreCase));
    }
    static List<RecoveredItem> Legacy(List<RecoveredItem> source,CatalogQuery q,ISet<string> selection)
    {
        var filtered=source.Where(x=>FolderMatches(x,q.FolderKey)&&(q.Category==null||Category(x.Category)==q.Category)&&(q.Method==null||x.Method==q.Method)&&(q.Quality==null||Quality(x)==q.Quality)&&(!q.OnlySelected||selection.Contains(x.Path))&&(
            x.Name.IndexOf(q.Term,StringComparison.OrdinalIgnoreCase)>=0||x.Path.IndexOf(q.Term,StringComparison.OrdinalIgnoreCase)>=0||x.Sha256.IndexOf(q.Term,StringComparison.OrdinalIgnoreCase)>=0||x.Copies.Any(y=>y.IndexOf(q.Term,StringComparison.OrdinalIgnoreCase)>=0)||Locations(x).Any(y=>y.Path.IndexOf(q.Term,StringComparison.OrdinalIgnoreCase)>=0)));
        Func<RecoveredItem,object> key=x=>q.SortColumn==CatalogSortColumn.Bytes?(object)x.Bytes:q.SortColumn==CatalogSortColumn.Category?Category(x.Category):q.SortColumn==CatalogSortColumn.Method?x.Method:q.SortColumn==CatalogSortColumn.Quality?Quality(x):x.Name;
        return (q.Ascending?filtered.OrderBy(key):filtered.OrderByDescending(key)).ThenBy(x=>x.Path,StringComparer.OrdinalIgnoreCase).ToList();
    }

    static List<RecoveredItem> Data(int count)
    {
        string[] names={"Istanbul","ışık","Izmir","İZMİR","Ångström","angström","Ёлка","елка","ä","a","A","абра",""};
        var data=new List<RecoveredItem>(count);
        for(int i=0;i<count;i++)
        {
            int n=(int)(((long)i*7919)%count);
            var x=new RecoveredItem{Name=names[n%names.Length]+(n%67).ToString("D2"),Path="scan/row-"+n.ToString("D6")+".txt",Sha256="abcdef"+n.ToString("D6")+new string('1',52),
                Category=n%8<6?Categories[n%8]:n%8==6?"unsupported":null,
                Method=n%7==0?null:n%2==0?"NTFS":"FAT/exFAT",Bytes=(long)(n%97)*999,Status=n%3==0?"partial":"ok",QualityLabel=n%5==0?"Повреждён":null};
            if(n%91==0)x.Copies.Add("alternate-copy/"+n);
            if(n%11==0)x.OriginalLocations.Add(new OriginalLocation{Path="/a%/b\\c/а.txt",Status="verified_parent_chain",FileSystem="APFS",VolumeId="vol-a",SnapshotId="snap",CheckpointId="ck",VolumeOffset=4096,Components=new List<string>{"a%","b\\c","а.txt"}});
            else if(n%8==0){x.OriginalPath="/Документы/старое/"+n; x.OriginalPathStatus="verified_parent_chain";x.SourceVolumeOffset=7;}
            else if(n%17==0){x.OriginalLocations.Add(null);x.OriginalLocations.Add(new OriginalLocation{Path=""});}
            data.Add(x);
        }
        // Equal sort keys and same path (exact and case-only duplicates).
        data[1].Name=data[0].Name;data[1].Path=data[0].Path;
        data[2].Name=data[0].Name;data[2].Path=data[0].Path.ToUpperInvariant();
        return data;
    }

    static CatalogQuery Spec(CatalogSortColumn col,bool asc,string term="",string category=null,string method=null,string quality=null,string folder="",bool only=false)
    {return new CatalogQuery(term,category,method,quality,folder,only,col,asc);}

    static void Equal(ICatalogQueryProvider provider,List<RecoveredItem> source,ISet<string> marks,CatalogQuery q)
    {
        var expected=Legacy(source,q,marks);
        using(var actual=provider.Query(q,marks,CancellationToken.None))
        {
            Check(actual.Count==expected.Count,"count parity");
            for(int offset=0;offset<expected.Count;offset+=100)
            {
                var page=actual.ReadPage(offset,100,CancellationToken.None);
                Check(page.Count==Math.Min(100,expected.Count-offset),"page length parity");
                for(int at=0;at<page.Count;at++)if(!Object.ReferenceEquals(expected[offset+at],page[at]))throw new Exception("ordered row mismatch at "+(offset+at)+" "+q.SortColumn+" "+q.Ascending+" "+q.Term);
                matchedRows+=page.Count;
            }
            Check(actual.ReadPage(expected.Count,100,CancellationToken.None).Count==0,"end boundary");
            Check(actual.Paths(CancellationToken.None).SequenceEqual(expected.Select(x=>x.Path)),"original path key sequence");
            var paths=new HashSet<string>(expected.Select(x=>x.Path),StringComparer.Ordinal);
            int hidden=marks.Count(x=>!paths.Contains(x));
            var selected=actual.MeasureSelection(marks,CancellationToken.None);
            Check(selected.Hidden==hidden && selected.AllSelected(marks.Count)==(paths.Count>0&&marks.Count-hidden==paths.Count),"marks parity");
        }
    }

    sealed class CancelSet : HashSet<string>, ISet<string>
    {
        readonly CancellationTokenSource stop;
        internal CancelSet(CancellationTokenSource stop):base(StringComparer.Ordinal){this.stop=stop;}
        bool ICollection<string>.Contains(string value){stop.Cancel();return base.Contains(value);}
    }

    static void Contract()
    {
        var data=Data(128);var marks=new HashSet<string>(StringComparer.Ordinal){data[0].Path};
        var provider=new InMemoryCatalogQueryProvider(data);var q=Spec(CatalogSortColumn.Name,true);
        using(var snapshot=provider.Query(q,marks,CancellationToken.None))
        {
            Check(snapshot.Count==128,"old snapshot count");
            foreach(int offset in new[]{0,99,100,127,128,int.MaxValue})
                Check(snapshot.ReadPage(offset,1,CancellationToken.None).Count==(offset<128?1:0),"single row boundary");
            Throws<ArgumentOutOfRangeException>(()=>snapshot.ReadPage(-1,1,CancellationToken.None),"negative offset");
            foreach(int count in new[]{0,-1,101,int.MaxValue})
                Throws<ArgumentOutOfRangeException>(()=>snapshot.ReadPage(0,count,CancellationToken.None),"strict page max");
            var page=snapshot.ReadPage(0,100,CancellationToken.None);
            var first=page[0];((List<RecoveredItem>)page).Clear();
            Check(snapshot.ReadPage(0,1,CancellationToken.None)[0]==first,"detached page cannot change membership");
            var before=provider.Query(Spec(CatalogSortColumn.Name,true,only:true),marks,CancellationToken.None);
            using(before)
            {
                Check(before.Count==2,"exact duplicate selected; case-only alternative separate");
                marks.Add(data[2].Path);
                using(var after=provider.Query(Spec(CatalogSortColumn.Name,true,only:true),marks,CancellationToken.None))
                    Check(before.Count==2&&after.Count==3,"selection change only affects next query");
            }
            using(var stop=new CancellationTokenSource())
            {
                stop.Cancel();
                Throws<OperationCanceledException>(()=>provider.Query(q,marks,stop.Token),"pre-cancel query");
                Throws<OperationCanceledException>(()=>snapshot.ReadPage(0,1,stop.Token),"pre-cancel page");
                Throws<OperationCanceledException>(()=>snapshot.Paths(stop.Token).ToArray(),"pre-cancel bulk path enumeration");
                Throws<OperationCanceledException>(()=>snapshot.MeasureSelection(marks,stop.Token),"pre-cancel selection measurement");
            }
            using(var stop=new CancellationTokenSource())
            using(var iterator=snapshot.Paths(stop.Token).GetEnumerator())
            {
                Check(iterator.MoveNext(),"bulk paths first");
                stop.Cancel();Throws<OperationCanceledException>(()=>iterator.MoveNext(),"stop midway through bulk paths");
            }
            using(var stop=new CancellationTokenSource())
            {
                var canceledMarks=new CancelSet(stop);
                Throws<OperationCanceledException>(()=>provider.Query(Spec(CatalogSortColumn.Bytes,true,only:true),canceledMarks,stop.Token),"cancellation inside filter");
                Check(snapshot.Count==128 && snapshot.ReadPage(0,1,CancellationToken.None)[0]==first,"old snapshot intact after canceled query");
            }
            Equal(provider,data,marks,q);
        }
        var disposed=provider.Query(q,marks,CancellationToken.None);disposed.Dispose();disposed.Dispose();
        Throws<ObjectDisposedException>(()=>{var ignored=disposed.Count;}, "disposed metadata access");
        Throws<ObjectDisposedException>(()=>disposed.ReadPage(0,1,CancellationToken.None),"disposed page");
        Throws<ObjectDisposedException>(()=>disposed.Paths(CancellationToken.None).ToArray(),"disposed paths");
    }

    static void Parity(int count)
    {
        var data=Data(count);var provider=new InMemoryCatalogQueryProvider(data);
        var marks=new HashSet<string>(data.Where((x,i)=>i%97==0).Select(x=>x.Path),StringComparer.Ordinal){"missing"};
        var initial=CultureInfo.CurrentCulture;
        try
        {
            foreach(string culture in new[]{"ru-RU","en-US","tr-TR"})
            {
                CultureInfo.CurrentCulture=CultureInfo.GetCultureInfo(culture);
                foreach(CatalogSortColumn col in Enum.GetValues(typeof(CatalogSortColumn)))foreach(bool asc in new[]{true,false})
                {
                    Equal(provider,data,marks,Spec(col,asc)); // entire source
                    Equal(provider,data,marks,Spec(col,asc,term:"alternate-copy/",method:"NTFS"));
                }
                // Independent checks for folder and quality restrictions,
                // original paths / aliases and empty filtered data.
                foreach(var spec in new[]{
                    Spec(CatalogSortColumn.Name,true,"",category:"Прочее"),
                    Spec(CatalogSortColumn.Bytes,false,"  альтNO  "),
                    Spec(CatalogSortColumn.Quality,true,"",quality:"Повреждён",only:true),
                    Spec(CatalogSortColumn.Method,true,"",folder:"unknown"),
                    Spec(CatalogSortColumn.Name,true,"",folder:"NTFS:7/Документы"),
                    Spec(CatalogSortColumn.Name,true,"",folder:"ntfs:7/документы"),
                    Spec(CatalogSortColumn.Name,true,"",folder:"APFS:vol-a:snap:ck:4096/a%25/b%5Cc"),
                    Spec(CatalogSortColumn.Name,true,"",folder:"APFS:vol-a:snap:ck:4096/a%25"),
                    Spec(CatalogSortColumn.Name,true,"старое"),
                    Spec(CatalogSortColumn.Name,true,"ABCDEF"),
                    Spec(CatalogSortColumn.Name,true,"definitely missing"),
                    Spec(CatalogSortColumn.Name,false,"",only:true)
                }) Equal(provider,data,marks,spec);
            }
            CultureInfo.CurrentCulture=CultureInfo.GetCultureInfo("tr-TR");
            var frozen=Spec(CatalogSortColumn.Name,true);var expected=Legacy(data,frozen,marks);
            CultureInfo.CurrentCulture=CultureInfo.GetCultureInfo("en-US");
            using(var actual=provider.Query(frozen,marks,CancellationToken.None))
                Check(actual.Paths(CancellationToken.None).SequenceEqual(expected.Select(x=>x.Path)),"captured query culture on another caller context");
            Check(CultureInfo.CurrentCulture.Name=="en-US","caller culture restored");
        }
        finally { CultureInfo.CurrentCulture=initial; }
    }

    static void AllocationGuard(int count)
    {
        var data=Data(count);var marks=new HashSet<string>(StringComparer.Ordinal);
        var direct=new ResultOrderSnapshot(data);var provider=new InMemoryCatalogQueryProvider(data);
        var q=Spec(CatalogSortColumn.Name,true);Func<RecoveredItem,bool> all=x=>true;
        direct.Filter(1,true,all);direct.Filter(1,true,all);
        using(provider.Query(q,marks,CancellationToken.None)){}
        using(provider.Query(q,marks,CancellationToken.None)){}
        long before=GC.GetAllocatedBytesForCurrentThread();
        for(int i=0;i<3;i++)direct.Filter(1,true,all);
        long reference=GC.GetAllocatedBytesForCurrentThread()-before;
        before=GC.GetAllocatedBytesForCurrentThread();
        for(int i=0;i<3;i++)using(provider.Query(q,marks,CancellationToken.None)){}
        long measured=GC.GetAllocatedBytesForCurrentThread()-before;
        // Catch accidental allocation per row (e.g. captured lambdas inside
        // the per-item helper). This is not a process RSS or timing claim.
        Check(measured<=reference+32768,"provider adds only bounded per-query allocation");
        Console.WriteLine("Three warm all-row queries: legacy order path {0:N0} B, provider {1:N0} B allocated in calling thread",reference,measured);
    }

    public static int Main(string[] args)
    {
        int n=args.Length>0&&args[0]=="--quick"?10000:100000;
        Contract();Parity(n);AllocationGuard(n);
        Console.WriteLine("PASS {0} checks, {1:N0} rows/fixture, {2:N0} matched rows compared; 5 sorts x 2 directions x 3 cultures; pure provider.",checks,n,matchedRows);
        return 0;
    }
}
