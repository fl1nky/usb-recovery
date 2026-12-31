// Independent old-model parity + unshown production WinForms controls.
// Metadata only: no physical devices, recovery output, export or visible UI.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using UsbRecovery;

static class CatalogBrowseModelTests
{
    static int checks;
    static readonly string[] Categories={"Фотографии","Видео","Аудио","Документы","Архивы","Прочее"};
    static void Check(bool ok,string name){checks++;if(!ok)throw new Exception(name);}
    static void Throws<T>(Action action,string name) where T:Exception
    {bool failed=false;try{action();}catch(T){failed=true;}Check(failed,name);}
    static string Quality(RecoveredItem x){return String.IsNullOrEmpty(x.QualityLabel)?x.Status:x.QualityLabel;}
    static string Category(string value){return Categories.Contains(value)?value:"Прочее";}

    static List<RecoveredItem> Data(int count)
    {
        string[] labels={"NTFS","FAT","I","İ","ı","i","Å","A","ä","a","A",null,""};
        string[] qualities={"decoded","container_crc","member_crc","damaged","partial","read_errors","changed","structure","fragment","encrypted","mapping_unknown",null,""};
        var rows=new List<RecoveredItem>(count);
        for(int i=0;i<count;i++)
        {
            int n=(int)(((long)i*7919)%count);
            var row=new RecoveredItem
            {
                Path="scan/row-"+n.ToString("D6")+".txt",Name="Row"+n.ToString("D6"),Sha256=new string('a',64),
                Bytes=n%17==0?-1:n*3,Category=n%8<6?Categories[n%8]:n%8==6?"unmapped":null,Quality=qualities[n%qualities.Length],
                Method=labels[n%labels.Length],Status=labels[(n+3)%labels.Length],QualityLabel=n%3==0?labels[(n+5)%labels.Length]:null
            };
            row.OriginalPath="/g"+i+"/nested/file.txt";row.OriginalPathStatus=i%3==0?"verified_parent_chain":"fat_metadata";row.SourceVolumeOffset=i%7;
            rows.Add(row);
        }
        // Equal path identities, legacy and multi-location paths, APFS escapes,
        // case aliases for folder keys, maximum depth, and unknown after cap.
        rows[0].OriginalLocations.Add(new OriginalLocation{Path="/a%/b\\c/f.txt",FileSystem="APFS",VolumeId="vol-a",SnapshotId="snapshot",CheckpointId="ck",VolumeOffset=55,Components=new List<string>{"a%","b\\c","f.txt"}});
        rows[0].OriginalLocations.Add(new OriginalLocation{Path="/Shared/First/file.txt",Status="verified_parent_chain",VolumeOffset=11});
        rows[1].OriginalLocations.Add(new OriginalLocation{Path="/shared/FIRST/other.txt",Status="verified_parent_chain",VolumeOffset=11});
        rows[1].OriginalLocations.Add(new OriginalLocation{Path="/shared/Second/file.txt",Status="verified_parent_chain",VolumeOffset=11});
        rows[2].OriginalPath="/"+String.Join("/",Enumerable.Range(0,70).Select(n=>"deep"+n))+"/leaf.txt";
        rows[2].OriginalPathStatus="verified_parent_chain";rows[2].SourceVolumeOffset=12;
        rows[3].OriginalLocations.Add(null);rows[3].OriginalLocations.Add(new OriginalLocation{Path=""}); // fallback remains available
        rows[count-1].OriginalPath=null;rows[count-1].OriginalLocations.Add(null);rows[count-1].OriginalLocations.Add(new OriginalLocation{Path=""});
        rows[1].Path=rows[0].Path;rows[2].Path=rows[0].Path.ToUpperInvariant();
        rows[0].Bytes=Int64.MaxValue-5;rows[1].Bytes=5;rows[2].Bytes=1;rows[3].Bytes=-1;
        return rows;
    }

    // The old folder builder, modelled without TreeView. Same insertion
    // order, root labels, case-insensitive keys, cap, depth and late sentinel.
    static IEnumerable<OriginalLocation> Locations(RecoveredItem item)
    {
        if(item.OriginalLocations!=null&&item.OriginalLocations.Any(x=>x!=null&&!String.IsNullOrEmpty(x.Path)))
            return item.OriginalLocations.Where(x=>x!=null&&!String.IsNullOrEmpty(x.Path));
        return String.IsNullOrEmpty(item.OriginalPath)?Enumerable.Empty<OriginalLocation>():new[]{new OriginalLocation{Path=item.OriginalPath,Status=item.OriginalPathStatus,VolumeOffset=item.SourceVolumeOffset}};
    }
    static string Folder(OriginalLocation loc)
    {
        string path=loc.FileSystem=="APFS"&&loc.Components!=null?String.Join("/",loc.Components.Select(x=>x.Replace("%","%25").Replace("\\","%5C"))):loc.Path.Replace('\\','/');
        int end=path.LastIndexOf('/');string folder=end<=0?"":path.Substring(0,end).TrimEnd('/');
        return (loc.FileSystem=="APFS"?"APFS:"+loc.VolumeId+":"+loc.SnapshotId+":"+loc.CheckpointId:loc.Status=="verified_parent_chain"?"NTFS":"FAT-exFAT")+":"+(loc.VolumeOffset.HasValue?loc.VolumeOffset.Value.ToString():"unknown")+folder;
    }
    sealed class OldNode
    {
        internal readonly string Key,Label;
        internal readonly List<OldNode> Children=new List<OldNode>();
        internal OldNode(string key,string label){Key=key;Label=label;}
    }
    sealed class OldFolder
    {
        internal readonly List<OldNode> Roots=new List<OldNode>();
        internal bool Limited,Unknown;
        internal int Count;
    }
    static OldFolder LegacyFolder(List<RecoveredItem> rows)
    {
        var result=new OldFolder();var nodes=new Dictionary<string,OldNode>(StringComparer.OrdinalIgnoreCase);
        int countNodes=1;
        foreach(var item in rows){foreach(var location in Locations(item)){
            string key=Folder(location);string[] parts=key.Split('/');string at=parts[0];OldNode node;
            if(!nodes.TryGetValue(at,out node)){
                if(countNodes++>=20000){result.Limited=true;break;}
                node=new OldNode(at,(location.FileSystem=="APFS"?"APFS · "+location.VolumeId+(!String.IsNullOrEmpty(location.SnapshotId)?" · снимок "+location.SnapshotId:!String.IsNullOrEmpty(location.CheckpointId)?" · состояние "+location.CheckpointId:" · текущее"):location.Status=="verified_parent_chain"?"NTFS":"FAT/exFAT")+" · "+(location.VolumeOffset.HasValue?"смещение "+location.VolumeOffset.Value:"том неизвестен"));
                result.Roots.Add(node);nodes.Add(at,node);
            }
            foreach(string component in parts.Skip(1).Where(x=>x.Length>0).Take(64)){at+="/"+component;OldNode child;if(!nodes.TryGetValue(at,out child)){
                if(countNodes++>=20000){result.Limited=true;break;}
                child=new OldNode(at,component);node.Children.Add(child);nodes.Add(at,child);
            }node=child;}
            if(result.Limited)break;
        }if(result.Limited)break;}
        result.Unknown=rows.Any(x=>!Locations(x).Any());result.Count=nodes.Count;return result;
    }

    static void CompareChildren(ICatalogFolderSnapshot actual,string parent,List<OldNode> reference)
    {
        int count=0;
        for(int offset=0;;offset+=100)
        {
            var page=actual.ReadChildren(parent,offset,100,CancellationToken.None);
            Check(page.Count<=100&&page.Count==Math.Min(100,Math.Max(0,reference.Count-offset)),"child page bound "+parent);
            foreach(var node in page)
            {
                var old=reference[count++];Check(node.Key==old.Key&&node.Label==old.Label,"exact folder identity/label/order");
                CompareChildren(actual,node.Key,old.Children);
            }
            if(page.Count<100)break;
        }
        Check(count==reference.Count,"complete children for bounded parent");
    }

    static void DescribeParity(ICatalogQueryProvider provider,List<RecoveredItem> rows,int candidates)
    {
        var actual=provider.Describe(CancellationToken.None);var summary=actual.Summary;
        var valid=rows.Where(x=>x!=null).ToArray();
        Check(summary.UniqueFiles==valid.Length&&summary.ReportedCandidates==candidates&&summary.Candidates==Math.Max(0,candidates),"unique/raw-candidate counters");
        Check(summary.CategoryCounts.SequenceEqual(Categories.Select(c=>valid.Count(x=>Category(x.Category)==c))),"all category counts");
        int checkedCount=valid.Count(x=>new[]{"decoded","container_crc","member_crc"}.Contains(x.Quality));
        int attention=valid.Count(x=>new[]{"damaged","partial","read_errors","changed"}.Contains(x.Quality));
        decimal knownBytes=valid.Where(x=>x.Bytes>=0).Sum(x=>(decimal)x.Bytes);
        Check(summary.CheckedFiles==checkedCount&&summary.AttentionFiles==attention&&summary.UnknownFiles==valid.Length-checkedCount-attention,"quality groups from actual evidence only");
        Check(summary.TotalBytes==(long)Math.Min((decimal)Int64.MaxValue,knownBytes)&&summary.SizeClipped==(knownBytes>Int64.MaxValue)&&summary.UnknownSizeFiles==valid.Count(x=>x.Bytes<0),"sum saturation and unknown size");
        Check(actual.Methods.SequenceEqual(valid.Select(x=>x.Method).Where(x=>!String.IsNullOrEmpty(x)).Distinct().OrderBy(x=>x)),"exact method facets incl culture ties");
        Check(actual.Qualities.SequenceEqual(valid.Select(Quality).Where(x=>!String.IsNullOrEmpty(x)).Distinct().OrderBy(x=>x)),"exact quality facets incl fallback");
    }

    static void Parity(int count)
    {
        var rows=Data(count);var provider=new InMemoryCatalogQueryProvider(rows,count+11);
        CultureInfo old=CultureInfo.CurrentCulture;
        try
        {
            foreach(string culture in new[]{"ru-RU","en-US","tr-TR"})
            {
                CultureInfo.CurrentCulture=CultureInfo.GetCultureInfo(culture);
                DescribeParity(provider,rows,count+11);
            }
            var expected=LegacyFolder(rows);var outline=provider.Folders(CancellationToken.None);
            Check(outline.Count==expected.Count&&outline.Limited==expected.Limited&&outline.HasUnknown==expected.Unknown,"exact old node budget/sentinels");
            if(count>=10000)Check(outline.Count==19999&&outline.Limited&&outline.HasUnknown,"20k pre-sentinel budget and unknown after cap");
            CompareChildren(outline,null,expected.Roots);
            // Legacy APFS components have no leading slash: their first
            // escaped component is part of the root key. Keep it unchanged
            // for exact existing folder selection semantics.
            var apfs=outline.ReadChildren(null,0,100,CancellationToken.None).First(x=>x.Key=="APFS:vol-a:snapshot:ck:55a%25");
            Check(apfs.Key.EndsWith("a%25",StringComparison.Ordinal),"APFS escaped percent in root key");
            Check(outline.ReadChildren(apfs.Key,0,100,CancellationToken.None)[0].Label=="b%5Cc","APFS component backslash remains escaped");
            Check(outline.ReadChildren("ntfs:11",0,100,CancellationToken.None).Count==1,"case aliases share original tree root");
            Check(outline.ReadChildren("NTFS:11/Shared",0,100,CancellationToken.None).Count==2,"shared folder has two distinct children");
            Check(outline.ReadChildren("unknown-parent",0,100,CancellationToken.None).Count==0,"absent parent");
            Check(outline.ReadChildren(null,Int32.MaxValue,100,CancellationToken.None).Count==0,"offset past end");
            Throws<ArgumentOutOfRangeException>(()=>outline.ReadChildren(null,-1,100,CancellationToken.None),"negative child offset");
            foreach(int n in new[]{0,-1,101,Int32.MaxValue})Throws<ArgumentOutOfRangeException>(()=>outline.ReadChildren(null,0,n,CancellationToken.None),"strict page size");
            var roots=outline.ReadChildren(null,0,100,CancellationToken.None);int nr=roots.Count;
            ((List<CatalogFolderEntry>)roots).Clear();
            Check(outline.ReadChildren(null,0,100,CancellationToken.None).Count==nr,"detached child list");

            var marks=new HashSet<string>(rows.Where((x,i)=>i%97==0).Select(x=>x.Path),StringComparer.Ordinal){rows[0].Path,"absent"};
            var captured=provider.ResolveSelected(marks,CancellationToken.None);
            Check(captured.SequenceEqual(rows.Where(x=>marks.Contains(x.Path))),"selected metadata in original catalogue order, not UI sort");
            Check(captured.Count(x=>x.Path==rows[0].Path)==2&&!captured.Contains(rows[2]),"exact duplicate identity and case-distinct path");
            marks.Add(rows[2].Path);var updated=provider.ResolveSelected(marks,CancellationToken.None);
            Check(updated.Length==captured.Length+1&&!captured.Contains(rows[2]),"changed marks do not mutate captured references");
            captured[0]=null;
            Check(provider.ResolveSelected(marks,CancellationToken.None)[0]==rows[0],"detached selection array");

            using(var cancel=new CancellationTokenSource())
            {
                cancel.Cancel();
                Throws<OperationCanceledException>(()=>provider.Describe(cancel.Token),"pre-cancel summary");
                Throws<OperationCanceledException>(()=>provider.Folders(cancel.Token),"pre-cancel outline");
                Throws<OperationCanceledException>(()=>outline.ReadChildren(null,0,100,cancel.Token),"pre-cancel children");
                Throws<OperationCanceledException>(()=>provider.ResolveSelected(marks,cancel.Token),"pre-cancel selection lookup");
                Check(outline.Count==expected.Count,"cancel leaves prior outline stable");
            }
        }
        finally {CultureInfo.CurrentCulture=old;}
    }

    static void Fanout()
    {
        var items=new List<RecoveredItem>();
        for(int i=0;i<257;i++)items.Add(new RecoveredItem {Path="r/"+i+".txt",OriginalPath="/folder-"+i+"/a.txt",OriginalPathStatus="verified_parent_chain",SourceVolumeOffset=2});
        var provider=new InMemoryCatalogQueryProvider(items,-1);
        var outline=provider.Folders(CancellationToken.None);
        Check(!outline.Limited&&!outline.HasUnknown&&outline.Count==258,"bounded small outline");
        Check(outline.ReadChildren("NTFS:2",0,100,CancellationToken.None).Count==100,"wide first page");
        Check(outline.ReadChildren("NTFS:2",100,100,CancellationToken.None)[0].Label=="folder-100","wide next page preserves encounter order");
        Check(outline.ReadChildren("NTFS:2",200,100,CancellationToken.None).Count==57,"wide final page");
        Check(outline.ReadChildren("NTFS:2",257,100,CancellationToken.None).Count==0,"wide terminal page");
        DescribeParity(provider,items,-1);
        DescribeParity(new InMemoryCatalogQueryProvider(new List<RecoveredItem>(),0),new List<RecoveredItem>(),0);
        var adapter=RecoveryResultsSnapshot.From(new RecoveryFileIndex{Candidates=-5,Items=new List<RecoveredItem>{null,new RecoveredItem{Bytes=-1}}});
        Check(adapter.Candidates==0&&adapter.UniqueFiles==1&&adapter.UnknownSizeFiles==1,"legacy public summary adapter ignores null row/clamps count");
    }

    static T Field<T>(RecoveryFilesForm form,string name)
    {return (T)typeof(RecoveryFilesForm).GetField(name,BindingFlags.Instance|BindingFlags.NonPublic).GetValue(form);}
    static void CompareControls(TreeNodeCollection parent,List<OldNode> reference,int start)
    {
        for(int i=0;i<reference.Count;i++)
        {
            var expected=reference[i];var node=parent[start+i];
            Check(node.Text==expected.Label&&Convert.ToString(node.Tag)==expected.Key,"actual TreeView order/path/label");
            Check(node.Nodes.Count==expected.Children.Count,"actual tree child count");
            CompareControls(node.Nodes,expected.Children,0);
        }
    }

    static void Ui()
    {
        var rows=Data(37);
        string basePath=Path.GetFullPath(AppDomain.CurrentDomain.BaseDirectory).TrimEnd(Path.DirectorySeparatorChar);
        string root=Directory.CreateDirectory(Path.Combine(basePath,"fixture-"+Guid.NewGuid().ToString("N"))).FullName;
        try
        {
            File.WriteAllText(Path.Combine(root,"files-index.json"),new JavaScriptSerializer().Serialize(new RecoveryFileIndex{Items=rows,Candidates=41}));
            using(var form=new RecoveryFilesForm(root))
            {
                Check(!form.Visible&&!Field<bool>(form,"previewReady"),"unshown UI; no physical reads");
                Check(typeof(RecoveryFilesForm).GetField("index",BindingFlags.Instance|BindingFlags.NonPublic)==null,"no retained full index in Form");
                var overview=Field<RecoveryResultsOverview>(form,"overview").Snapshot;
                Check(overview.UniqueFiles==37&&overview.Candidates==41&&overview.SizeClipped,"actual summary from provider");
                var method=Field<ComboBox>(form,"method");var quality=Field<ComboBox>(form,"quality");
                Check(method.Items.Cast<string>().Skip(1).SequenceEqual(rows.Select(x=>x.Method).Where(x=>!String.IsNullOrEmpty(x)).Distinct().OrderBy(x=>x)),"actual method facet labels");
                Check(quality.Items.Cast<string>().Skip(1).SequenceEqual(rows.Select(Quality).Where(x=>!String.IsNullOrEmpty(x)).Distinct().OrderBy(x=>x)),"actual quality facet labels");
                var tree=Field<TreeView>(form,"folders");var expected=LegacyFolder(rows);
                Check(tree.Nodes.Count==1+expected.Roots.Count+1&&Convert.ToString(tree.Nodes[0].Tag)==""&&Convert.ToString(tree.Nodes[tree.Nodes.Count-1].Tag)=="unknown","actual all and unknown tree sentinels");
                CompareControls(tree.Nodes,expected.Roots,1);
                // Loader validates paths; no data files were created or opened.
                Check(Directory.EnumerateFiles(root).Count()==1,"only the synthetic catalogue written");
            }
        }
        finally{if(Path.GetDirectoryName(Path.GetFullPath(root))==basePath&&Path.GetFileName(root).StartsWith("fixture-",StringComparison.Ordinal))Directory.Delete(root,true);}
    }

    [STAThread] public static int Main(string[] args)
    {
        int count=args.Length>0&&args[0]=="--quick"?10000:100000;
        Fanout();Parity(count);Ui();
        Console.WriteLine("PASS {0} checks; {1:N0} synthetic metadata rows; summary/facets/folder/selected-reference parity and unshown real WinForms.",checks,count);
        return 0;
    }
}
