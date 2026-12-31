using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;

namespace UsbRecovery
{
    internal enum CatalogSortColumn { Name = 1, Category = 2, Bytes = 3, Method = 4, Quality = 5 }

    // One typed query, independent of WinForms controls and arbitrary predicates.
    // The source is fixed for the provider lifetime. Stored metadata is immutable
    // by contract: no consumer may mutate a RecoveredItem or its child lists.
    internal sealed class CatalogQuery
    {
        internal readonly string Term, Category, Method, Quality, FolderKey;
        internal readonly bool OnlySelected, Ascending;
        internal readonly CatalogSortColumn SortColumn;
        internal readonly CultureInfo Culture;

        internal CatalogQuery(string term, string category, string method, string quality,
            string folderKey, bool onlySelected, CatalogSortColumn sortColumn, bool ascending)
        {
            if (!Enum.IsDefined(typeof(CatalogSortColumn), sortColumn)) throw new ArgumentOutOfRangeException("sortColumn");
            Term = (term ?? "").Trim(); Category = category; Method = method; Quality = quality;
            FolderKey = folderKey ?? ""; OnlySelected = onlySelected; SortColumn = sortColumn;
            Ascending = ascending; Culture = CultureInfo.CurrentCulture;
        }
    }

    internal static class CatalogQueryRules
    {
        static readonly string[] Categories = {"Фотографии","Видео","Аудио","Документы","Архивы","Прочее"};

        internal static string[] CategoryLabels(){return (string[])Categories.Clone();}

        internal static string DisplayCategory(string category)
        { return Array.IndexOf(Categories,category)<0?"Прочее":category; }

        internal static string Quality(RecoveredItem item)
        { return String.IsNullOrEmpty(item.QualityLabel)?item.Status:item.QualityLabel; }

        internal static IEnumerable<OriginalLocation> Locations(RecoveredItem item)
        {
            if(item.OriginalLocations!=null&&item.OriginalLocations.Any(x=>x!=null&&!String.IsNullOrEmpty(x.Path)))
                return item.OriginalLocations.Where(x=>x!=null&&!String.IsNullOrEmpty(x.Path));
            return String.IsNullOrEmpty(item.OriginalPath)?Enumerable.Empty<OriginalLocation>():new[]{new OriginalLocation{Path=item.OriginalPath,Status=item.OriginalPathStatus,VolumeOffset=item.SourceVolumeOffset}};
        }

        internal static string FolderKey(OriginalLocation location)
        {
            string path=location.FileSystem=="APFS"&&location.Components!=null?String.Join("/",location.Components.Select(x=>x.Replace("%","%25").Replace("\\","%5C"))):location.Path.Replace('\\','/');
            int end=path.LastIndexOf('/');string directory=end<=0?"":path.Substring(0,end).TrimEnd('/');
            return (location.FileSystem=="APFS"?"APFS:"+location.VolumeId+":"+location.SnapshotId+":"+location.CheckpointId:location.Status=="verified_parent_chain"?"NTFS":"FAT-exFAT")+":"+(location.VolumeOffset.HasValue?location.VolumeOffset.Value.ToString():"unknown")+directory;
        }

        static bool FolderMatches(RecoveredItem item,string folderFilter)
        {
            if(folderFilter=="")return true;
            bool known=false,match=false;
            foreach(var location in Locations(item))
            {
                known=true;
                string key=FolderKey(location);
                if(key==folderFilter||key.StartsWith(folderFilter+"/",StringComparison.OrdinalIgnoreCase))match=true;
            }
            return folderFilter=="unknown"?!known:match;
        }

        // Preserve the previous folder and text semantics, including aliases,
        // legacy original-path fallback and the exact category/quality labels.
        internal static bool Matches(RecoveredItem x,CatalogQuery query,ISet<string> selected)
        {
            string term=query.Term;
            if(!FolderMatches(x,query.FolderKey)
                ||(query.Category!=null&&DisplayCategory(x.Category)!=query.Category)
                ||(query.Method!=null&&x.Method!=query.Method)
                ||(query.Quality!=null&&Quality(x)!=query.Quality)
                ||(query.OnlySelected&&!selected.Contains(x.Path)))return false;
            // Avoid capturing query terms in fresh per-row predicates. The
            // former form closure was shared across all rows of a filter.
            if(x.Name.IndexOf(term,StringComparison.OrdinalIgnoreCase)>=0
                ||x.Path.IndexOf(term,StringComparison.OrdinalIgnoreCase)>=0
                ||x.Sha256.IndexOf(term,StringComparison.OrdinalIgnoreCase)>=0)return true;
            foreach(string path in x.Copies)
                if(path.IndexOf(term,StringComparison.OrdinalIgnoreCase)>=0)return true;
            foreach(var location in Locations(x))
                if(location.Path.IndexOf(term,StringComparison.OrdinalIgnoreCase)>=0)return true;
            return false;
        }
    }
}
