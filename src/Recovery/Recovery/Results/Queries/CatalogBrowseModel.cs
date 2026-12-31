using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using System.Threading;

namespace UsbRecovery
{
    // Pure counts, not display colours or controls. ReportedCandidates retains
    // the header's legacy raw counter; the summary clamps it at zero.
    internal sealed class CatalogSummary
    {
        internal readonly int UniqueFiles, ReportedCandidates, Candidates, CheckedFiles, AttentionFiles, UnknownFiles, UnknownSizeFiles;
        internal readonly long TotalBytes;
        internal readonly bool SizeClipped;
        internal readonly ReadOnlyCollection<int> CategoryCounts;

        internal CatalogSummary(int[] counts,int candidates,int total,int checkedCount,int attention,int unknownSize,long size,bool clipped)
        {
            if(counts==null||counts.Length!=CatalogQueryRules.CategoryLabels().Length)throw new ArgumentException("Invalid category counts","counts");
            CategoryCounts=Array.AsReadOnly((int[])counts.Clone());ReportedCandidates=candidates;Candidates=Math.Max(0,candidates);UniqueFiles=total;
            CheckedFiles=checkedCount;AttentionFiles=attention;UnknownFiles=total-checkedCount-attention;UnknownSizeFiles=unknownSize;TotalBytes=size;SizeClipped=clipped;
        }

        internal static CatalogSummary Calculate(IEnumerable<RecoveredItem> items,int candidates,CancellationToken cancel)
        {
            cancel.ThrowIfCancellationRequested();
            string[] names=CatalogQueryRules.CategoryLabels();var counts=new int[names.Length];
            long size=0;bool clipped=false;int total=0,checkedCount=0,attention=0,unknownSize=0;
            foreach(var item in items??Enumerable.Empty<RecoveredItem>())
            {
                cancel.ThrowIfCancellationRequested();
                if(item==null)continue;total++;
                int category=Array.IndexOf(names,item.Category);counts[category<0?names.Length-1:category]++;
                if(item.Bytes<0)unknownSize++;else if(item.Bytes>Int64.MaxValue-size){size=Int64.MaxValue;clipped=true;}else size+=item.Bytes;
                switch(item.Quality)
                {
                    case "decoded":case "container_crc":case "member_crc":checkedCount++;break;
                    case "damaged":case "partial":case "read_errors":case "changed":attention++;break;
                }
            }
            cancel.ThrowIfCancellationRequested();
            return new CatalogSummary(counts,candidates,total,checkedCount,attention,unknownSize,size,clipped);
        }
    }

    internal sealed class CatalogDescription
    {
        internal readonly CatalogSummary Summary;
        internal readonly ReadOnlyCollection<string> Methods,Qualities;

        // Metadata-store providers can supply the aggregate/facets directly.
        // The caller must pass stable, ordinal-distinct, culture-sorted labels;
        // read-only facet collections are owned by this description.
        internal CatalogDescription(CatalogSummary summary,ReadOnlyCollection<string> methods,ReadOnlyCollection<string> qualities)
        {
            if(summary==null||methods==null||qualities==null)throw new ArgumentNullException("description");
            Summary=summary;Methods=methods;Qualities=qualities;
        }

        static IEnumerable<string> Labels(IList<RecoveredItem> items,bool methods,CancellationToken cancel)
        {
            foreach(var item in items)
            {
                cancel.ThrowIfCancellationRequested();
                if(item==null)continue;
                string value=methods?item.Method:CatalogQueryRules.Quality(item);
                if(!String.IsNullOrEmpty(value))yield return value;
            }
        }

        internal static CatalogDescription Calculate(IList<RecoveredItem> items,int candidates,CancellationToken cancel)
        {
            var summary=CatalogSummary.Calculate(items,candidates,cancel);
            // Exactly the previous stable Distinct -> OrderBy, with only one
            // facet's temporary hash set and sort buffer active at a time.
            var methods=Labels(items,true,cancel).Distinct(StringComparer.Ordinal).OrderBy(x=>x).ToList().AsReadOnly();
            cancel.ThrowIfCancellationRequested();
            var qualities=Labels(items,false,cancel).Distinct(StringComparer.Ordinal).OrderBy(x=>x).ToList().AsReadOnly();
            cancel.ThrowIfCancellationRequested();
            return new CatalogDescription(summary,methods,qualities);
        }
    }

    internal sealed class CatalogFolderEntry
    {
        internal readonly string Key,Label;
        internal CatalogFolderEntry(string key,string label){Key=key;Label=label;}
    }

    internal interface ICatalogFolderSnapshot
    {
        // Count excludes UI sentinels. Root is represented by parentKey=null.
        // Missing parents or offsets beyond the last child yield an empty page.
        int Count {get;}
        bool Limited {get;}
        bool HasUnknown {get;}
        IReadOnlyList<CatalogFolderEntry> ReadChildren(string parentKey,int offset,int limit,CancellationToken cancel);
    }

    // Only the original UI's bounded outline, not the full folder index.
    // 19,999 ordinary nodes plus the All sentinel = the former 20k budget;
    // unknown/limited sentinels can be added afterwards by the UI.
    internal sealed class CatalogFolderOutline : ICatalogFolderSnapshot
    {
        internal const int MaximumNodes=19999, MaximumDepth=64;
        static readonly CatalogFolderEntry[] Empty=new CatalogFolderEntry[0];
        readonly Dictionary<string,List<CatalogFolderEntry>> children=new Dictionary<string,List<CatalogFolderEntry>>(StringComparer.OrdinalIgnoreCase);
        public int Count {get;private set;}
        public bool Limited {get;private set;}
        public bool HasUnknown {get;private set;}
        CatalogFolderOutline(){}

        public IReadOnlyList<CatalogFolderEntry> ReadChildren(string parentKey,int offset,int limit,CancellationToken cancel)
        {
            if(offset<0)throw new ArgumentOutOfRangeException("offset");
            if(limit<1||limit>100)throw new ArgumentOutOfRangeException("limit");
            cancel.ThrowIfCancellationRequested();
            List<CatalogFolderEntry> rows;
            IReadOnlyList<CatalogFolderEntry> result=children.TryGetValue(parentKey??"",out rows)&&offset<rows.Count?rows.GetRange(offset,Math.Min(limit,rows.Count-offset)):(IReadOnlyList<CatalogFolderEntry>)Empty;
            cancel.ThrowIfCancellationRequested();return result;
        }

        CatalogFolderEntry Add(Dictionary<string,CatalogFolderEntry> known,string parentKey,string key,string text)
        {
            CatalogFolderEntry entry;
            if(known.TryGetValue(key,out entry))return entry;
            if(Count>=MaximumNodes){Limited=true;return null;}
            entry=new CatalogFolderEntry(key,text);known.Add(key,entry);
            List<CatalogFolderEntry> list;
            if(!children.TryGetValue(parentKey,out list)){list=new List<CatalogFolderEntry>();children.Add(parentKey,list);}
            list.Add(entry);Count++;return entry;
        }

        static string RootLabel(OriginalLocation loc)
        {
            return (loc.FileSystem=="APFS"?"APFS · "+loc.VolumeId+(!String.IsNullOrEmpty(loc.SnapshotId)?" · снимок "+loc.SnapshotId:!String.IsNullOrEmpty(loc.CheckpointId)?" · состояние "+loc.CheckpointId:" · текущее"):loc.Status=="verified_parent_chain"?"NTFS":"FAT/exFAT")+" · "+(loc.VolumeOffset.HasValue?"смещение "+loc.VolumeOffset.Value:"том неизвестен");
        }

        internal static ICatalogFolderSnapshot Calculate(IList<RecoveredItem> items,CancellationToken cancel)
        {
            cancel.ThrowIfCancellationRequested();var outline=new CatalogFolderOutline();
            var known=new Dictionary<string,CatalogFolderEntry>(StringComparer.OrdinalIgnoreCase);
            foreach(var item in items)
            {
                cancel.ThrowIfCancellationRequested();
                foreach(var loc in CatalogQueryRules.Locations(item))
                {
                    cancel.ThrowIfCancellationRequested();
                    string[] parts=CatalogQueryRules.FolderKey(loc).Split('/');string at=parts[0];
                    CatalogFolderEntry node;
                    if(!known.TryGetValue(at,out node))node=outline.Add(known,"",at,RootLabel(loc));
                    if(node==null)break;
                    foreach(string part in parts.Skip(1).Where(x=>x.Length>0).Take(MaximumDepth))
                    {
                        cancel.ThrowIfCancellationRequested();
                        at+="/"+part;node=outline.Add(known,node.Key,at,part);
                        if(node==null)break;
                    }
                    if(outline.Limited)break;
                }
                if(outline.Limited)break;
            }
            // Even after the outline reaches its node budget, preserve the
            // original independent missing-folder indicator over all rows.
            foreach(var item in items)
            {
                cancel.ThrowIfCancellationRequested();
                if(!CatalogQueryRules.Locations(item).Any()){outline.HasUnknown=true;break;}
            }
            cancel.ThrowIfCancellationRequested();return outline;
        }
    }
}
