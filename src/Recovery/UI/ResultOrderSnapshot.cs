using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;

namespace UsbRecovery
{
    // One sorted view of the catalogue loaded when the window opens.
    // The source is not modified or replaced during the window lifetime.
    // Do not retain earlier sorts or filtered lists here.
    internal sealed class ResultOrderSnapshot
    {
        readonly IList<RecoveredItem> source;
        List<RecoveredItem> ordered;
        int column;
        bool ascending;
        CultureInfo culture;

        internal ResultOrderSnapshot(IList<RecoveredItem> source)
        {
            this.source=source;
        }

        internal static string Quality(RecoveredItem item)
        {
            return String.IsNullOrEmpty(item.QualityLabel)?item.Status:item.QualityLabel;
        }

        static IEnumerable<RecoveredItem> Sort(IEnumerable<RecoveredItem> input,int sortColumn,bool sortAscending)
        {
            Func<RecoveredItem,object> key=x=>sortColumn==3?(object)x.Bytes:sortColumn==2?RecoveryResultsSnapshot.DisplayCategory(x.Category):sortColumn==4?x.Method:sortColumn==5?Quality(x):x.Name;
            return (sortAscending?input.OrderBy(key):input.OrderByDescending(key)).ThenBy(x=>x.Path,StringComparer.OrdinalIgnoreCase);
        }

        internal List<RecoveredItem> Filter(int sortColumn,bool sortAscending,Func<RecoveredItem,bool> matches)
        {
            // The former OrderBy<object> uses culture-sensitive comparison
            // for strings and numeric comparison for Bytes. Keep it unchanged.
            // Check the actual culture object as a conservative invalidation.
            CultureInfo current=CultureInfo.CurrentCulture;
            if(ordered==null||column!=sortColumn||ascending!=sortAscending||!Object.ReferenceEquals(culture,current))
            {
                // A cold sort on a narrow selection should not force sorting
                // the entire archive. Discard the previous sort immediately.
                ordered=null;
                var matching=source.Where(matches).ToList();
                if(matching.Count==0||matching.Count<(source.Count+1)/2)
                    return Sort(matching,sortColumn,sortAscending).ToList();
                var sorted=Sort(source,sortColumn,sortAscending);
                // Keep exactly one reference per item, not unused List capacity.
                var view=new List<RecoveredItem>(source.Count);
                view.AddRange(sorted);
                ordered=view;
                column=sortColumn;ascending=sortAscending;culture=current;
                if(matching.Count==source.Count)return new List<RecoveredItem>(ordered);
            }
            // Stable sorting followed by filtering yields exactly the old
            // Filter -> stable sorting order (including equal keys/path ties).
            // A new list is returned: neither controls nor selection edits can
            // mutate the ordered snapshot. Predicate and results are not cached.
            return ordered.Where(matches).ToList();
        }
    }
}
