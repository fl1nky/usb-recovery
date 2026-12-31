using System;
using System.Collections.Generic;
using System.Threading;

namespace UsbRecovery
{
    // Selected keys follow the catalogue's ordinal path identity. Pass an
    // ordinal set and do not mutate it during a query/measurement.
    internal interface ICatalogQueryProvider
    {
        ICatalogQuerySnapshot Query(CatalogQuery query,ISet<string> selectedPaths,CancellationToken cancel);
        CatalogDescription Describe(CancellationToken cancel);
        ICatalogFolderSnapshot Folders(CancellationToken cancel);
        RecoveredItem[] ResolveSelected(ISet<string> selectedPaths,CancellationToken cancel);
    }

    // One stable set of ordered metadata rows. Changing the UI selection does
    // not mutate a previous query; the next query sees the updated selection.
    // ReadPage is bounded and returns a detached page, not the underlying index.
    internal interface ICatalogQuerySnapshot : IDisposable
    {
        int Count { get; }
        IReadOnlyList<RecoveredItem> ReadPage(int offset,int limit,CancellationToken cancel);
        IEnumerable<string> Paths(CancellationToken cancel);
        ResultSelectionSnapshot MeasureSelection(ISet<string> selectedPaths,CancellationToken cancel);
    }

    // Adapter for the existing validated JSON index. This module owns only
    // references to immutable metadata and one sorted-source cache, not files,
    // paths to the storage medium, new database formats or verifier/export IO.
    // The UI executes calls sequentially; this provider is not thread-safe.
    internal sealed class InMemoryCatalogQueryProvider : ICatalogQueryProvider
    {
        readonly ResultOrderSnapshot order;
        readonly IList<RecoveredItem> items;
        readonly int candidates;
        internal InMemoryCatalogQueryProvider(IList<RecoveredItem> items,int candidates=0)
        {
            if(items==null)throw new ArgumentNullException("items");
            this.items=items;this.candidates=candidates;order=new ResultOrderSnapshot(items);
        }

        public CatalogDescription Describe(CancellationToken cancel)
        {return CatalogDescription.Calculate(items,candidates,cancel);}

        public ICatalogFolderSnapshot Folders(CancellationToken cancel)
        {return CatalogFolderOutline.Calculate(items,cancel);}

        // The metadata references are the originals in catalogue order, not
        // fresh paths derived from a display label. Duplicate keys preserve
        // their original rows. Export still verifies paths, bytes and SHA-256.
        public RecoveredItem[] ResolveSelected(ISet<string> selectedPaths,CancellationToken cancel)
        {
            if(selectedPaths==null)throw new ArgumentNullException("selectedPaths");
            cancel.ThrowIfCancellationRequested();
            var result=new List<RecoveredItem>();
            foreach(var item in items)
            {
                cancel.ThrowIfCancellationRequested();
                if(selectedPaths.Contains(item.Path))result.Add(item);
            }
            cancel.ThrowIfCancellationRequested();return result.ToArray();
        }

        public ICatalogQuerySnapshot Query(CatalogQuery query,ISet<string> selectedPaths,CancellationToken cancel)
        {
            if(query==null)throw new ArgumentNullException("query");
            if(selectedPaths==null)throw new ArgumentNullException("selectedPaths");
            cancel.ThrowIfCancellationRequested();
            // The folder key and culture-sensitive string sort must use the
            // captured query culture. Restore the caller's context on all paths.
            var original=System.Globalization.CultureInfo.CurrentCulture;
            bool changeCulture=!Object.ReferenceEquals(original,query.Culture);
            try
            {
                if(changeCulture)System.Globalization.CultureInfo.CurrentCulture=query.Culture;
                // Cancellation is checked during filtering and on publication,
                // not in every comparison of the bounded legacy LINQ sort.
                var rows=order.Filter((int)query.SortColumn,query.Ascending,x=>
                {
                    cancel.ThrowIfCancellationRequested();
                    return CatalogQueryRules.Matches(x,query,selectedPaths);
                });
                cancel.ThrowIfCancellationRequested();
                return new Snapshot(rows);
            }
            finally { if(changeCulture)System.Globalization.CultureInfo.CurrentCulture=original; }
        }

        sealed class Snapshot : ICatalogQuerySnapshot
        {
            List<RecoveredItem> rows;
            internal Snapshot(List<RecoveredItem> rows){this.rows=rows;}
            List<RecoveredItem> Rows
            {
                get { if(rows==null)throw new ObjectDisposedException("CatalogQuerySnapshot");return rows; }
            }
            public int Count { get { return Rows.Count; } }

            public IReadOnlyList<RecoveredItem> ReadPage(int offset,int limit,CancellationToken cancel)
            {
                if(offset<0)throw new ArgumentOutOfRangeException("offset");
                if(limit<1||limit>100)throw new ArgumentOutOfRangeException("limit");
                cancel.ThrowIfCancellationRequested();
                var current=Rows;
                var page=offset>=current.Count?new List<RecoveredItem>():current.GetRange(offset,Math.Min(limit,current.Count-offset));
                cancel.ThrowIfCancellationRequested();
                return page;
            }

            public IEnumerable<string> Paths(CancellationToken cancel)
            {
                // Yield original path keys, not display names. Keep duplicate
                // rows: selection sets perform ordinal key deduplication.
                cancel.ThrowIfCancellationRequested();
                int count=Rows.Count;
                for(int at=0;at<count;at++)
                {
                    cancel.ThrowIfCancellationRequested();
                    yield return Rows[at].Path;
                }
                cancel.ThrowIfCancellationRequested();
            }

            public ResultSelectionSnapshot MeasureSelection(ISet<string> selectedPaths,CancellationToken cancel)
            {
                if(selectedPaths==null)throw new ArgumentNullException("selectedPaths");
                cancel.ThrowIfCancellationRequested();
                var selection=ResultSelectionSnapshot.Capture(Paths(cancel),selectedPaths,cancel);
                cancel.ThrowIfCancellationRequested();
                return selection;
            }

            public void Dispose(){rows=null;}
        }
    }
}
