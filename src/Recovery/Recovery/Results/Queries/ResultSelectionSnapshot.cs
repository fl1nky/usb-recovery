using System;
using System.Collections.Generic;
using System.Threading;

namespace UsbRecovery
{
    // Between two RefreshRows calls the grid can only toggle a displayed path.
    // The set of visible paths and the number of hidden selections cannot change.
    internal struct ResultSelectionSnapshot
    {
        readonly int visiblePaths;
        internal readonly int Hidden;

        ResultSelectionSnapshot(int visiblePaths, int hidden)
        {
            this.visiblePaths = visiblePaths;
            Hidden = hidden;
        }

        internal static ResultSelectionSnapshot Capture(IEnumerable<string> filteredPaths, ISet<string> selected, CancellationToken cancel = default(CancellationToken))
        {
            // Paths, not labels or display rows, are the selection keys. Keep the
            // existing ordinal comparison, including for duplicate paths.
            cancel.ThrowIfCancellationRequested();
            var distinct = new HashSet<string>(filteredPaths, StringComparer.Ordinal);
            int hidden = 0;
            foreach (string path in selected)
            {
                cancel.ThrowIfCancellationRequested();
                if (!distinct.Contains(path)) hidden++;
            }
            cancel.ThrowIfCancellationRequested();
            // Do not retain paths, the temporary lookup, or the prior filter.
            return new ResultSelectionSnapshot(distinct.Count, hidden);
        }

        internal bool AllSelected(int selectionCount)
        {
            return visiblePaths != 0 && selectionCount - Hidden == visiblePaths;
        }
    }
}
