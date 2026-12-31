using System;
using System.Collections.Generic;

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

        internal static ResultSelectionSnapshot Capture(IEnumerable<string> filteredPaths, HashSet<string> selected)
        {
            // Paths, not labels or display rows, are the selection keys. Keep the
            // existing ordinal comparison, including for duplicate paths.
            var distinct = new HashSet<string>(filteredPaths, StringComparer.Ordinal);
            int hidden = 0;
            foreach (string path in selected)
                if (!distinct.Contains(path)) hidden++;
            // Do not retain paths, the temporary lookup, or the prior filter.
            return new ResultSelectionSnapshot(distinct.Count, hidden);
        }

        internal bool AllSelected(int selectionCount)
        {
            return visiblePaths != 0 && selectionCount - Hidden == visiblePaths;
        }
    }
}
