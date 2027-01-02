using System;
using System.IO;
using UsbRecovery;

// Synthetic byte accounting only. No disk-filling, sparse files, mock volume or
// actual project/device data. This does not measure allocated clusters or RSS.
internal static class CatalogSegmentStagingBudgetTests
{
    const long MiB = 1048576L, Limit = 1280L * MiB;
    static int checks, failures;

    static void Check(bool value, string name)
    {
        ++checks;
        if (value) return;
        if (failures < 15) Console.Error.WriteLine("FAIL: " + name);
        ++failures;
    }

    static bool Admitted(long used, long free, int count, long bytes)
    {
        try { CatalogSegmentStaging.RequireHeadroom(used, free, count, bytes); return true; }
        catch (InvalidDataException) { return false; }
    }

    static bool HasQuote(int count, long bytes)
    {
        try { CatalogSegmentStaging.RequiredGrowth(count, bytes); return true; }
        catch (InvalidDataException) { return false; }
    }

    // Simulate file lifetime, deliberately not the production reserve formula.
    // The existing 236-byte head/other old objects are already in the baseline.
    static long EventPeak(int count, long bytes)
    {
        long live = 0, peak = 0;
        Action<long> change = delegate(long delta) { live += delta; if (live > peak) peak = live; };
        change(160); change(bytes);                    // fresh RowStore header and payload
        for (int i = 0; i < count; ++i) change(48);   // scratch .partial side-index
        for (int i = 0; i < count; ++i) change(48);   // append index to completed RowStore
        change(-48L * count);                         // remove side-index before immutable move
        change(236);                                  // new manifest: flush then same-volume rename
        change(236);                                  // new head while predecessor is still live
        return peak;
    }

    static bool EntriesAllowed(int existing, bool genesis)
    {
        try { CatalogSegmentStaging.RequireEntryHeadroom(existing, genesis); return true; }
        catch (InvalidDataException) { return false; }
    }

    static void CheckEntries()
    {
        const int cap = 2 * 8192 + 16 + 4;  // 2 immutable names per possible segment, bounded spill and control names
        Check(CatalogSegmentStaging.MaximumStageEntries == cap, "namespace cap");
        for (int kind = 0; kind < 2; ++kind)
        {
            bool genesis = kind == 0;
            int extra = 1 + 1 + 1 + (genesis ? 1 : 0); // crash can leave work directory, store, manifest, first head
            int[] cases = { Int32.MinValue, -1, 0, 1, cap - 6, cap - 5, cap - 4, cap - 3, cap - 2,
                cap - 1, cap, cap + 1, Int32.MaxValue };
            foreach (int existing in cases)
                Check(EntriesAllowed(existing, genesis) == (existing >= 0 && (long)existing + extra <= cap),
                    "namespace boundary at " + existing + " entries, genesis=" + genesis);
        }
    }

    static bool FitsCopy(long existing, long free, CatalogSegmentManifest manifest)
    {
        try { CatalogSegmentStaging.RequireCompactionHeadroom(existing, free, manifest); return true; }
        catch (InvalidDataException) { return false; }
    }

    static void CheckFinalCopy()
    {
        // Geometrically valid signed-size fields, no actual payloads. Reach 100k rows
        // and exactly a 512 MiB compacted store in 391 distinct manifests.
        const int rows = 100000;
        const long totalPayload = 512 * MiB - 160L - 48L * rows;
        string digest = new String('1', 64);
        CatalogSegmentManifest previous = null;
        long cumulativePayload = 0;
        int sequence = 0;
        for (int first = 0; first < rows; ++sequence)
        {
            int count = Math.Min(256, rows - first), next = first + count;
            long payload = totalPayload * next / rows - totalPayload * first / rows;
            long file = 160L + payload + 48L * count;
            var manifest = CatalogSegmentManifest.Create(digest, sequence, first, count, 3L * first,
                3L * next - 1, payload, file, digest, digest, digest, previous);
            // After commit, the old named head is replaced, not retained as a second permanent copy.
            long peak = file + 236L;                     // new segment and manifest
            if (previous == null) peak += 236L;          // otherwise predecessor head already in existing
            cumulativePayload += payload;
            peak += 160L + cumulativePayload;            // final store header and all typed rows
            peak += 48L * next;                           // independent temporary index
            peak += 48L * next;                           // copied final index while temp is live
            string which = "compaction segment " + sequence;
            Check(FitsCopy(Limit - peak, peak, manifest), which + " exact");
            Check(!FitsCopy(Limit - peak + 1, peak, manifest), which + " workspace one short");
            Check(!FitsCopy(Limit - peak, peak - 1, manifest), which + " volume one short");
            Check(!FitsCopy(-1, Int64.MaxValue, manifest), which + " negative usage");
            Check(!FitsCopy(Int64.MaxValue, Int64.MaxValue, manifest), which + " overflow usage");
            first = next;
            previous = manifest;
        }
        Check(sequence == 391 && 160L + cumulativePayload + 48L * rows == 512L * MiB, "largest final store reached");
    }

    static int Main()
    {
        for (int count = 1; count <= 256; ++count)
        {
            long high = Math.Min(count * MiB, 4L * MiB);
            long[] sizes = { count, count + 1, 2000L + count, Math.Min(high, 65536), Math.Min(high, MiB),
                (high + count) / 2, high - 1, high };
            foreach (long bytes in sizes)
            {
                if (bytes < count || bytes > high) continue;
                long peak = EventPeak(count, bytes);
                string which = count + " rows / " + bytes + " bytes";
                Check(CatalogSegmentStaging.RequiredGrowth(count, bytes) == peak, "live-file peak: " + which);
                Check(Admitted(0, peak, count, bytes), "free space exactly equals staged peak: " + which);
                Check(Admitted(Limit - peak, peak, count, bytes), "both limits exactly meet: " + which);
                Check(!Admitted(Limit - peak + 1, peak, count, bytes), "workspace over by one byte: " + which);
                Check(!Admitted(Limit - peak, peak - 1, count, bytes), "one byte missing on volume: " + which);
                Check(Admitted(0, Int64.MaxValue, count, bytes), "large positive free space: " + which);
            }
        }

        int[] counts = { 0, -1, 257, Int32.MaxValue, Int32.MinValue, 1, 1, 1, 4, 256, 256, 256 };
        long[] bad = { 1, 1, 257, Int32.MaxValue, 1, 0, -1, MiB + 1, 4 * MiB + 1, 255, 4 * MiB + 1, Int64.MaxValue };
        for (int i = 0; i < counts.Length; ++i)
        {
            string which = counts[i] + " rows / " + bad[i] + " bytes";
            Check(!HasQuote(counts[i], bad[i]), "invalid geometry has no quote: " + which);
            Check(!Admitted(0, Int64.MaxValue, counts[i], bad[i]), "invalid geometry is never admitted: " + which);
        }
        Check(!Admitted(-1, Int64.MaxValue, 1, 1), "negative prior usage");
        Check(!Admitted(Int64.MinValue, Int64.MaxValue, 1, 1), "minimum prior usage");
        Check(!Admitted(Int64.MaxValue, Int64.MaxValue, 1, 1), "prior usage cannot wrap");
        Check(!Admitted(Limit, Int64.MaxValue, 1, 1), "full workspace");
        Check(!Admitted(0, Int64.MinValue, 1, 1), "negative free space");
        CheckEntries(); CheckFinalCopy();
        Console.WriteLine("CatalogSegmentStagingBudgetTests: " + checks + " checks, " + failures +
            " failures (logical bytes only; no disk filling).");
        return failures == 0 ? 0 : 1;
    }
}
