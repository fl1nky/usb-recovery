// SPDX-License-Identifier: AGPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace UsbRecovery
{
    // The DLL only sees an in-memory window. It does not open a file, drive, or
    // output path. By default nothing is loaded; the normal scanner is portable.
    internal sealed class NativeSignatureScanV1
    {
        private const int PageSize = 256;
        private const string Switch = "USB_RECOVERY_NATIVE_SCAN";
        private static readonly Lazy<NativeApi> Api = new Lazy<NativeApi>(Load);
        private readonly NativeApi api;
        private readonly byte[] patterns;
        private readonly uint[] starts;
        private readonly Match[] page = new Match[PageSize];

        [StructLayout(LayoutKind.Sequential)]
        private struct Match { internal ulong Offset; internal uint Id, Reserved; }

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate uint VersionProc();

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate int ScanProc(IntPtr data, uint length, ulong fileBase, uint stop,
            [In] byte[] patterns, uint patternsLength, [In] uint[] starts, uint count,
            ref uint pos, ref uint patternCursor, [Out] Match[] output, uint capacity, out uint written);

        private sealed class Library : SafeHandleZeroOrMinusOneIsInvalid
        {
            private Library() : base(true) { }
            protected override bool ReleaseHandle() { return FreeLibrary(handle); }
        }

        // Intentionally retained once per process; failed loads are disposed immediately.
        private sealed class NativeApi
        {
            internal readonly Library Module;
            internal readonly ScanProc Scan;
            internal NativeApi(Library module, ScanProc scan) { Module = module; Scan = scan; }
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern Library LoadLibraryExW(string filename, IntPtr file, uint flags);
        [DllImport("kernel32.dll", CharSet = CharSet.Ansi, ExactSpelling = true)]
        private static extern IntPtr GetProcAddress(Library library, string name);
        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern bool FreeLibrary(IntPtr library);

        private static NativeApi Load()
        {
            if (Environment.OSVersion.Platform != PlatformID.Win32NT || IntPtr.Size != 8) return null;
            // Do not search PATH, CWD, or an input/recovery directory. Resolve dependencies
            // against System32 only; this experimental component has no private dependencies.
            string path = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "usb-recovery-scan.dll");
            if (!File.Exists(path)) return null;
            Library module = null;
            try
            {
                module = LoadLibraryExW(path, IntPtr.Zero, 0x800 /* LOAD_LIBRARY_SEARCH_SYSTEM32 */);
                if (module == null || module.IsInvalid) return null;
                IntPtr version = GetProcAddress(module, "ur_scan_abi_version");
                IntPtr scan = GetProcAddress(module, "ur_scan_v1");
                if (version == IntPtr.Zero || scan == IntPtr.Zero ||
                    ((VersionProc)Marshal.GetDelegateForFunctionPointer(version, typeof(VersionProc)))() != 1 ||
                    Marshal.SizeOf(typeof(Match)) != 16) return null;
                var result = new NativeApi(module, (ScanProc)Marshal.GetDelegateForFunctionPointer(scan, typeof(ScanProc)));
                module = null; // ownership transferred to the shared API
                return result;
            }
            catch (DllNotFoundException) { return null; }
            catch (EntryPointNotFoundException) { return null; }
            catch (BadImageFormatException) { return null; }
            finally { if (module != null) module.Dispose(); }
        }

        internal static NativeSignatureScanV1 TryCreate(List<TargetSignature> signatures)
        {
            if (signatures.Count == 0 || signatures.Count > 64 ||
                Environment.GetEnvironmentVariable(Switch) != "1") return null;
            int total = 0;
            for (int i = 0; i < signatures.Count; i++)
            {
                int n = signatures[i].Length;
                if (n < 1 || n > 4096) return null;
                total += n;
            }
            NativeApi api = Api.Value;
            return api == null ? null : new NativeSignatureScanV1(api, signatures, total);
        }

        private NativeSignatureScanV1(NativeApi api, List<TargetSignature> signatures, int total)
        {
            this.api = api;
            patterns = new byte[total];
            starts = new uint[signatures.Count + 1];
            int pos = 0;
            for (int i = 0; i < signatures.Count; i++)
            {
                starts[i] = (uint)pos;
                byte[] pattern = signatures[i].Pattern;
                Buffer.BlockCopy(pattern, 0, patterns, pos, pattern.Length);
                pos += pattern.Length;
            }
            starts[signatures.Count] = (uint)pos;
        }

        // The caller rolls back only this window on a rejected ABI response, so a
        // managed retry cannot duplicate matches from previous native pages.
        internal bool TryScan(byte[] data, int offset, int available, int stop, long fileBase,
            List<TargetSignature> signatures, List<SignatureMatch> results, int limit, CancellationToken token)
        {
            if (fileBase < 0 || fileBase > Int64.MaxValue - (available - 1L)) return false;
            uint pos = 0, cursor = 0, count = (uint)(starts.Length - 1);
            GCHandle pin = GCHandle.Alloc(data, GCHandleType.Pinned);
            try
            {
                IntPtr input = IntPtr.Add(pin.AddrOfPinnedObject(), offset);
                int lastPos = -1;
                uint lastId = 0;
                while (results.Count < limit && !token.IsCancellationRequested)
                {
                    uint capacity = (uint)Math.Min(PageSize, limit - results.Count);
                    uint written, oldPos = pos, oldCursor = cursor;
                    int status = api.Scan(input, (uint)available, (ulong)fileBase, (uint)stop,
                        patterns, (uint)patterns.Length, starts, count, ref pos, ref cursor, page, capacity, out written);
                    if (written > capacity || pos > (uint)stop || cursor >= count ||
                        (pos == (uint)stop && cursor != 0) ||
                        (status != 0 && status != 1) ||
                        (status == 0 && (pos != (uint)stop || cursor != 0)) ||
                        (status == 1 && (written == 0 || pos < oldPos || (pos == oldPos && cursor <= oldCursor))))
                        return false;
                    for (int i = 0; i < (int)written; i++)
                    {
                        Match m = page[i];
                        if (m.Id >= count || m.Reserved != 0 || m.Offset < (ulong)fileBase) return false;
                        ulong local = m.Offset - (ulong)fileBase;
                        if (local >= (uint)stop) return false;
                        int at = (int)local;
                        if ((uint)at < oldPos || ((uint)at == oldPos && m.Id < oldCursor) ||
                            at < lastPos || (at == lastPos && m.Id <= lastId)) return false;
                        TargetSignature sig = signatures[(int)m.Id];
                        if (sig.Length > available - at) return false;
                        results.Add(new SignatureMatch((long)m.Offset, sig.Name, sig.Pattern));
                        lastPos = at;
                        lastId = m.Id;
                    }
                    if (status == 0) break;
                }
                return true;
            }
            finally { pin.Free(); }
        }
    }
}
