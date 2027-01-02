using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace UsbRecovery
{
    // Experimental local-NTFS phase-A *staging* only. The head is a provisional
    // checkpoint; it is not an EOF seal, parser cursor, recovery proof or UI input.
    // The calling importer owns typed-row interpretation. Never take paths from rows.
    internal sealed class CatalogSegmentStaging : IDisposable
    {
        const int BufferSize = 64 * 1024;
        const long WorkspaceLimit = 1342177280L;
        const int MaxOrphanDirs = 16;
        internal const int MaximumStageEntries = 2 * CatalogSegmentManifest.MaximumSegments + MaxOrphanDirs + 4;
        const uint GenericRead = 0x80000000, GenericWrite = 0x40000000, DeleteAccess = 0x10000;
        const uint ReadAttributes = 0x80, OpenReparse = 0x00200000, BackupSemantics = 0x02000000;
        const uint OpenExisting = 3, OpenAlways = 4, CreateNew = 1;
        const uint AttrDirectory = 0x10, AttrReparse = 0x400, AttrDevice = 0x40;
        const uint ShareRead = 1, ShareWrite = 2;
        const int NotFound = 2, Exists = 183, FileExistsError = 80;
        const string Head = "head.v1", Lock = "writer.lock";
        readonly List<SafeFileHandle> pins = new List<SafeFileHandle>(12);
        FileStream input, writerLock;
        string root, sourcePath;
        CatalogImportBinding binding;
        FileInfoNative inputStamp;
        long used;
        int orphanDirs, topEntries, state;
        bool poisoned;
        // Diagnostic hooks are for synthetic fault tests only. If any exception
        // escapes after the pointer rename, this key carries the committed head.
        internal const string CommittedReceiptKey = "CatalogSegmentStaging.CommittedManifestSha256";

        [StructLayout(LayoutKind.Sequential)]
        struct NativeTime { public uint Low, High; }
        [StructLayout(LayoutKind.Sequential)]
        struct FileInfoNative
        {
            public uint Attributes; public NativeTime Creation, Access, Write;
            public uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct NativeSecurity { public int Length; public IntPtr Descriptor; public int Inherit; }
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr sa, uint disp, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GetFileInformationByHandle(SafeFileHandle h, out FileInfoNative info);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern uint GetFileType(SafeFileHandle h);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern uint GetFinalPathNameByHandleW(SafeFileHandle h, StringBuilder name, uint size, uint flags);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool CreateDirectoryW(string path, ref NativeSecurity sa);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool SetFileInformationByHandle(SafeFileHandle h, int kind, IntPtr data, uint length);

        static IOException Error(string op, int code)
        { return new IOException(op + " (Win32 " + code + ").", new Win32Exception(code)); }
        static void Check(bool good, string why) { if (!good) throw new InvalidDataException(why); }
        static bool Eq(string a, string b) { return String.Equals(a, b, StringComparison.OrdinalIgnoreCase); }
        static bool Equal(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            for (int i = 0; i < a.Length; ++i) if (a[i] != b[i]) return false;
            return true;
        }
        static string CheckedPath(string value)
        {
            if (Environment.OSVersion.Platform != PlatformID.Win32NT) throw new PlatformNotSupportedException("Local Windows NTFS staging only.");
            if (String.IsNullOrEmpty(value) || value.Length < 4 || value.Length > 32767 || !(Char.IsLetter(value[0]) && value[1] == ':' && value[2] == '\\') ||
                value.IndexOf(':', 2) >= 0 || value.IndexOf('/') >= 0 || value.IndexOf('\0') >= 0)
                throw new IOException("Expected an absolute local path; no streams, UNC or devices.");
            int levels = 1;
            for(int i=3;i<value.Length;i++) if(value[i]=='\\' && ++levels>128) throw new IOException("Too many local path components.");
            foreach (string part in value.Substring(3).Split('\\'))
            {
                if (part.Length == 0 || part == "." || part == ".." || part.EndsWith(".") || part.EndsWith(" ") ||
                    part.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
                    throw new IOException("Ambiguous path component.");
                string stem = part.Split('.')[0].ToUpperInvariant();
                if (stem == "CON" || stem == "PRN" || stem == "NUL" || stem == "AUX" || stem == "CONIN$" || stem == "CONOUT$" ||
                    ((stem.StartsWith("COM") || stem.StartsWith("LPT")) && stem.Length == 4 &&
                    ("0123456789\u00b9\u00b2\u00b3".IndexOf(stem[3]) >= 0)))
                    throw new IOException("Device component not permitted.");
            }
            string full = Path.GetFullPath(value);
            if (!Eq(value, full)) throw new IOException("Noncanonical local path.");
            var drive = new DriveInfo(Path.GetPathRoot(full));
            if (drive.DriveType != DriveType.Fixed || !Eq(drive.DriveFormat, "NTFS"))
                throw new IOException("Staging requires a local fixed NTFS volume.");
            return full;
        }

        static FileInfoNative Info(SafeFileHandle handle)
        {
            FileInfoNative info;
            if (!GetFileInformationByHandle(handle, out info)) throw Error("Read handle identity", Marshal.GetLastWin32Error());
            return info;
        }
        static SafeFileHandle OpenHandle(string p, uint access, uint share, uint disposition, bool directory, bool optional)
        {
            SafeFileHandle h = CreateFileW(p, access, share, IntPtr.Zero, disposition, OpenReparse | (directory ? BackupSemantics : 0), IntPtr.Zero);
            if (h.IsInvalid)
            {
                int code = Marshal.GetLastWin32Error(); h.Dispose();
                if (optional && code == NotFound) return null;
                throw Error("Open checked staging path", code);
            }
            try
            {
                Check(GetFileType(h) == 1, "Not a disk file.");
                FileInfoNative info = Info(h);
                Check((info.Attributes & (AttrReparse | AttrDevice)) == 0 &&
                    ((info.Attributes & AttrDirectory) != 0) == directory && (directory || info.Links == 1),
                    "Expected a direct directory or a single-link regular file.");
                var final = new StringBuilder(512);
                uint n = GetFinalPathNameByHandleW(h, final, (uint)final.Capacity, 0);
                if (n == 0) throw Error("Resolve staging handle", Marshal.GetLastWin32Error());
                if (n >= final.Capacity)
                {
                    if (n > 32767) throw new IOException("Staging path too long.");
                    final = new StringBuilder((int)n + 1);
                    n = GetFinalPathNameByHandleW(h, final, (uint)final.Capacity, 0);
                    if (n == 0 || n >= final.Capacity) throw new IOException("Cannot resolve staging handle.");
                }
                string resolved = final.ToString();
                if (resolved.StartsWith(@"\\?\", StringComparison.Ordinal)) resolved = resolved.Substring(4);
                Check(Eq(resolved.TrimEnd('\\'), p.TrimEnd('\\')), "Handle resolves outside expected name.");
                return h;
            }
            catch { h.Dispose(); throw; }
        }
        static FileStream OpenFile(string p, uint access, uint share, uint disposition, FileAccess mode, bool optional, bool stagePrivate = true)
        {
            SafeFileHandle h = OpenHandle(p, access, share, disposition, false, optional);
            if (h == null) return null;
            FileStream stream=null;
            try
            {
                stream=new FileStream(h,mode,BufferSize,false);
                if(stagePrivate) VerifyAcl(stream.GetAccessControl(), false);
                return stream;
            }
            catch { if(stream!=null) stream.Dispose(); else h.Dispose(); throw; }
        }
        static FileStream Read(string p, bool optional)
        { return OpenFile(p, GenericRead, ShareRead, OpenExisting, FileAccess.Read, optional); }
        static void PinPath(string directory, List<SafeFileHandle> list)
        {
            string d = Path.GetPathRoot(directory);
            list.Add(OpenHandle(d, ReadAttributes | 1 /* FILE_LIST_DIRECTORY: enforces share access */, ShareRead | ShareWrite, OpenExisting, true, false));
            foreach (string part in directory.Substring(d.Length).Split(new[]{'\\'}, StringSplitOptions.RemoveEmptyEntries))
            {
                d = Path.Combine(d, part);
                list.Add(OpenHandle(d, ReadAttributes | 1 /* FILE_LIST_DIRECTORY: enforces share access */, ShareRead | ShareWrite, OpenExisting, true, false));
            }
        }
        static void Unpin(List<SafeFileHandle> pins)
        { for (int i = pins.Count - 1; i >= 0; --i) pins[i].Dispose(); pins.Clear(); }

        static bool TrustedSid(string sid, string owner)
        { return sid == owner || sid == "S-1-5-18" || sid == "S-1-5-32-544"; }
        static void PrivateAcl(string p)
        {
            VerifyAcl(Directory.GetAccessControl(p,AccessControlSections.Owner | AccessControlSections.Access),true);
        }
        // Accept simple owner/administrator/system permissions only. Inherited
        // ACLs on stage files are normal; stage directories must instead carry
        // their own protected policy with an inheritable grant to this user.
        static void VerifyAcl(FileSystemSecurity acl, bool directory)
        {
            var descriptor=new RawSecurityDescriptor(acl.GetSecurityDescriptorBinaryForm(),0);
            Check((descriptor.ControlFlags & ControlFlags.DiscretionaryAclPresent)!=0 && descriptor.DiscretionaryAcl!=null,
                "A null stage DACL is never private.");
            string me = WindowsIdentity.GetCurrent().User.Value;
            Check((!directory || acl.AreAccessRulesProtected) && TrustedSid(acl.GetOwner(typeof(SecurityIdentifier)).Value,me),
                "Unexpected stage owner or inheritance. Create the private directory with CreatePrivate.");
            bool ownerGrant=false;
            foreach(GenericAce entry in descriptor.DiscretionaryAcl)
            {
                CommonAce ace=entry as CommonAce;
                Check(ace!=null && !ace.IsCallback && ace.AceType==AceType.AccessAllowed &&
                    TrustedSid(ace.SecurityIdentifier.Value, me),"Unrecognized or non-private stage permission.");
                if(directory)
                    Check(ace.AceFlags==(AceFlags.ContainerInherit|AceFlags.ObjectInherit) &&
                        ace.AccessMask==(int)FileSystemRights.FullControl,"Expected inheritable private stage grants.");
                if(ace.SecurityIdentifier.Value==me) ownerGrant=true;
            }
            Check(ownerGrant,"Missing owner grant on private stage object.");
        }
        static void MakePrivate(string p)
        {
            var acl = new DirectorySecurity(); var me = WindowsIdentity.GetCurrent().User;
            acl.SetAccessRuleProtection(true, false); acl.SetOwner(me);
            foreach (var sid in new[]{ me, new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null),
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null) })
                acl.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            byte[] binary = acl.GetSecurityDescriptorBinaryForm();
            var g = GCHandle.Alloc(binary, GCHandleType.Pinned);
            try
            {
                var sa = new NativeSecurity { Length = Marshal.SizeOf(typeof(NativeSecurity)), Descriptor = g.AddrOfPinnedObject() };
                if (!CreateDirectoryW(p, ref sa)) throw Error("Create new private stage directory", Marshal.GetLastWin32Error());
            }
            finally { g.Free(); }
        }
        // Never takes ownership of, modifies the DACL of, or clears an existing directory.
        internal static void CreatePrivate(string stageDirectory)
        {
            string p = CheckedPath(stageDirectory); var local = new List<SafeFileHandle>();
            try { PinPath(Path.GetDirectoryName(p), local); MakePrivate(p); }
            finally { Unpin(local); }
        }

        static long Length(FileInfoNative f) { return ((long)f.SizeHigh << 32) | f.SizeLow; }
        static bool Same(FileInfoNative a, FileInfoNative b)
        { return a.Volume == b.Volume && a.IndexLow == b.IndexLow && a.IndexHigh == b.IndexHigh; }
        static bool MatchDigestName(string name, string prefix, string suffix, int digits)
        {
            if (name.Length != prefix.Length + digits + suffix.Length || !name.StartsWith(prefix,StringComparison.Ordinal) ||
                !name.EndsWith(suffix,StringComparison.Ordinal)) return false;
            for (int i = prefix.Length; i < prefix.Length + digits; ++i)
                if ("0123456789abcdef".IndexOf(name[i]) < 0) return false;
            return true;
        }
        static string ManifestName(CatalogSegmentManifest m) { return "manifest-" + m.ManifestSha256 + ".v1"; }
        static string SegmentName(string digest) { return "segment-" + digest + ".v1"; }
        internal static long RequiredGrowth(int count, long payload)
        {
            Check(count > 0 && count <= CatalogSegmentBatch.MaximumRows && payload >= count &&
                payload <= CatalogSegmentBatch.MaximumPayloadBytes && payload <= (long)count * CatalogRowStore.MaximumRowBytes,
                "Invalid staging reserve geometry.");
            checked
            {
                long index = 48L * count, file = 160L + index + payload;
                return file + Math.Max(index, 2L * CatalogSegmentManifest.RecordBytes);
            }
        }
        internal static void RequireHeadroom(long existing, long free, int count, long payload)
        {
            long growth = RequiredGrowth(count, payload);
            Check(existing >= 0 && existing <= WorkspaceLimit - growth && free >= growth, "Staging quota or available volume space insufficient.");
        }
        // Namespace admission conservatively leaves room for a crash with a scratch
        // directory, both immutable names, and a first head all present.
        internal static void RequireEntryHeadroom(int existing, bool genesis)
        { Check(existing >= 0 && existing <= MaximumStageEntries - (genesis ? 4 : 3), "No safe stage entry headroom."); }
        internal static void RequireCompactionHeadroom(long existing,long free,CatalogSegmentManifest planned)
        {
            if(planned==null) throw new ArgumentNullException("planned");
            checked
            {
                long index = 48L * planned.CumulativeRows;
                long compactStore = 160L + index + planned.CumulativePayloadBytes;
                long appendGrowth = planned.SegmentFileBytes + CatalogSegmentManifest.RecordBytes * (planned.Sequence==0 ? 2L : 1L);
                // Current bytes include any previous head and actual retained
                // orphan files. No active output file is reclaimed to make room.
                long reserve = appendGrowth + compactStore + index;
                Check(existing>=0 && existing <= WorkspaceLimit-reserve && free>=reserve,
                    "No room for projected final compacted copy and its scratch index.");
            }
        }
        // One streaming census under the lock per session; no recursive walk,
        // heap index of all artifacts, orphan auto-adoption or orphan cleanup.
        void Census(CancellationToken c)
        {
            topEntries = 0; used = 0; orphanDirs = 0;
            foreach (string p in Directory.EnumerateFileSystemEntries(root))
            {
                c.ThrowIfCancellationRequested();
                Check(++topEntries <= MaximumStageEntries, "Too many stage entries.");
                string name = Path.GetFileName(p);
                if (name == Lock) continue;
                if (MatchDigestName(name, ".work-", "", 32))
                {
                    Check(++orphanDirs <= MaxOrphanDirs, "Too many retained scratch directories.");
                    using (OpenHandle(p, ReadAttributes | 1, ShareRead | ShareWrite, OpenExisting, true, false))
                    {
                        PrivateAcl(p);
                        int contents = 0;
                        foreach (string child in Directory.EnumerateFileSystemEntries(p))
                        {
                            c.ThrowIfCancellationRequested();
                            string n = Path.GetFileName(child);
                            Check(++contents <= 8 && (n == CatalogRowStore.FileName || n == "next-manifest.v1" || n == "next-head.v1" ||
                                MatchDigestName(n, ".catalog-data-", ".partial", 32) || MatchDigestName(n, ".catalog-index-", ".partial", 32)),
                                "Unrecognized scratch entry.");
                            AddFileCost(child);
                        }
                    }
                }
                else
                {
                    Check(name == Head || MatchDigestName(name, "manifest-", ".v1", 64) || MatchDigestName(name, "segment-", ".v1", 64),
                        "Unrecognized top-level staging entry.");
                    AddFileCost(p);
                }
            }
        }
        void AddFileCost(string p)
        {
            using (var file = Read(p,false))
            {
                long len = file.Length;
                Check(len >= 0 && len <= WorkspaceLimit - used, "Existing staged files exceed workspace cap.");
                used += len;
            }
        }
        internal static CatalogSegmentStaging Open(string stageDirectory, string inputPath, long sourceBytes,
            string sourceSha256, string settingsSha256, string evidenceSha256, CatalogImportBinding expectedBinding,
            CancellationToken cancel)
        {
            if (expectedBinding == null) throw new ArgumentNullException("expectedBinding");
            cancel.ThrowIfCancellationRequested();
            var s = new CatalogSegmentStaging();
            try
            {
                s.root = CheckedPath(stageDirectory); s.sourcePath = CheckedPath(inputPath);
                Check(!Eq(s.root,s.sourcePath) && !s.sourcePath.StartsWith(s.root + Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase),
                    "The completed read-only input must be outside the private stage.");
                PinPath(s.root,s.pins); PrivateAcl(s.root);
                PinPath(Path.GetDirectoryName(s.sourcePath),s.pins);
                s.writerLock = OpenFile(Path.Combine(s.root, Lock),GenericRead | GenericWrite,0,OpenAlways,FileAccess.ReadWrite,false);
                Check(s.writerLock.Length == 0, "Invalid writer lock.");
                s.input = OpenFile(s.sourcePath,GenericRead,ShareRead,OpenExisting,FileAccess.Read,false,false);
                s.inputStamp = Info(s.input.SafeFileHandle);
                s.binding = CatalogImportBinding.Verify(s.input,sourceBytes,sourceSha256,settingsSha256,evidenceSha256,
                    expectedBinding.GenerationSha256,cancel);
                Check(s.binding.JsonBytes == expectedBinding.JsonBytes && s.binding.JsonSha256 == expectedBinding.JsonSha256,
                    "Expected input identity mismatch.");
                s.CheckInput(); s.Census(cancel); cancel.ThrowIfCancellationRequested();
                return s;
            }
            catch { s.Dispose(); throw; }
        }
        void CheckInput()
        {
            var now = Info(input.SafeFileHandle);
            Check(Same(now,inputStamp) && now.Links == 1 && (now.Attributes & (AttrDirectory|AttrReparse|AttrDevice)) == 0 &&
                now.Write.High == inputStamp.Write.High && now.Write.Low == inputStamp.Write.Low &&
                Length(now) == binding.JsonBytes && !input.CanWrite, "Held immutable input changed.");
        }
        static byte[] Record(FileStream f)
        {
            Check(f.Length == CatalogSegmentManifest.RecordBytes,"Wrong record length.");
            f.Position = 0; var bytes = new byte[CatalogSegmentManifest.RecordBytes]; ReadFull(f,bytes,bytes.Length);
            Check(f.ReadByte() == -1,"Unexpected record suffix."); return bytes;
        }
        static void ReadFull(Stream f, byte[] bytes, int length)
        {
            int n=0;
            while (n<length) { int got=f.Read(bytes,n,length-n); if(got<=0) throw new EndOfStreamException(); n+=got; }
        }
        static string Hash(FileStream f, long expected, CancellationToken c)
        {
            Check(expected > 0 && expected <= 160 + 48L * CatalogSegmentBatch.MaximumRows + CatalogSegmentBatch.MaximumPayloadBytes &&
                f.Length == expected,"Unexpected checked artifact size.");
            f.Position = 0; byte[] b = new byte[BufferSize];
            using (var sha=SHA256.Create())
            {
                for (long left=expected; left>0;)
                {
                    c.ThrowIfCancellationRequested(); int n=(int)Math.Min(left,b.Length); ReadFull(f,b,n);
                    sha.TransformBlock(b,0,n,b,0); left-=n;
                }
                Check(f.ReadByte() == -1 && f.Length == expected,"Unexpected artifact suffix.");
                c.ThrowIfCancellationRequested(); sha.TransformFinalBlock(new byte[0],0,0);
                return BitConverter.ToString(sha.Hash).Replace("-","").ToLowerInvariant();
            }
        }
        static void Exact(FileStream a,FileStream b,long size,CancellationToken cancel)
        {
            Check(a.Length==size && b.Length==size,"Immutable artifact collision has different length.");
            a.Position=0;b.Position=0;var x=new byte[BufferSize];var y=new byte[BufferSize];
            while(size>0)
            {
                cancel.ThrowIfCancellationRequested(); int n=(int)Math.Min(size,x.Length);
                ReadFull(a,x,n);ReadFull(b,y,n);
                for(int i=0;i<n;++i) Check(x[i]==y[i],"Immutable artifact collision has different bytes.");
                size-=n;
            }
            Check(a.ReadByte()==-1 && b.ReadByte()==-1,"Immutable artifact collision has suffix.");
        }
        void Current(CatalogSegmentManifest expected,CancellationToken c)
        {
            using(var h=Read(Path.Combine(root,Head),true))
            {
                if(expected==null) { Check(h==null,"Stale genesis: a head already exists."); return; }
                Check(h!=null,"Expected previous head is missing.");
                byte[] record=Record(h);
                Check(Equal(record,expected.Serialize()),"The staged head is not the expected previous head.");
                CatalogSegmentManifest m=CatalogSegmentManifest.Deserialize(record);
                Check(m.GenerationSha256==binding.GenerationSha256 && m.LastEnd<=binding.JsonBytes,"Head generation/input mismatch.");
                using(var manifest=Read(Path.Combine(root,ManifestName(m)),false))
                    Check(Equal(Record(manifest),record),"Head and published manifest differ.");
                using(var segment=Read(Path.Combine(root,SegmentName(m.SegmentFileSha256)),false))
                    Check(Hash(segment,m.SegmentFileBytes,c)==m.SegmentFileSha256,"Head references an invalid segment.");
            }
        }
        static void CheckRows(string dir,string generation,CatalogSegmentBatch batch,CancellationToken c)
        {
            using(var store=CatalogRowStore.Open(dir,generation,c))
            using(var enumerator=batch.CopyRows().GetEnumerator())
            {
                Check(store.Count==batch.Count,"Reopened store has different row count.");
                for(int at=0; at<store.Count; at+=CatalogRowStore.MaximumPageRows)
                {
                    byte[][] page=store.ReadPage(at,Math.Min(CatalogRowStore.MaximumPageRows,store.Count-at),c);
                    foreach(byte[] row in page)
                    {
                        c.ThrowIfCancellationRequested();
                        Check(enumerator.MoveNext() && Equal(enumerator.Current,row),"Reopened staged row differs from sealed batch.");
                    }
                }
                Check(!enumerator.MoveNext(),"Staged store is missing a row.");
            }
        }
        static FileInfoNative WriteRecord(string path,byte[] record)
        {
            using(var f=OpenFile(path,GenericRead|GenericWrite,0,CreateNew,FileAccess.ReadWrite,false))
            {
                f.Write(record,0,record.Length);f.Flush(true);return Info(f.SafeFileHandle);
            }
        }
        static void Boundary(Action<string> hook,string point,CancellationToken c)
        { c.ThrowIfCancellationRequested(); if(hook!=null) hook(point); c.ThrowIfCancellationRequested(); }
        // Single same-volume NTFS rename on the already validated, delete-capable source handle.
        // No move/copy fallback, no predecessor unlink, no orphan selection, no multi-step ReplaceFileW.
        static void Rename(SafeFileHandle h,string dest,bool replace)
        {
            byte[] path=Encoding.Unicode.GetBytes(dest);
            int ptr=IntPtr.Size,offset=2*ptr+4,length=checked((offset+path.Length+2+ptr-1)/ptr*ptr);
            IntPtr mem=Marshal.AllocHGlobal(length);
            try
            {
                for(int i=0;i<offset;++i) Marshal.WriteByte(mem,i,0);
                for(int i=offset+path.Length;i<length;++i) Marshal.WriteByte(mem,i,0);
                if(replace) Marshal.WriteByte(mem,0,1);
                Marshal.WriteInt32(mem,2*ptr,path.Length);Marshal.Copy(path,0,IntPtr.Add(mem,offset),path.Length);
                if(!SetFileInformationByHandle(h,3,mem,(uint)length)) throw Error("Atomic staging rename",Marshal.GetLastWin32Error());
            }
            finally{Marshal.FreeHGlobal(mem);}
        }
        // Delete only the file identity we created, through its checked handle.
        // Do not clean existing orphans or unknown entries; an unclean workspace
        // is bounded at admission and can be abandoned for a fresh private one.
        static bool MarkDelete(SafeFileHandle h)
        {
            var mem=Marshal.AllocHGlobal(4);
            try { Marshal.WriteInt32(mem,1); return SetFileInformationByHandle(h,4,mem,4); }
            finally { Marshal.FreeHGlobal(mem); }
        }
        static bool RemoveOwned(string p,FileInfoNative? id)
        {
            if(!id.HasValue) return true;
            try
            {
                using(var h=OpenHandle(p,ReadAttributes|DeleteAccess,ShareRead,OpenExisting,false,true))
                    return h==null || (Same(id.Value,Info(h)) && MarkDelete(h));
            }
            catch(InvalidDataException) { return false; }
            catch(IOException) { return false; }
            catch(UnauthorizedAccessException) { return false; }
        }
        static void Content(FileStream f,long size,string digest,byte[] bytes,CancellationToken c)
        {
            if(bytes!=null) Check(Equal(Record(f),bytes),"Staged record bytes changed.");
            else Check(Hash(f,size,c)==digest,"Staged segment hash changed.");
        }
        static bool PublishImmutable(string source,string destination,FileInfoNative identity,long size,string digest,byte[] bytes,CancellationToken c)
        {
            using(var f=OpenFile(source,GenericRead|DeleteAccess,ShareRead,OpenExisting,FileAccess.Read,false))
            {
                Check(Same(Info(f.SafeFileHandle),identity),"Staged artifact identity changed.");
                Content(f,size,digest,bytes,c);
                using(var existing=Read(destination,true))
                {
                    if(existing!=null)
                    {
                        Exact(f,existing,size,c); return false;
                    }
                }
                c.ThrowIfCancellationRequested();Rename(f.SafeFileHandle,destination,false);return true;
            }
        }
        internal static CatalogSegmentManifest Append(string stageDirectory,string inputPath,long sourceBytes,
            string sourceSha256,string settingsSha256,string evidenceSha256,CatalogImportBinding expectedBinding,
            CatalogSegmentManifest expectedPrevious,CatalogSegmentBatch batch,CancellationToken cancel,Action<string> boundary)
        {
            using(var stage=Open(stageDirectory,inputPath,sourceBytes,sourceSha256,settingsSha256,evidenceSha256,expectedBinding,cancel))
                return stage.Append(expectedPrevious,batch,cancel,boundary);
        }

        // Fast path: hold the same OS-deny-write/delete immutable source handle,
        // lock and pinned directories across batches. Full input hash + census
        // run once on Open; current and preceding segments are bounded. This is
        // a separate input cursor, not the cursor used by CatalogJsonReader.
        internal CatalogSegmentManifest Append(CatalogSegmentManifest expectedPrevious,CatalogSegmentBatch batch,
            CancellationToken cancel,Action<string> boundary)
        {
            if(Interlocked.CompareExchange(ref state,1,0)!=0) throw new InvalidOperationException("Staging session busy or closed.");
            CatalogSegmentManifest committedReceipt=null;
            try
            {
                if(poisoned) throw new InvalidOperationException("Reopen the failed staging session and explicitly check its head.");
                if(batch==null) throw new ArgumentNullException("batch");
                cancel.ThrowIfCancellationRequested();CheckInput();Current(expectedPrevious,cancel);
                Check(batch.FirstOrdinal==(expectedPrevious==null?0:expectedPrevious.CumulativeRows),"Batch ordinal is not next.");
                Check(orphanDirs<MaxOrphanDirs,"Scratch retention cap reached. Use a new private stage.");
                RequireEntryHeadroom(topEntries,expectedPrevious==null);
                long free=new DriveInfo(Path.GetPathRoot(root)).AvailableFreeSpace;
                RequireHeadroom(used,free,batch.Count,batch.PayloadBytes);
                long fileSize=checked(160L+48L*batch.Count+batch.PayloadBytes);
                string gen=binding.GenerationSha256;
                // This geometry-only plan uses placeholder digests and NEVER escapes
                // to storage/caller. The real manifest below is built from verified bytes.
                var plan=CatalogSegmentManifest.Create(gen,expectedPrevious==null?0:checked(expectedPrevious.Sequence+1),
                    batch.FirstOrdinal,batch.Count,batch.FirstStart,batch.LastEnd,batch.PayloadBytes,fileSize,gen,gen,gen,expectedPrevious);
                CatalogSegmentManifest.ValidateNext(gen,binding.JsonBytes,expectedPrevious,plan);
                RequireCompactionHeadroom(used,free,plan);
                // Both paths require an immutable sealed batch; the input cursor
                // is owned exclusively by this session, never by the JSON parser.
                string typed=batch.ComputeTypedRowsSha256(cancel);
                string raw=batch.ComputeRawSpanSha256(input,cancel);
                string scratch=Path.Combine(root,".work-"+Guid.NewGuid().ToString("N"));
                MakePrivate(scratch);
                using(var directory=OpenHandle(scratch,ReadAttributes|1|DeleteAccess,ShareRead|ShareWrite,OpenExisting,true,false))
                {
                    string seg=Path.Combine(scratch,CatalogRowStore.FileName);
                    string man=Path.Combine(scratch,"next-manifest.v1"),head=Path.Combine(scratch,"next-head.v1");
                    FileInfoNative? segId=null,manId=null,headId=null;
                    try
                    {
                        CatalogRowStore.WriteNew(scratch,binding.GenerationSha256,batch.CopyRows(),cancel);
                        string digest;
                        using(var f=Read(seg,false))
                        {
                            segId=Info(f.SafeFileHandle); Check(f.Length==fileSize,"Unexpected staged segment geometry.");
                            CheckRows(scratch,binding.GenerationSha256,batch,cancel);
                            digest=Hash(f,fileSize,cancel);
                        }
                        var next=CatalogSegmentManifest.Create(binding.GenerationSha256,expectedPrevious==null?0:checked(expectedPrevious.Sequence+1),
                            batch.FirstOrdinal,batch.Count,batch.FirstStart,batch.LastEnd,batch.PayloadBytes,fileSize,digest,raw,typed,expectedPrevious);
                        CatalogSegmentManifest.ValidateNext(binding.GenerationSha256,binding.JsonBytes,expectedPrevious,next);
                        byte[] bytes=next.Serialize();
                        Boundary(boundary,"segment-ready",cancel);
                        string segPath=Path.Combine(root,SegmentName(digest));
                        bool addedSegment=PublishImmutable(seg,segPath,segId.Value,fileSize,digest,null,cancel);
                        using(var pinnedSegment=Read(segPath,false))
                        {
                            Check(Hash(pinnedSegment,fileSize,cancel)==digest,"Published segment failed readback.");
                            Boundary(boundary,"segment-published",cancel);
                            manId=WriteRecord(man,bytes);
                            using(var saved=Read(man,false))
                                Check(Equal(Record(saved),bytes),"Written manifest failed readback.");
                            Boundary(boundary,"manifest-ready",cancel);
                            string manPath=Path.Combine(root,ManifestName(next));
                            bool addedManifest=PublishImmutable(man,manPath,manId.Value,bytes.Length,null,bytes,cancel);
                            using(var pinnedManifest=Read(manPath,false))
                            {
                                Check(Equal(Record(pinnedManifest),bytes),"Published manifest failed readback.");
                                Boundary(boundary,"manifest-published",cancel);
                                headId=WriteRecord(head,bytes);
                                using(var saved=Read(head,false))
                                    Check(Equal(Record(saved),bytes),"Staged head failed readback.");
                                Boundary(boundary,"head-ready",cancel);
                                // Re-read the actual predecessor while the writer lock is held;
                                // don't trust a cached previous pointer or directory listing.
                                Current(expectedPrevious,cancel); CheckInput();
                                using(var h=OpenFile(head,GenericRead|DeleteAccess,ShareRead,OpenExisting,FileAccess.Read,false))
                                {
                                    Check(Same(Info(h.SafeFileHandle),headId.Value) && Equal(Record(h),bytes),"Head temp changed.");
                                    cancel.ThrowIfCancellationRequested();
                                    Rename(h.SafeFileHandle,Path.Combine(root,Head),expectedPrevious!=null);
                                    committedReceipt=next;
                                }
                                // No post-commit cancellation check. A failing diagnostic
                                // hook after rename cannot imply that the append rolled back.
                                used=checked(used+(addedSegment?fileSize:0)+(addedManifest?bytes.Length:0)+(expectedPrevious==null?bytes.Length:0));
                                topEntries=checked(topEntries+(addedSegment?1:0)+(addedManifest?1:0)+(expectedPrevious==null?1:0));
                                if(boundary!=null) boundary("head-published");
                                return next;
                            }
                        }
                    }
                    finally
                    {
                        // Only owned temp identities; never recursive, never a shared
                        // final artifact. Unclean paths are charged at the next census.
                        bool clean=RemoveOwned(head,headId);
                        clean=RemoveOwned(man,manId)&&clean; clean=RemoveOwned(seg,segId)&&clean;
                        if(!MarkDelete(directory) || !clean) poisoned=true;
                    }
                }
            }
            catch(Exception ex)
            {
                poisoned=true;
                if(committedReceipt!=null) ex.Data[CommittedReceiptKey]=committedReceipt.ManifestSha256;
                throw;
            }
            finally { Interlocked.Exchange(ref state,0); }
        }
        public void Dispose()
        {
            int old=Interlocked.CompareExchange(ref state,2,0);
            if(old==2) return;
            if(old!=0) throw new InvalidOperationException("Cannot close while append is active.");
            try { if(input!=null) input.Dispose(); }
            finally { try { if(writerLock!=null) writerLock.Dispose(); } finally { Unpin(pins); } }
        }
    }
}
