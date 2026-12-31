using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace UsbRecovery
{
    /// <summary>
    /// Enterprise Forensic Apple HFS+ / HFSX Filesystem Scout and Deleted Record Carver.
    /// Supports primary (offset 1024) and backup volume headers (0x482B 'H+', 0x4858 'HX'),
    /// big-endian catalog B-Tree parsing, CNID hierarchy resolution, direct extent mapping,
    /// and heuristic carving of candidate orphan file records. Direct forks
    /// use bounded read buffers; B-tree allocation and extent overflow aren't
    /// verified by this metadata scout.
    /// </summary>
    public static class HfsPlusScout
    {
        public const ushort HfsPlusMagic = 0x482B; // 'H+'
        public const ushort HfsXMagic    = 0x4858; // 'HX'
        public const long PrimaryHeaderOffset = 1024L;

        // B-Tree Node Kinds
        public const sbyte NodeKindLeaf   = -1; // 0xFF
        public const sbyte NodeKindIndex  = 0;  // 0x00
        public const sbyte NodeKindHeader = 1;  // 0x01
        public const sbyte NodeKindMap    = 2;  // 0x02

        // Catalog Record Types
        public const ushort RecordTypeFolder       = 0x0001;
        public const ushort RecordTypeFile         = 0x0002;
        public const ushort RecordTypeFolderThread = 0x0003;
        public const ushort RecordTypeFileThread   = 0x0004;

        public sealed class HfsPlusExtent
        {
            public uint StartBlock { get; set; }
            public uint BlockCount { get; set; }
            public long PhysicalOffset { get; set; }
            public long Length { get; set; }
        }

        public sealed class HfsPlusForkData
        {
            public ulong LogicalSize { get; set; }
            public uint ClumpSize { get; set; }
            public uint TotalBlocks { get; set; }
            public List<HfsPlusExtent> Extents { get; set; }
            public bool ExtentLayoutValid { get; set; }

            public HfsPlusForkData()
            {
                Extents = new List<HfsPlusExtent>();
                ExtentLayoutValid = true;
            }
        }

        public sealed class HfsPlusVolumeHeader
        {
            public long PhysicalOffset { get; set; }
            public bool IsBackup { get; set; }
            public ushort Signature { get; set; }
            public ushort Version { get; set; }
            public uint Attributes { get; set; }
            public uint LastMountedVersion { get; set; }
            public uint JournalInfoBlock { get; set; }
            public DateTime CreateTimeUtc { get; set; }
            public DateTime ModifyTimeUtc { get; set; }
            public DateTime BackupTimeUtc { get; set; }
            public DateTime CheckedTimeUtc { get; set; }
            public uint FileCount { get; set; }
            public uint FolderCount { get; set; }
            public uint BlockSize { get; set; }
            public uint TotalBlocks { get; set; }
            public uint FreeBlocks { get; set; }
            public uint NextAllocation { get; set; }
            public uint NextCatalogId { get; set; }
            public long TotalVolumeBytes { get; set; }

            public HfsPlusForkData AllocationFork { get; set; }
            public HfsPlusForkData ExtentsFork { get; set; }
            public HfsPlusForkData CatalogFork { get; set; }

            public HfsPlusVolumeHeader()
            {
                AllocationFork = new HfsPlusForkData();
                ExtentsFork = new HfsPlusForkData();
                CatalogFork = new HfsPlusForkData();
            }

            public long BlockToOffset(uint block)
            {
                if (block >= TotalBlocks || BlockSize == 0 || PhysicalOffset < 0) return -1;
                ulong relative = (ulong)block * BlockSize;
                return relative <= (ulong)(long.MaxValue - PhysicalOffset) ? PhysicalOffset + (long)relative : -1;
            }
        }

        public sealed class HfsPlusFileRecord
        {
            public uint Cnid { get; set; }
            public uint ParentCnid { get; set; }
            public string Name { get; set; }
            public string FullPath { get; set; }
            public bool IsDirectory { get; set; }
            public bool IsDeleted { get; set; }
            public ushort FileFlags { get; set; }
            public DateTime CreateTimeUtc { get; set; }
            public DateTime ModifyTimeUtc { get; set; }
            public DateTime AccessTimeUtc { get; set; }
            public long Size { get; set; }
            public HfsPlusForkData DataFork { get; set; }

            public HfsPlusFileRecord()
            {
                Name = String.Empty;
                FullPath = String.Empty;
                DataFork = new HfsPlusForkData();
            }
        }

        public sealed class HfsPlusScoutResult
        {
            public string Status { get; set; }
            public HfsPlusVolumeHeader VolumeHeader { get; set; }
            public HfsPlusVolumeHeader BackupVolumeHeader { get; set; }
            public List<HfsPlusFileRecord> Files { get; set; }
            public int DirectoriesCount { get; set; }
            public int FilesCount { get; set; }
            public int DeletedCount { get; set; }
            public long TotalRecoverableBytes { get; set; }
            public string CatalogStatus { get; set; }

            public HfsPlusScoutResult()
            {
                Status = "Unknown";
                CatalogStatus = "NotChecked";
                Files = new List<HfsPlusFileRecord>();
            }

            public string ToJson()
            {
                var serializer = new JavaScriptSerializer { MaxJsonLength = 16 * 1024 * 1024 };
                return serializer.Serialize(this);
            }
        }

        // =========================================================================
        // Big-Endian Stream/Buffer Reading Helpers
        // =========================================================================

        public static ushort ReadBig16(byte[] buf, int offset)
        {
            return (ushort)((buf[offset] << 8) | buf[offset + 1]);
        }

        public static uint ReadBig32(byte[] buf, int offset)
        {
            return ((uint)buf[offset] << 24) | ((uint)buf[offset + 1] << 16) | ((uint)buf[offset + 2] << 8) | (uint)buf[offset + 3];
        }

        public static ulong ReadBig64(byte[] buf, int offset)
        {
            return ((ulong)ReadBig32(buf, offset) << 32) | (ulong)ReadBig32(buf, offset + 4);
        }

        public static DateTime ParseHfsTimestamp(uint hfsSeconds)
        {
            if (hfsSeconds == 0) return DateTime.MinValue;
            // Mac epoch: 1904-01-01 00:00:00 UTC. Seconds between 1904 and 1970 = 2,082,844,800.
            if (hfsSeconds < 2082844800U) return DateTime.MinValue;
            long unixSec = hfsSeconds - 2082844800U;
            try
            {
                return new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddSeconds(unixSec);
            }
            catch
            {
                return DateTime.MinValue;
            }
        }

        // =========================================================================
        // Volume Header Discovery & Parsing
        // =========================================================================

        public static bool IsHfsPlusHeader(byte[] sector, int offset = 0)
        {
            if (sector == null || offset < 0 || offset > sector.Length - 512) return false;
            ushort sig = ReadBig16(sector, offset);
            return (sig == HfsPlusMagic || sig == HfsXMagic);
        }

        public static HfsPlusVolumeHeader ParseVolumeHeader(byte[] buf, int offset, long physicalOffset, bool isBackup)
        {
            if (!IsHfsPlusHeader(buf, offset)) return null;

            ushort sig = ReadBig16(buf, offset);
            ushort ver = ReadBig16(buf, offset + 2);
            uint attrs = ReadBig32(buf, offset + 4);
            uint blkSize = ReadBig32(buf, offset + 40);
            uint totalBlks = ReadBig32(buf, offset + 44);
            uint freeBlks = ReadBig32(buf, offset + 48);

            ulong volumeBytes = (ulong)totalBlks * blkSize;
            if (blkSize < 512 || (blkSize & (blkSize - 1)) != 0 || totalBlks == 0 ||
                physicalOffset < 0 || volumeBytes > (ulong)(long.MaxValue - physicalOffset))
                return null;

            var vh = new HfsPlusVolumeHeader
            {
                PhysicalOffset = physicalOffset,
                IsBackup = isBackup,
                Signature = sig,
                Version = ver,
                Attributes = attrs,
                LastMountedVersion = ReadBig32(buf, offset + 8),
                JournalInfoBlock = ReadBig32(buf, offset + 12),
                CreateTimeUtc = ParseHfsTimestamp(ReadBig32(buf, offset + 16)),
                ModifyTimeUtc = ParseHfsTimestamp(ReadBig32(buf, offset + 20)),
                BackupTimeUtc = ParseHfsTimestamp(ReadBig32(buf, offset + 24)),
                CheckedTimeUtc = ParseHfsTimestamp(ReadBig32(buf, offset + 28)),
                FileCount = ReadBig32(buf, offset + 32),
                FolderCount = ReadBig32(buf, offset + 36),
                BlockSize = blkSize,
                TotalBlocks = totalBlks,
                FreeBlocks = freeBlks,
                NextAllocation = ReadBig32(buf, offset + 52),
                NextCatalogId = ReadBig32(buf, offset + 260),
                TotalVolumeBytes = (long)volumeBytes
            };

            vh.AllocationFork = ParseForkData(buf, offset + 112, vh);
            vh.ExtentsFork = ParseForkData(buf, offset + 192, vh);
            vh.CatalogFork = ParseForkData(buf, offset + 272, vh);

            return vh;
        }

        public static HfsPlusForkData ParseForkData(byte[] buf, int offset, HfsPlusVolumeHeader vh)
        {
            var fork = new HfsPlusForkData
            {
                LogicalSize = ReadBig64(buf, offset),
                ClumpSize = ReadBig32(buf, offset + 8),
                TotalBlocks = ReadBig32(buf, offset + 12)
            };

            // Parse 8 extent descriptors (each: uint startBlock, uint blockCount = 8 bytes)
            bool terminated = false;
            for (int i = 0; i < 8; i++)
            {
                int extOffset = offset + 16 + (i * 8);
                uint start = ReadBig32(buf, extOffset);
                uint count = ReadBig32(buf, extOffset + 4);
                if (count == 0)
                {
                    if (start != 0) fork.ExtentLayoutValid = false;
                    terminated = true;
                }
                else
                {
                    if (terminated) fork.ExtentLayoutValid = false;
                    long phys = vh.BlockToOffset(start);
                    ulong extentBytes = (ulong)count * vh.BlockSize;
                    long len = extentBytes <= long.MaxValue ? (long)extentBytes : -1;
                    fork.Extents.Add(new HfsPlusExtent
                    {
                        StartBlock = start,
                        BlockCount = count,
                        PhysicalOffset = phys,
                        Length = len
                    });
                }
            }

            return fork;
        }

        // =========================================================================
        // Main Scout Engine
        // =========================================================================

        public static HfsPlusScoutResult Scout(string imagePath)
        {
            if (string.IsNullOrEmpty(imagePath) || !File.Exists(imagePath))
                return new HfsPlusScoutResult { Status = "FileNotFound" };

            using (var fs = new FileStream(imagePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            {
                return Scout(fs, CancellationToken.None);
            }
        }

        public static HfsPlusScoutResult Scout(Stream stream, CancellationToken ct)
        {
            var result = new HfsPlusScoutResult();
            if (stream == null || !stream.CanRead || !stream.CanSeek)
            {
                result.Status = "InvalidStream";
                return result;
            }

            // 1. Locate Primary Volume Header at offset 1024
            byte[] headerBuf = new byte[512];
            long vhOffset = PrimaryHeaderOffset;
            bool found = false;

            if (stream.Length >= vhOffset + 512)
            {
                stream.Seek(vhOffset, SeekOrigin.Begin);
                int r = stream.Read(headerBuf, 0, 512);
                if (r == 512 && IsHfsPlusHeader(headerBuf))
                {
                    result.VolumeHeader = ParseVolumeHeader(headerBuf, 0, 0, false);
                    found = true;
                }
            }

            if (!found)
            {
                // Scan candidate partition offsets: 0x8000 (32K), 0x10000 (64K), 0x20000 (128K), 0x100000 (1M)
                long[] partitions = new long[] { 0x8000, 0x10000, 0x20000, 0x100000, 0x200000 };
                for (int i = 0; i < partitions.Length; i++)
                {
                    long cand = partitions[i] + 1024L;
                    if (stream.Length >= cand + 512)
                    {
                        stream.Seek(cand, SeekOrigin.Begin);
                        int r = stream.Read(headerBuf, 0, 512);
                        if (r == 512 && IsHfsPlusHeader(headerBuf))
                        {
                            result.VolumeHeader = ParseVolumeHeader(headerBuf, 0, partitions[i], false);
                            found = true;
                            break;
                        }
                    }
                }
            }

            if (!found || result.VolumeHeader == null)
            {
                result.Status = "NotHfsPlus";
                return result;
            }

            var vh = result.VolumeHeader;
            if (vh.TotalVolumeBytes > stream.Length - vh.PhysicalOffset)
            {
                result.Status = "Partial";
                result.CatalogStatus = "VolumeTruncated";
                return result;
            }

            // 2. Locate Backup Volume Header (1024 bytes before end of volume)
            long backupOffset = vh.PhysicalOffset + vh.TotalVolumeBytes - 1024L;
            if (backupOffset > 0 && stream.Length >= backupOffset + 512)
            {
                try
                {
                    stream.Seek(backupOffset, SeekOrigin.Begin);
                    int r = stream.Read(headerBuf, 0, 512);
                    if (r == 512 && IsHfsPlusHeader(headerBuf))
                    {
                        result.BackupVolumeHeader = ParseVolumeHeader(headerBuf, 0, vh.PhysicalOffset, true);
                    }
                }
                catch { }
            }

            // 3. Traverse Catalog B-Tree and Carve Records
            var files = new List<HfsPlusFileRecord>();
            result.CatalogStatus = ParseCatalogFile(stream, vh, files, ct);

            // 4. Carve Orphan / Deleted File Records from Unallocated Blocks
            var carved = CarveCatalogRecordsFromStream(stream, vh, ct);
            for (int i = 0; i < carved.Count; i++)
            {
                var c = carved[i];
                bool exists = false;
                for (int j = 0; j < files.Count; j++)
                {
                    if (files[j].Cnid == c.Cnid)
                    {
                        exists = true;
                        break;
                    }
                }
                if (!exists)
                {
                    files.Add(c);
                }
            }

            int dirs = 0, fls = 0, dels = 0;
            long recoverable = 0;
            for (int i = 0; i < files.Count; i++)
            {
                if (files[i].IsDirectory) dirs++;
                else fls++;

                if (files[i].IsDeleted) dels++;
                if (!files[i].IsDirectory && files[i].Size >= 0 && files[i].DataFork != null &&
                    (ulong)files[i].Size == files[i].DataFork.LogicalSize &&
                    ValidDirectFork(stream, vh, files[i].DataFork) &&
                    files[i].Size <= long.MaxValue - recoverable)
                    recoverable += files[i].Size;
            }

            result.Files = files;
            result.DirectoriesCount = dirs;
            result.FilesCount = fls;
            result.DeletedCount = dels;
            result.TotalRecoverableBytes = recoverable;
            result.Status = result.CatalogStatus == "DirectExtentNodesScanned" ? "OK" : "Partial";

            return result;
        }

        // =========================================================================
        // Catalog B-Tree Parsing
        // =========================================================================

        // Validate the entire direct allocation map first, including physical
        // extents outside the logical EOF. No guessed holes/overflow extents.
        static bool ValidDirectFork(Stream stream, HfsPlusVolumeHeader vh, HfsPlusForkData fork)
        {
            if (stream == null || !stream.CanRead || !stream.CanSeek || vh == null || fork == null ||
                fork.Extents == null || fork.Extents.Count > 8 || !fork.ExtentLayoutValid ||
                vh.BlockSize < 512 || (vh.BlockSize & (vh.BlockSize-1)) != 0 || vh.PhysicalOffset < 0 ||
                vh.PhysicalOffset > stream.Length || vh.TotalBlocks == 0) return false;
            ulong volumeBytes = (ulong)vh.TotalBlocks * vh.BlockSize;
            if (volumeBytes > (ulong)(stream.Length - vh.PhysicalOffset) ||
                (long)volumeBytes != vh.TotalVolumeBytes || fork.LogicalSize > long.MaxValue) return false;
            ulong blocks = 0;
            for (int i=0;i<fork.Extents.Count;i++)
            {
                HfsPlusExtent ext = fork.Extents[i];
                if (ext == null || ext.BlockCount == 0 || ext.StartBlock >= vh.TotalBlocks ||
                    ext.BlockCount > vh.TotalBlocks-ext.StartBlock ||
                    ext.PhysicalOffset != vh.BlockToOffset(ext.StartBlock) ||
                    ext.Length <= 0 || (ulong)ext.Length != (ulong)ext.BlockCount*vh.BlockSize) return false;
                ulong end=(ulong)ext.StartBlock+ext.BlockCount;
                for(int j=0;j<i;j++)
                {
                    HfsPlusExtent earlier=fork.Extents[j];
                    if(ext.StartBlock<(ulong)earlier.StartBlock+earlier.BlockCount && earlier.StartBlock<end)return false;
                }
                blocks+=ext.BlockCount;
            }
            return blocks==fork.TotalBlocks && blocks<=vh.TotalBlocks &&
                fork.LogicalSize<=blocks*vh.BlockSize;
        }

        static bool ReadForkRange(Stream stream,HfsPlusForkData fork,long logicalOffset,byte[] buffer,int count)
        {
            if(logicalOffset<0 || count<0 || count>buffer.Length ||
                (ulong)logicalOffset>fork.LogicalSize || (ulong)count>fork.LogicalSize-(ulong)logicalOffset)return false;
            int written=0;
            foreach(var ext in fork.Extents){
                if(logicalOffset>=ext.Length){logicalOffset-=ext.Length;continue;}
                int wanted=(int)Math.Min(count-written,ext.Length-logicalOffset);
                stream.Seek(ext.PhysicalOffset+logicalOffset,SeekOrigin.Begin);
                while(wanted>0){
                    int got=stream.Read(buffer,written,wanted);
                    if(got<=0 || got>wanted)return false;
                    wanted-=got;written+=got;
                }
                if(written==count)return true;
                logicalOffset=0;
            }
            return written==count;
        }

        static string ParseCatalogFile(Stream stream, HfsPlusVolumeHeader vh, List<HfsPlusFileRecord> files, CancellationToken ct)
        {
            HfsPlusForkData fork=vh.CatalogFork;
            if(!ValidDirectFork(stream,vh,fork))return "DirectExtentMapUnsupported";
            byte[] header=new byte[40];
            if(!ReadForkRange(stream,fork,0,header,header.Length) || (sbyte)header[8]!=NodeKindHeader)
                return "HeaderUnreadable";
            ushort nodeSize=ReadBig16(header,32);
            uint totalNodes=ReadBig32(header,36);
            if(nodeSize<512||nodeSize>32768||(nodeSize&(nodeSize-1))!=0||
                totalNodes==0||(ulong)totalNodes*nodeSize!=fork.LogicalSize)return "InvalidNodeGeometry";
            byte[] nodeBuffer=new byte[nodeSize];
            for(uint node=0;node<totalNodes;node++){
                if(ct.IsCancellationRequested)return "Cancelled";
                if(!ReadForkRange(stream,fork,(long)node*nodeSize,nodeBuffer,nodeSize))return "NodeUnreadable";
                if((sbyte)nodeBuffer[8]==NodeKindLeaf && !ParseCatalogLeafNode(nodeBuffer,vh,files))
                    return "InvalidLeafRecordBounds";
            }
            return "DirectExtentNodesScanned";
        }

        static bool ParseCatalogLeafNode(byte[] node, HfsPlusVolumeHeader vh, List<HfsPlusFileRecord> files)
        {
            ushort numRecords = ReadBig16(node, 10);
            int nodeSize = node.Length;
            // Reverse-order table includes one extra offset marking free space.
            int tableStart=nodeSize-(numRecords+1)*2;
            if(tableStart<14||ReadBig16(node,nodeSize-2)!=14)return false;
            int prior=14;
            for(int i=1;i<=numRecords;i++){
                int next=ReadBig16(node,nodeSize-(i+1)*2);
                if(next<=prior||next>tableStart||(next&1)!=0)return false;
                prior=next;
            }
            // Don't expose the first record of a malformed leaf as checked.
            var staged=new List<HfsPlusFileRecord>();
            for (int r = 0; r < numRecords; r++)
            {
                int offPtr = nodeSize - ((r + 1) * 2);
                ushort recOffset = ReadBig16(node, offPtr);
                int recordEnd=ReadBig16(node,offPtr-2);
                if (recOffset + 8 > recordEnd) return false;

                // Catalog Key:
                // ushort keyLength (at recOffset)
                // uint parentCnid (recOffset + 2)
                // HFSUniStr255 nodeName (ushort length at recOffset + 6, characters at recOffset + 8)
                ushort keyLen = ReadBig16(node, recOffset);
                if (recOffset + 2 + keyLen + 2 > recordEnd) return false;

                uint parentCnid = ReadBig32(node, recOffset + 2);
                ushort nameLen = ReadBig16(node, recOffset + 6);
                string name = "";
                if(nameLen>255||keyLen!=6+nameLen*2)return false;
                if (nameLen > 0)
                {
                    var sb = new StringBuilder();
                    for (int ci = 0; ci < nameLen; ci++)
                    {
                        char ch = (char)ReadBig16(node, recOffset + 8 + (ci * 2));
                        sb.Append(ch);
                    }
                    name = sb.ToString();
                }

                // Record Data starts at recOffset + 2 + keyLen
                int dataOffset = recOffset + 2 + keyLen;
                ushort recordType = ReadBig16(node, dataOffset);
                if (recordType == RecordTypeFile)
                {
                    // HFSPlusCatalogFile (at dataOffset):
                    // ushort recordType (0)
                    // ushort flags (2)
                    // uint reserved1 (4)
                    // uint cnid (8)
                    // uint createDate (12), modifyDate (16), attributeModDate (20), accessDate (24), backupDate (28)
                    // HFSPlusForkData dataFork (dataOffset + 88)
                    // HFSPlusForkData resourceFork (dataOffset + 168)
                    if (dataOffset + 248 <= recordEnd)
                    {
                        uint cnid = ReadBig32(node, dataOffset + 8);
                        ushort flags = ReadBig16(node, dataOffset + 2);
                        DateTime cTime = ParseHfsTimestamp(ReadBig32(node, dataOffset + 12));
                        DateTime mTime = ParseHfsTimestamp(ReadBig32(node, dataOffset + 16));
                        DateTime aTime = ParseHfsTimestamp(ReadBig32(node, dataOffset + 24));

                        var fork = ParseForkData(node, dataOffset + 88, vh);
                        if(fork.LogicalSize>long.MaxValue)return false;

                        var file = new HfsPlusFileRecord
                        {
                            Cnid = cnid,
                            ParentCnid = parentCnid,
                            Name = name,
                            FullPath = name,
                            IsDirectory = false,
                            IsDeleted = false,
                            FileFlags = flags,
                            CreateTimeUtc = cTime,
                            ModifyTimeUtc = mTime,
                            AccessTimeUtc = aTime,
                            Size = (long)fork.LogicalSize,
                            DataFork = fork
                        };

                        staged.Add(file);
                    }else return false;
                }
                else if (recordType == RecordTypeFolder)
                {
                    if (dataOffset + 88 <= recordEnd)
                    {
                        uint cnid = ReadBig32(node, dataOffset + 8);
                        DateTime cTime = ParseHfsTimestamp(ReadBig32(node, dataOffset + 12));
                        DateTime mTime = ParseHfsTimestamp(ReadBig32(node, dataOffset + 16));

                        var folder = new HfsPlusFileRecord
                        {
                            Cnid = cnid,
                            ParentCnid = parentCnid,
                            Name = name,
                            FullPath = name,
                            IsDirectory = true,
                            IsDeleted = false,
                            CreateTimeUtc = cTime,
                            ModifyTimeUtc = mTime,
                            Size = 0
                        };
                        staged.Add(folder);
                    }else return false;
                }else if(recordType!=RecordTypeFolderThread&&recordType!=RecordTypeFileThread)return false;
            }
            files.AddRange(staged);
            return true;
        }

        // =========================================================================
        // Deleted & Orphan Record Carving from Node Slack / Free Space
        // =========================================================================

        public static List<HfsPlusFileRecord> CarveCatalogRecordsFromStream(Stream stream, HfsPlusVolumeHeader vh, CancellationToken ct)
        {
            var carved = new List<HfsPlusFileRecord>();
            if (stream == null || vh == null || vh.BlockSize == 0) return carved;

            // Search through the first 64 MiB of volume for orphan HFSPlusCatalogFile records (recordType 0x0002)
            byte[] block = new byte[65536];
            long maxScan = Math.Min(stream.Length, vh.PhysicalOffset + (64L * 1024 * 1024));

            for (long offset = vh.PhysicalOffset; offset < maxScan; offset += block.Length - 256)
            {
                if (ct.IsCancellationRequested) break;
                stream.Seek(offset, SeekOrigin.Begin);
                int read = stream.Read(block, 0, block.Length);
                if (read < 256) break;

                for (int pos = 0; pos <= read - 256; pos += 2)
                {
                    // Check RecordType == 0x0002 (File)
                    if (block[pos] == 0x00 && block[pos + 1] == 0x02)
                    {
                        uint cnid = ReadBig32(block, pos + 8);
                        // CNID must be valid (> 16, < 0x7FFFFFFF)
                        if (cnid >= 16 && cnid < 0x7FFFFFFFU)
                        {
                            uint createSec = ReadBig32(block, pos + 12);
                            uint modSec = ReadBig32(block, pos + 16);
                            if (createSec > 2082844800U && modSec > 2082844800U)
                            {
                                ulong logicalSize = ReadBig64(block, pos + 88);
                                if (logicalSize > 0 && logicalSize < (ulong)stream.Length)
                                {
                                    var fork = ParseForkData(block,pos+88,vh);
                                    if (ValidDirectFork(stream,vh,fork))
                                    {
                                        DateTime cTime = ParseHfsTimestamp(createSec);
                                        DateTime mTime = ParseHfsTimestamp(modSec);

                                        string cname = "HFS_CNID_" + cnid;
                                        var rec = new HfsPlusFileRecord
                                        {
                                            Cnid = cnid,
                                            Name = cname,
                                            FullPath = "$CARVED_HFS\\" + cname,
                                            IsDirectory = false,
                                            IsDeleted = true,
                                            CreateTimeUtc = cTime,
                                            ModifyTimeUtc = mTime,
                                            Size = (long)logicalSize,
                                            DataFork = fork
                                        };
                                        carved.Add(rec);
                                    }
                                }
                            }
                        }
                    }
                }
            }

            return carved;
        }

        // =========================================================================
        // File Extraction Engine
        // =========================================================================

        public static void ExtractFile(Stream diskStream, HfsPlusVolumeHeader header, HfsPlusFileRecord file, Stream outputStream)
        {
            if (file==null || file.IsDirectory || file.Size<0 || outputStream==null ||
                !outputStream.CanWrite || ReferenceEquals(diskStream,outputStream) ||
                !ValidDirectFork(diskStream,header,file.DataFork) ||
                (ulong)file.Size!=file.DataFork.LogicalSize)
                throw new InvalidDataException("HFS_DIRECT_EXTENT_MAP_UNSUPPORTED");
            // Read only logical bytes. A short read aborts rather than
            // silently splicing a later extent onto an incomplete prefix.
            // Callers must stage output and discard it if an exception occurs;
            // this Stream overload does not own publication/rename.
            byte[] buffer = new byte[65536];
            for(long logical=0;logical<file.Size;)
            {
                int wanted=(int)Math.Min(buffer.Length,file.Size-logical);
                if(!ReadForkRange(diskStream,file.DataFork,logical,buffer,wanted))
                    throw new EndOfStreamException("HFS_DIRECT_EXTENT_SHORT_READ");
                outputStream.Write(buffer,0,wanted);
                logical+=wanted;
            }
        }
    }
}
