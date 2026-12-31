using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace UsbRecovery
{
    // Experimental immutable row-byte store. It has no RecoveryCatalog/UI
    // dependency and knows nothing about the caller's row schema. The caller
    // must bind these bytes to an independently known source/settings identity
    // and validate the metadata schema before treating them as recovery evidence.
    internal sealed class CatalogRowStore : IDisposable
    {
        internal const string FileName = "catalog-rows.v1";
        internal const int MaximumRows = 1000000, MaximumRowBytes = 1024 * 1024;
        internal const int MaximumPageRows = 100, MaximumPageBytes = 16 * 1024 * 1024;
        internal const long MaximumStoreBytes = 512L * 1024 * 1024;
        const int HeaderBytes = 160, EntryBytes = 48, BufferBytes = 64 * 1024;
        static readonly byte[] Magic = Encoding.ASCII.GetBytes("URCATROW");

        readonly int rowCount;
        readonly long indexStart, storeLength;
        readonly object gate = new object();
        FileStream input;

        CatalogRowStore(FileStream stream, int rows, long index, long length)
        {
            input = stream; rowCount = rows; indexStart = index; storeLength = length;
        }

        internal int Count { get { return rowCount; } }

        static string CheckedDirectory(string directory)
        {
            if (String.IsNullOrWhiteSpace(directory))
                throw new ArgumentException("Expected an existing local catalogue directory.", "directory");
            string full = Path.GetFullPath(directory);
            // This prototype is a local regular-file store, not a network or
            // device-path reader. The shared source guard rejects reparse paths.
            if (full.StartsWith(@"\\", StringComparison.Ordinal) || !Directory.Exists(full))
                throw new IOException("Catalogue directory is not available as a local directory.");
            SourcePaths.NoLinks(full);
            return full;
        }

        static byte[] Binding(string text)
        {
            if (text == null || text.Length != 64)
                throw new ArgumentException("Catalogue binding must be a SHA-256 hex digest.", "bindingSha256");
            var result = new byte[32];
            for (int i = 0; i < result.Length; i++)
            {
                int a = Hex(text[2 * i]), b = Hex(text[2 * i + 1]);
                if (a < 0 || b < 0)
                    throw new ArgumentException("Catalogue binding must be a SHA-256 hex digest.", "bindingSha256");
                result[i] = (byte)((a << 4) | b);
            }
            return result;
        }

        static int Hex(char c)
        {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        }

        // All integer fields are explicitly little-endian. No untrusted
        // field is used as an allocation size before range validation.
        static void Put32(byte[] bytes, int at, int value)
        {
            unchecked { for (int i = 0; i < 4; i++) bytes[at + i] = (byte)((uint)value >> (8 * i)); }
        }
        static void Put64(byte[] bytes, int at, long value)
        {
            unchecked { for (int i = 0; i < 8; i++) bytes[at + i] = (byte)((ulong)value >> (8 * i)); }
        }
        static int Get32(byte[] bytes, int at)
        {
            uint result = 0;
            for (int i = 0; i < 4; i++) result |= (uint)bytes[at + i] << (8 * i);
            return unchecked((int)result);
        }
        static long Get64(byte[] bytes, int at)
        {
            ulong result = 0;
            for (int i = 0; i < 8; i++) result |= (ulong)bytes[at + i] << (8 * i);
            return unchecked((long)result);
        }
        static bool EqualBytes(byte[] a, int at, byte[] b)
        {
            int difference = 0;
            for (int i = 0; i < b.Length; i++) difference |= a[at + i] ^ b[i];
            return difference == 0;
        }
        static bool Zeros(byte[] bytes, int at, int length)
        {
            for (int i = at; i < at + length; i++) if (bytes[i] != 0) return false;
            return true;
        }

        static void ReadExactly(Stream stream, byte[] buffer, int start, int length, CancellationToken cancel)
        {
            while (length != 0)
            {
                cancel.ThrowIfCancellationRequested();
                int n = stream.Read(buffer, start, Math.Min(length, BufferBytes));
                if (n <= 0) throw new InvalidDataException("Catalogue data is truncated.");
                start += n; length -= n;
            }
        }

        static void WriteExactly(Stream stream, byte[] buffer, CancellationToken cancel)
        {
            for (int offset = 0; offset < buffer.Length;)
            {
                cancel.ThrowIfCancellationRequested();
                int n = Math.Min(buffer.Length - offset, BufferBytes);
                stream.Write(buffer, offset, n);
                offset += n;
            }
        }

        static void RemoveOwnedTemp(string path, ref bool owned)
        {
            if (!owned) return;
            SourcePaths.NoLinks(path);
            // A directory or reparse point is never an owned temp payload.
            if (File.Exists(path)) File.Delete(path);
            owned = false;
        }

        static void CleanupAfterFailure(string path, ref bool owned)
        {
            if (!owned) return;
            // Do not conceal the original IO/cancellation error. A failed
            // cleanup can leave an unmistakable .partial, never a final file.
            try { RemoveOwnedTemp(path, ref owned); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }

        static void RejectExisting(string path)
        {
            SourcePaths.NoLinks(path);
            if (File.Exists(path) || Directory.Exists(path))
                throw new IOException("An immutable catalogue already exists; choose a different directory.");
        }

        // The iterable is consumed once and not retained. A fresh copy of the
        // current row is hashed and written so the stored digest describes its
        // exact bytes. Cancellation is cooperative, including between rows
        // and bounded IO blocks; the producer must not block indefinitely.
        internal static void WriteNew(string directory, string bindingSha256, IEnumerable<byte[]> rows, CancellationToken cancel)
        {
            if (rows == null) throw new ArgumentNullException("rows");
            cancel.ThrowIfCancellationRequested();
            string root = CheckedDirectory(directory);
            byte[] binding = Binding(bindingSha256);
            string final = Path.Combine(root, FileName);
            RejectExisting(final);
            string nonce = Guid.NewGuid().ToString("N");
            string dataPath = Path.Combine(root, ".catalog-data-" + nonce + ".partial");
            string entriesPath = Path.Combine(root, ".catalog-index-" + nonce + ".partial");
            bool ownData = false, ownEntries = false;
            try
            {
                using (var data = new FileStream(dataPath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, BufferBytes))
                {
                    ownData = true;
                    using (var index = new FileStream(entriesPath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, BufferBytes))
                    {
                        ownEntries = true;
                        using (var sha = SHA256.Create())
                        {
                            data.Write(new byte[HeaderBytes], 0, HeaderBytes);
                            int written = 0;
                            var entry = new byte[EntryBytes];
                            foreach (var provided in rows)
                            {
                                cancel.ThrowIfCancellationRequested();
                                if (provided == null || provided.Length == 0 || provided.Length > MaximumRowBytes)
                                    throw new InvalidDataException("Catalogue row is empty or exceeds its bound.");
                                if (written >= MaximumRows ||
                                    data.Position + provided.Length + (long)(written + 1) * EntryBytes > MaximumStoreBytes)
                                    throw new InvalidDataException("Catalogue store exceeds its row or byte bound.");

                                var row = (byte[])provided.Clone();
                                long offset = data.Position;
                                byte[] digest = sha.ComputeHash(row);
                                cancel.ThrowIfCancellationRequested();
                                WriteExactly(data, row, cancel);
                                Put64(entry, 0, offset);
                                Put32(entry, 8, row.Length);
                                Put32(entry, 12, 0);
                                Buffer.BlockCopy(digest, 0, entry, 16, 32);
                                index.Write(entry, 0, EntryBytes);
                                written++;
                            }
                            cancel.ThrowIfCancellationRequested();
                            long indexOffset = data.Position;
                            long expectedIndexBytes = (long)written * EntryBytes;
                            index.Flush();
                            if (index.Length != expectedIndexBytes)
                                throw new IOException("Catalogue temporary index length changed.");
                            index.Position = 0;
                            sha.Initialize();
                            byte[] block = new byte[BufferBytes];
                            long remaining = expectedIndexBytes;
                            while (remaining > 0)
                            {
                                cancel.ThrowIfCancellationRequested();
                                int n = (int)Math.Min(remaining, block.Length);
                                ReadExactly(index, block, 0, n, cancel);
                                sha.TransformBlock(block, 0, n, block, 0);
                                data.Write(block, 0, n);
                                remaining -= n;
                            }
                            sha.TransformFinalBlock(new byte[0], 0, 0);
                            byte[] indexDigest = sha.Hash;
                            cancel.ThrowIfCancellationRequested();
                            long length = data.Position;

                            var header = new byte[HeaderBytes];
                            Buffer.BlockCopy(Magic, 0, header, 0, 8);
                            Put32(header, 8, 1); Put32(header, 12, HeaderBytes);
                            Put64(header, 16, written); Put64(header, 24, HeaderBytes);
                            Put64(header, 32, indexOffset); Put64(header, 40, length);
                            Put32(header, 48, EntryBytes); Put32(header, 52, MaximumRowBytes);
                            Buffer.BlockCopy(binding, 0, header, 56, 32);
                            Buffer.BlockCopy(indexDigest, 0, header, 88, 32);
                            sha.Initialize();
                            byte[] headerDigest = sha.ComputeHash(header, 0, 120);
                            Buffer.BlockCopy(headerDigest, 0, header, 120, 32);
                            data.Position = 0; data.Write(header, 0, HeaderBytes);
                            data.Flush(true);
                        }
                    }
                }
                // Remove the independent scratch index before publication.
                // No work after a successful rename can turn success into a
                // cancellation/failure. Same-directory Move never overwrites.
                RemoveOwnedTemp(entriesPath, ref ownEntries);
                cancel.ThrowIfCancellationRequested();
                SourcePaths.NoLinks(root);
                SourcePaths.NoLinks(dataPath);
                RejectExisting(final);
                cancel.ThrowIfCancellationRequested();
                File.Move(dataPath, final);
                ownData = false;
            }
            finally
            {
                CleanupAfterFailure(entriesPath, ref ownEntries);
                CleanupAfterFailure(dataPath, ref ownData);
            }
        }

        // Opening validates the complete header and index in bounded memory.
        // Payload bytes are checked when their page is requested (not a claim
        // that all file contents were re-read on open). Read sharing excludes
        // writers and replacement while this immutable snapshot is open.
        internal static CatalogRowStore Open(string directory, string bindingSha256, CancellationToken cancel)
        {
            cancel.ThrowIfCancellationRequested();
            byte[] binding = Binding(bindingSha256);
            string path = Path.Combine(CheckedDirectory(directory), FileName);
            SourcePaths.NoLinks(path);
            var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, BufferBytes);
            try
            {
                long length = file.Length;
                if (length < HeaderBytes || length > MaximumStoreBytes)
                    throw new InvalidDataException("Catalogue length is outside its bound.");
                var header = new byte[HeaderBytes];
                ReadExactly(file, header, 0, HeaderBytes, cancel);
                using (var sha = SHA256.Create())
                {
                    if (!EqualBytes(header, 0, Magic) || Get32(header, 8) != 1 ||
                        Get32(header, 12) != HeaderBytes || Get64(header, 24) != HeaderBytes ||
                        Get32(header, 48) != EntryBytes || Get32(header, 52) != MaximumRowBytes ||
                        !Zeros(header, 152, 8) || !EqualBytes(header, 120, sha.ComputeHash(header, 0, 120)) ||
                        !EqualBytes(header, 56, binding))
                        throw new InvalidDataException("Catalogue version, header integrity or binding is invalid.");

                    long rows = Get64(header, 16), index = Get64(header, 32);
                    if (rows < 0 || rows > MaximumRows || Get64(header, 40) != length ||
                        index < HeaderBytes || index > length || length - index != rows * EntryBytes)
                        throw new InvalidDataException("Catalogue header count or index dimensions are invalid.");

                    file.Position = index;
                    sha.Initialize();
                    long nextOffset = HeaderBytes;
                    var record = new byte[EntryBytes];
                    for (int i = 0; i < (int)rows; i++)
                    {
                        cancel.ThrowIfCancellationRequested();
                        ReadExactly(file, record, 0, EntryBytes, cancel);
                        long offset = Get64(record, 0);
                        int size = Get32(record, 8);
                        if (!ValidRecord(record, 0, index) || offset != nextOffset)
                            throw new InvalidDataException("Catalogue index has an invalid or overlapping row.");
                        nextOffset += size;
                        sha.TransformBlock(record, 0, EntryBytes, record, 0);
                    }
                    sha.TransformFinalBlock(new byte[0], 0, 0);
                    if (nextOffset != index || file.Length != length || !EqualBytes(header, 88, sha.Hash))
                        throw new InvalidDataException("Catalogue index hash or boundary changed.");
                    cancel.ThrowIfCancellationRequested();
                    return new CatalogRowStore(file, (int)rows, index, length);
                }
            }
            catch
            {
                file.Dispose();
                throw;
            }
        }

        static bool ValidRecord(byte[] bytes, int at, long index)
        {
            long offset = Get64(bytes, at);
            int size = Get32(bytes, at + 8);
            return offset >= HeaderBytes && offset <= index && size > 0 && size <= MaximumRowBytes &&
                size <= index - offset && Get32(bytes, at + 12) == 0;
        }

        internal byte[][] ReadPage(int start, int count, CancellationToken cancel)
        {
            if (start < 0 || start > rowCount) throw new ArgumentOutOfRangeException("start");
            if (count < 0 || count > MaximumPageRows || count > rowCount - start)
                throw new ArgumentOutOfRangeException("count");
            cancel.ThrowIfCancellationRequested();
            lock (gate)
            {
                if (input == null) throw new ObjectDisposedException("CatalogRowStore");
                if (input.Length != storeLength) throw new InvalidDataException("Catalogue length changed.");
                var result = new byte[count][];
                var entries = new byte[count * EntryBytes];
                input.Position = indexStart + (long)start * EntryBytes;
                ReadExactly(input, entries, 0, entries.Length, cancel);
                long total = 0, next = -1;
                // Validate and cap the complete requested page before reading or
                // allocating any payload; a failed page never returns partial rows.
                for (int i = 0; i < count; i++)
                {
                    int at = i * EntryBytes;
                    long offset = Get64(entries, at);
                    int size = Get32(entries, at + 8);
                    if (!ValidRecord(entries, at, indexStart) ||
                        (i == 0 && start == 0 && offset != HeaderBytes) ||
                        (i > 0 && offset != next))
                        throw new InvalidDataException("Catalogue page index is invalid.");
                    next = offset + size;
                    total += size;
                    if (total > MaximumPageBytes)
                        throw new InvalidDataException("Catalogue page exceeds its byte bound.");
                }
                if (count > 0 && start + count == rowCount && next != indexStart)
                    throw new InvalidDataException("Catalogue page end differs from its index.");
                using (var sha = SHA256.Create())
                {
                    for (int i = 0; i < count; i++)
                    {
                        cancel.ThrowIfCancellationRequested();
                        int at = i * EntryBytes;
                        int size = Get32(entries, at + 8);
                        var row = new byte[size];
                        input.Position = Get64(entries, at);
                        ReadExactly(input, row, 0, size, cancel);
                        if (!EqualBytes(entries, at + 16, sha.ComputeHash(row)))
                            throw new InvalidDataException("Catalogue row hash mismatch.");
                        result[i] = row;
                    }
                }
                if (input.Length != storeLength) throw new InvalidDataException("Catalogue length changed.");
                cancel.ThrowIfCancellationRequested();
                return result;
            }
        }

        public void Dispose()
        {
            lock (gate)
            {
                var file = input;
                input = null;
                if (file != null) file.Dispose();
            }
        }
    }
}
