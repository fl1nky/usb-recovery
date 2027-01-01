using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace UsbRecovery
{
    // Experimental identity for phase A (a completed files-index.json), not a
    // JSON parser, evidence authenticator or persisted checkpoint. No path is
    // opened here. The caller must own the session lock, select a regular
    // no-links local file, deny shared writes/deletes and use the SAME held
    // read-only stream for capture, parsing and final verification.
    internal sealed class CatalogImportBinding
    {
        internal const int Version = 1, ParserVersion = CatalogJsonReader.ParserVersion;
        internal const long MaximumJsonBytes = CatalogJsonReader.MaximumInputBytes;
        const int BufferBytes = 64 * 1024;
        static readonly byte[] Domain = Encoding.ASCII.GetBytes("USBRecovery/CatalogImportBinding/v1\0");
        static readonly byte[] Empty = new byte[0];

        internal readonly long JsonBytes;
        internal readonly string JsonSha256, GenerationSha256;

        CatalogImportBinding(long bytes, string json, string generation)
        { JsonBytes = bytes; JsonSha256 = json; GenerationSha256 = generation; }

        static int Nibble(char c)
        {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        }

        static byte[] Digest(string text, string name)
        {
            if (text == null || text.Length != 64) throw new ArgumentException("Expected 64 hexadecimal SHA-256 digits.", name);
            byte[] result = new byte[32];
            for (int i = 0; i < result.Length; ++i)
            {
                int high = Nibble(text[2*i]), low = Nibble(text[2*i+1]);
                if (high < 0 || low < 0) throw new ArgumentException("Invalid SHA-256 digit.", name);
                result[i] = (byte)((high << 4) | low);
            }
            return result;
        }

        static string Hex(byte[] value)
        { return BitConverter.ToString(value).Replace("-", "").ToLowerInvariant(); }

        // Reads the COMPLETE raw byte representation (BOM/whitespace included).
        // Input is left open, positioned at zero on success. On failure its
        // position is unspecified; a partial result is never returned.
        internal static CatalogImportBinding Capture(Stream input, long sourceBytes, string sourceSha256,
            string settingsSha256, string evidenceSha256, CancellationToken cancel)
        {
            cancel.ThrowIfCancellationRequested();
            if (input == null) throw new ArgumentNullException("input");
            if (!input.CanRead || !input.CanSeek || input.CanWrite)
                throw new ArgumentException("Expected a read-only, seekable catalogue stream.", "input");
            if (sourceBytes <= 0) throw new ArgumentOutOfRangeException("sourceBytes");
            byte[] source = Digest(sourceSha256, "sourceSha256");
            byte[] settings = Digest(settingsSha256, "settingsSha256");
            byte[] evidence = Digest(evidenceSha256, "evidenceSha256");
            long length = input.Length;
            if (length <= 0 || length > MaximumJsonBytes) throw new InvalidDataException("Raw catalogue length outside supported bounds.");
            if (input.Seek(0, SeekOrigin.Begin) != 0) throw new IOException("Cannot rewind catalogue.");
            byte[] buffer = new byte[BufferBytes], json;
            using (SHA256 sha = SHA256.Create())
            {
                long remaining = length;
                while (remaining > 0)
                {
                    cancel.ThrowIfCancellationRequested();
                    int limit = (int)Math.Min(remaining, buffer.Length);
                    int n = input.Read(buffer, 0, limit);
                    cancel.ThrowIfCancellationRequested();
                    if (n <= 0 || n > limit) throw new InvalidDataException("Raw catalogue changed length while reading.");
                    sha.TransformBlock(buffer, 0, n, buffer, 0);
                    remaining -= n;
                }
                cancel.ThrowIfCancellationRequested();
                if (input.ReadByte() != -1 || input.Position != length || input.Length != length)
                    throw new InvalidDataException("Raw catalogue length mismatch at EOF.");
                cancel.ThrowIfCancellationRequested();
                sha.TransformFinalBlock(Empty, 0, 0);
                json = sha.Hash;
            }

            // Canonical v1 byte layout (no locale, BOM or delimiters between
            // values): fixed ASCII domain with NUL; 3 LE int32 version numbers;
            // LE int64 source length; 3 binary SHA-256 digests in listed order;
            // LE int64 JSON length; 32-byte SHA-256 of exact JSON bytes.
            string generation;
            using (var preimage = new MemoryStream(256))
            using (var writer = new BinaryWriter(preimage))
            using (SHA256 sha = SHA256.Create())
            {
                writer.Write(Domain);
                writer.Write(Version); writer.Write(ParserVersion); writer.Write(CatalogMetadataAdapter.SchemaVersion);
                writer.Write(sourceBytes); writer.Write(source); writer.Write(settings); writer.Write(evidence);
                writer.Write(length); writer.Write(json);
                writer.Flush(); preimage.Position = 0;
                generation = Hex(sha.ComputeHash(preimage));
            }
            if (input.Seek(0, SeekOrigin.Begin) != 0) throw new IOException("Cannot rewind catalogue.");
            cancel.ThrowIfCancellationRequested();
            return new CatalogImportBinding(length, Hex(json), generation);
        }

        // For resume/final verification, supply the independently saved
        // generation AND freshly verified source size and manifest digests.
        // Never trust a generation or replacement provenance from the row data.
        internal static CatalogImportBinding Verify(Stream input, long sourceBytes, string sourceSha256,
            string settingsSha256, string evidenceSha256, string expectedGenerationSha256, CancellationToken cancel)
        {
            cancel.ThrowIfCancellationRequested();
            Digest(expectedGenerationSha256, "expectedGenerationSha256");
            CatalogImportBinding actual = Capture(input, sourceBytes, sourceSha256, settingsSha256, evidenceSha256, cancel);
            if (!String.Equals(expectedGenerationSha256, actual.GenerationSha256, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Completed catalogue or source/settings/evidence identity changed.");
            cancel.ThrowIfCancellationRequested();
            return actual;
        }
    }
}
