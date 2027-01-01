using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Text;
using System.Threading;

namespace UsbRecovery
{
    // Experimental, read-only consumer of the complete current Build JSON schema.
    // No disk access, cache creation or cursor-based restart. A caller owns the stream
    // exclusively from byte 0 and must discard ALL callbacks if Read does not return.
    internal static class CatalogJsonReader
    {
        internal const int ParserVersion = 1;
        internal const int MaximumInputBytes = 256 * 1024 * 1024;
        internal const int MaximumCandidates = 100000;
        internal const int MaximumDepth = 64;

        // A callback receives a NEW encoded row, its zero-based ordinal and the
        // physical UTF-8 byte interval [start,end), including the two braces but
        // excluding surrounding whitespace and delimiters. Bytes prefetched from
        // a stream do not count as consumed. A span is not a trusted checkpoint.
        // On success the return value is Candidates, not the unique row count.
        internal static int Read(Stream input, Action<int,long,long,byte[]> onProvisionalRow,
                                 CancellationToken cancel)
        {
            if (input == null) throw new ArgumentNullException("input");
            if (onProvisionalRow == null) throw new ArgumentNullException("onProvisionalRow");
            if (!input.CanRead) throw new ArgumentException("Expected a readable stream.", "input");
            cancel.ThrowIfCancellationRequested();
            if (input.CanSeek)
            {
                if (input.Position != 0) throw new ArgumentException("Expected byte zero.", "input");
                if (input.Length > MaximumInputBytes) throw new InvalidDataException("Catalogue JSON exceeds 256 MiB.");
            }
            return new Reader(input, cancel).Document(onProvisionalRow);
        }

        // Explicit v1 field lists. A typo, unknown key, case change or partial
        // object cannot become default(false/0/null). Reflection only assigns a
        // pre-resolved field on one of these four exact types: the input cannot
        // name a CLR type, invoke a setter or select a deserialization converter.
        sealed class Member
        {
            internal readonly FieldInfo Field;
            internal readonly uint Bit;
            internal Member(FieldInfo field, int n) { Field = field; Bit = 1u << n; }
        }

        sealed class Shape
        {
            internal readonly Dictionary<string, Member> Fields =
                new Dictionary<string, Member>(StringComparer.Ordinal);
            internal readonly uint All;
            internal Shape(Type type, string names)
            {
                string[] expected = names.Split(' ');
                const BindingFlags flags = BindingFlags.Public | BindingFlags.Instance | BindingFlags.DeclaredOnly;
                if (expected.Length > 31 || type.GetFields(flags).Length != expected.Length)
                    throw new InvalidOperationException("Catalogue model changed; review JSON import schema.");
                for (int i = 0; i < expected.Length; i++)
                {
                    FieldInfo field = type.GetField(expected[i], flags);
                    if (field == null) throw new InvalidOperationException("Missing catalogue model field: " + expected[i]);
                    Fields.Add(expected[i], new Member(field, i));
                }
                All = (1u << expected.Length) - 1u;
            }
        }

        static readonly Dictionary<Type,Shape> Shapes = new Dictionary<Type,Shape> {
            { typeof(RecoveredItem), new Shape(typeof(RecoveredItem),
                "Name Path Extension Category Method Status Sha256 Note Quality QualityLabel IntegrityDetail " +
                "OriginalPath OriginalPathStatus OriginalPathEvidence SourceCandidatePath SourceVolumeOffset OriginalLocations " +
                "SourceOffset UnreadBytes SourceRanges SourceRangeAlternatives SourceMapGroups SourceMapGroupsLimited SourceMapGroupsOmitted Bytes Copies") },
            { typeof(OriginalLocation), new Shape(typeof(OriginalLocation),
                "Path Status Evidence CandidatePath FileSystem VolumeId SnapshotId CheckpointId VolumeOffset Components") },
            { typeof(FileExtent), new Shape(typeof(FileExtent), "Offset Length") },
            { typeof(SourceMapGroup), new Shape(typeof(SourceMapGroup),
                "SourceCandidatePath SourceSha256 VerificationStatus Note SourceBytes SourceScopeVerified MappingComplete Maps") }
        };

        sealed class Reader
        {
            readonly Stream source;
            readonly CancellationToken cancel;
            readonly byte[] buffer = new byte[8192];
            int pos, count;
            long offset, rowStart = -1;
            int rows, candidates, declared = -1;
            bool eof;

            internal Reader(Stream source, CancellationToken cancel)
            { this.source = source; this.cancel = cancel; }

            InvalidDataException Bad(string reason)
            { return new InvalidDataException("Catalogue JSON at byte " + offset + ": " + reason); }

            int Peek()
            {
                if (pos == count)
                {
                    if (eof) return -1;
                    cancel.ThrowIfCancellationRequested();
                    // One extra byte is enough to detect an oversized nonseekable stream.
                    int ask = (int)Math.Min(buffer.Length, MaximumInputBytes - offset + 1);
                    count = source.Read(buffer, 0, ask);
                    pos = 0;
                    if (count < 0 || count > ask) throw new IOException("Invalid stream read count.");
                    if (offset + count > MaximumInputBytes) throw Bad("input byte limit exceeded");
                    if (count == 0) { eof = true; return -1; }
                }
                return buffer[pos];
            }

            int Take()
            {
                int c = Peek();
                if (c < 0) throw Bad("unexpected EOF");
                if (rowStart >= 0 && offset - rowStart >= CatalogRowStore.MaximumRowBytes)
                    throw Bad("raw item exceeds byte limit");
                pos++; offset++; return c;
            }

            bool Eat(int c) { if (Peek() != c) return false; Take(); return true; }
            void Expect(int c) { if (!Eat(c)) throw Bad("unexpected token"); }
            void Space()
            {
                int c;
                while ((c = Peek()) == 32 || c == 9 || c == 10 || c == 13) Take();
            }

            void Literal(string text)
            { foreach (char ch in text) Expect(ch); }

            int Hex4()
            {
                int v = 0;
                for (int i = 0; i < 4; i++)
                {
                    int c = Take();
                    if (c >= '0' && c <= '9') c -= '0';
                    else if (c >= 'a' && c <= 'f') c = c - 'a' + 10;
                    else if (c >= 'A' && c <= 'F') c = c - 'A' + 10;
                    else throw Bad("invalid hex escape");
                    v = v * 16 + c;
                }
                return v;
            }

            int Escape()
            {
                switch (Take())
                {
                    case '"': return '"'; case '\\': return '\\'; case '/': return '/';
                    case 'b': return 8; case 'f': return 12; case 'n': return 10;
                    case 'r': return 13; case 't': return 9;
                    case 'u':
                        int hi = Hex4();
                        if (hi < 0xd800 || hi > 0xdfff) return hi;
                        if (hi >= 0xdc00) throw Bad("unpaired low surrogate");
                        Expect('\\'); Expect('u');
                        int lo = Hex4();
                        if (lo < 0xdc00 || lo > 0xdfff) throw Bad("unpaired high surrogate");
                        return 0x10000 + ((hi - 0xd800) << 10) + lo - 0xdc00;
                    default: throw Bad("invalid string escape");
                }
            }

            int UnicodeScalar(int first)
            {
                int n, v, min;
                if (first >= 0xc2 && first <= 0xdf) { n = 1; v = first & 31; min = 0x80; }
                else if (first >= 0xe0 && first <= 0xef) { n = 2; v = first & 15; min = 0x800; }
                else if (first >= 0xf0 && first <= 0xf4) { n = 3; v = first & 7; min = 0x10000; }
                else throw Bad("invalid UTF-8 lead byte");
                for (int i = 0; i < n; i++)
                {
                    int c = Take();
                    if ((c & 0xc0) != 0x80) throw Bad("invalid UTF-8 continuation");
                    v = (v << 6) | (c & 63);
                }
                if (v < min || v > 0x10ffff || (v >= 0xd800 && v <= 0xdfff))
                    throw Bad("invalid UTF-8 scalar");
                return v;
            }

            string Text()
            {
                Expect('"');
                var s = new StringBuilder();
                int bytes = 0;
                while (true)
                {
                    int c = Take();
                    if (c == '"') return s.ToString();
                    if (c < 32) throw Bad("unescaped control in string");
                    if (c == '\\') c = Escape();
                    else if (c >= 128) c = UnicodeScalar(c);
                    bytes += c < 0x80 ? 1 : c < 0x800 ? 2 : c < 0x10000 ? 3 : 4;
                    if (bytes > CatalogMetadataAdapter.MaximumStringBytes) throw Bad("decoded string exceeds 64 KiB");
                    if (c <= 0xffff) s.Append((char)c);
                    else
                    {
                        c -= 0x10000;
                        s.Append((char)(0xd800 + (c >> 10)));
                        s.Append((char)(0xdc00 + (c & 1023)));
                    }
                }
            }

            static bool Digit(int c) { return c >= '0' && c <= '9'; }
            long Integer(long max)
            {
                int c = Peek();
                if (!Digit(c)) throw Bad("expected a nonnegative integer");
                if (Eat('0'))
                {
                    if (Digit(Peek())) throw Bad("leading zero in integer");
                    return 0;
                }
                long value = 0;
                while (Digit(c = Peek()))
                {
                    int digit = c - '0';
                    if (value > (max - digit) / 10) throw Bad("integer outside schema bounds");
                    value = value * 10 + digit;
                    Take();
                }
                return value;
            }

            object Value(Type type, int depth, bool allowNullList)
            {
                if (depth > MaximumDepth) throw Bad("excessive nesting");
                if (Peek() == 'n')
                {
                    if (type != typeof(string) && type != typeof(long?) && !allowNullList)
                        throw Bad("unexpected null");
                    Literal("null"); return null;
                }
                if (type == typeof(string)) return Text();
                if (type == typeof(int)) return (int)Integer(Int32.MaxValue);
                if (type == typeof(long) || type == typeof(long?)) return Integer(Int64.MaxValue);
                if (type == typeof(bool))
                {
                    if (Peek() == 't') { Literal("true"); return true; }
                    Literal("false"); return false;
                }

                Shape shape;
                if (Shapes.TryGetValue(type, out shape))
                {
                    Expect('{'); Space();
                    uint seen = 0;
                    object obj = Activator.CreateInstance(type);
                    do
                    {
                        string name = Text();
                        Member m;
                        if (!shape.Fields.TryGetValue(name, out m)) throw Bad("unknown member");
                        if ((seen & m.Bit) != 0) throw Bad("duplicate member");
                        seen |= m.Bit;
                        Space(); Expect(':'); Space();
                        object value = Value(m.Field.FieldType, depth + 1,
                                             type == typeof(OriginalLocation) && name == "Components");
                        m.Field.SetValue(obj, value);
                        Space();
                        if (Eat('}')) break;
                        Expect(','); Space();
                    } while (true);
                    if (seen != shape.All) throw Bad("missing member");
                    return obj;
                }
                if (type.IsGenericType && type.GetGenericTypeDefinition() == typeof(List<>))
                {
                    Expect('['); Space();
                    IList list = (IList)Activator.CreateInstance(type);
                    Type element = type.GetGenericArguments()[0];
                    if (!Eat(']'))
                    {
                        do
                        {
                            if (list.Count == CatalogMetadataAdapter.MaximumListEntries)
                                throw Bad("too many list elements");
                            list.Add(Value(element, depth + 1, false));
                            Space();
                            if (Eat(']')) break;
                            Expect(','); Space();
                        } while (true);
                    }
                    return list;
                }
                throw new InvalidOperationException("Unsupported catalogue field type.");
            }

            void Items(Action<int,long,long,byte[]> emit)
            {
                Expect('['); Space();
                if (Eat(']')) return;
                do
                {
                    cancel.ThrowIfCancellationRequested();
                    if (rows == MaximumCandidates) throw Bad("too many rows");
                    long start = rowStart = offset;
                    var row = (RecoveredItem)Value(typeof(RecoveredItem), 2, false);
                    long end = offset;
                    rowStart = -1;
                    int additional = 1 + row.Copies.Count;
                    if (candidates > MaximumCandidates - additional ||
                        (declared >= 0 && candidates + additional > declared))
                        throw Bad("too many candidates including copies");
                    candidates += additional;
                    byte[] encoded = CatalogMetadataAdapter.Encode(row);
                    Space();
                    int separator = Peek();
                    if (separator != ']' && separator != ',') throw Bad("invalid item terminator");
                    cancel.ThrowIfCancellationRequested();
                    emit(rows++, start, end, encoded);
                    cancel.ThrowIfCancellationRequested();
                    Take(); Space();
                    if (separator == ']') break;
                } while (true);
            }

            internal int Document(Action<int,long,long,byte[]> emit)
            {
                if (Eat(0xef)) { Expect(0xbb); Expect(0xbf); }
                Space(); Expect('{'); Space();
                bool itemsSeen = false;
                do
                {
                    string key = Text();
                    Space(); Expect(':'); Space();
                    if (key == "Candidates" && declared < 0) declared = (int)Integer(MaximumCandidates);
                    else if (key == "Items" && !itemsSeen) { itemsSeen = true; Items(emit); }
                    else throw Bad("unknown or repeated envelope member");
                    Space();
                    if (Eat('}')) break;
                    Expect(','); Space();
                } while (true);
                Space();
                if (Peek() >= 0) throw Bad("trailing bytes");
                if (!itemsSeen || declared < 0 || declared != candidates)
                    throw Bad("missing envelope or candidate count mismatch");
                cancel.ThrowIfCancellationRequested();
                return candidates;
            }
        }
    }
}
