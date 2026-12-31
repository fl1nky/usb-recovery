"""Independent Adam7 fixture writer; only synthetic files, never user media."""
from pathlib import Path
import hashlib
import io
import random
import struct
import sys
import tempfile
import unittest
import zlib

from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "helpers/recovery_engine"))
import fragmented_photos as photos

# W3C PNG 3, Figure 7 grid. The writer deliberately does not import the
# reader's pass origins, dimensions, filter logic or any of its helpers.
GRID = (
    "16462646", "77777777", "56565656", "77777777",
    "36463646", "77777777", "56565656", "77777777",
)
SIG = b"\x89PNG\r\n\x1a\n"
FMTS = {"rgb": (8, 2, 3), "rgba": (8, 6, 4), "mono": (1, 0, 1),
        "gray16": (16, 0, 1)}
CASES = (
    ("rgb", 47, 31, 7401, "idat-cut"),
    ("rgba", 35, 29, 7402, "idat-cut"),
    ("gray16", 37, 23, 7403, "idat-cut"),
    ("mono", 13, 9, 7404, "chunk-cut"),
    ("rgb", 1, 1, 7405, "chunk-cut"),
    ("rgba", 1, 17, 7406, "chunk-cut"),
    ("mono", 19, 1, 7407, "chunk-cut"),
)


def sha(body):
    return hashlib.sha256(body).hexdigest()


def chunk(kind, value):
    body = kind + value
    return struct.pack(">I", len(value)) + body + struct.pack(">I", zlib.crc32(body))


def encode(fmt, w, h, seed, *, bad=None):
    rng = random.Random(seed)
    depth, color, channels = FMTS[fmt]
    pixels = [tuple(rng.randrange(1 << depth) for _ in range(channels)) for _ in range(w * h)]
    passes = []
    for p in "1234567":
        prior = b""
        n = 0
        for y in range(h):
            values = [v for x in range(w) if GRID[y % 8][x % 8] == p for v in pixels[y*w+x]]
            if not values:
                continue
            if depth == 1:
                bits = "".join(str(v) for v in values)
                bits += "0" * (-len(bits) % 8)
                row = bytes(int(bits[i:i+8], 2) for i in range(0, len(bits), 8))
            else:
                row = b"".join(v.to_bytes(depth//8, "big") for v in values)
            # Vary row filters while keeping the independent writer compact.
            # Up resets to a virtual zero row at the start of EACH pass.
            kind = n % 3
            bpp = max(1, (depth * channels + 7) // 8)
            predictions = (bytes(len(row)), (bytes(bpp) + row)[:len(row)],
                           prior or bytes(len(row)))
            filt = bytes((sample - pred) & 255 for sample, pred in zip(row, predictions[kind]))
            passes.append(bytes([5 if bad == "late-filter" and p == "7" and n == 1 else kind]) + filt)
            prior = row
            n += 1
    rows = b"".join(passes)
    if bad == "short":
        rows = rows[:-1]
    if bad == "extra-byte":
        rows += b"\0"
    if bad == "empty-pass-filter":
        rows = rows[:len(passes[0])] + b"\0" + rows[len(passes[0]):]
    # A deterministic IDAT split inside a filter/pass segment checks that
    # verifying rows resumes at the decompressed offset, not the chunk offset.
    split = min(len(rows)-1, max(1, len(rows)//3))
    compressor = zlib.compressobj(6)
    a = compressor.compress(rows[:split]) + compressor.flush(zlib.Z_SYNC_FLUSH)
    b = compressor.compress(rows[split:]) + compressor.flush()
    header = SIG + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, depth, color, 0, 0,
                                              2 if bad == "unknown-method" else 1))
    wire = header + chunk(b"IDAT", a) + chunk(b"IDAT", b) + chunk(b"IEND", b"")
    if bad is None:
        with Image.open(io.BytesIO(wire)) as im:
            im.load()
            for y in range(h):
                for x in range(w):
                    want = pixels[y*w+x]
                    sample = im.getpixel((x, y))
                    if depth == 1:
                        sample = 1 if sample else 0
                    if not isinstance(sample, tuple):
                        sample = (sample,)
                    if sample != want:
                        raise ValueError(f"independent pixel mismatch at {x},{y}")
    return wire, len(header)


def plant(wire, cut, tail=None):
    head_at, tail_at, extra_at = 2048, 16384, 32768
    raw = bytearray(b"\x93" * (extra_at + max(len(wire), len(tail or b"")) + 4096))
    raw[head_at:head_at+cut] = wire[:cut]
    raw[tail_at:tail_at+len(wire)-cut] = wire[cut:]
    if tail:
        raw[extra_at:extra_at+len(tail)] = tail
    return bytes(raw)


class PngAdam7RecoveryTests(unittest.TestCase):
    streaming = False

    def run_pipeline(self, raw):
        temp = tempfile.TemporaryDirectory(prefix="owned-adam7-")
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        source, out = base / "image.raw", base / "out"
        source.write_bytes(raw)
        result = photos.recover(source, out, {"streaming_png": self.streaming})
        self.assertEqual(source.read_bytes(), raw)
        self.assertEqual(result["Status"], "complete")
        return out, result

    def test_exact_bytes_pixels_and_source_map(self):
        for fmt, w, h, seed, layout in CASES:
            with self.subTest(fmt=fmt, size=(w, h)):
                wire, header = encode(fmt, w, h, seed)
                cut = 512 if layout == "idat-cut" else header
                raw = plant(wire, cut)
                out, result = self.run_pipeline(raw)
                self.check_exact(out, result, raw, wire, cut)

    def check_exact(self, out, result, raw, wire, cut):
        self.assertEqual(result["Candidates"], 1)
        item, = result["Files"]
        body = (out / item["Path"]).read_bytes()
        self.assertEqual((body, item["Sha256"]), (wire, sha(wire)))
        self.assertEqual(item["Status"], "png_crc_zlib_reassembled_candidate")
        maps = []
        for off, length in ((2048, cut), (16384, len(body)-cut)):
            if length:
                maps.append((off, length))
        # Canonicalize only physically and logically adjacent extents.
        actual = []
        pos = 0
        for span in item["Extents"]:
            at, length = span["ImageOffset"], span["Length"]
            self.assertEqual(span["LogicalOffset"], pos)
            self.assertGreater(length, 0)
            self.assertEqual(raw[at:at+length], wire[pos:pos+length])
            if actual and actual[-1][0] + actual[-1][1] == at:
                actual[-1] = (actual[-1][0], actual[-1][1] + length)
            else:
                actual.append((at, length))
            pos += length
        self.assertEqual((actual, pos), (maps, len(wire)))

    def external_cases(self):
        # Preselected exhaustive ibasn* set, unmodified upstream bytes. This
        # pins originals, *not* recovery-produced exports. The two planting
        # rules are uniform and independent of recovery success.
        folder = ROOT / "tests/fixtures/adam7-pngsuite"
        hashes = {
            "ibasn0g08.png": "75387bec61ea3fe41cd25045378683ed9bcd34a5a02f7dd77da60235b28dac3b",
            "ibasn0g16.png": "dbd3442baced21b4a8fedfbb6aff4092c3ca9130c5d08ec89ce7dd8d02166139",
            "ibasn2c08.png": "67ac80581c63559889a9f5d5ba8f70ab1e77d304a2e54b916dd23953bf7d3fc7",
            "ibasn2c16.png": "7dcf933f1920c4564756596a8b2b7118d0dd4394f95173e32a79c5275e3c9d0e",
            "ibasn3p08.png": "b91d91eeee3efef90bf9a4730422c3e39a07d163afba8567ab870ab91418d1c8",
            "ibasn4a08.png": "cf7543f7077d3fab986e03b73808fe68173a56d20cf1457b50d0e4ef05391694",
            "ibasn4a16.png": "11b160d4ec5b43b430f7587bee0f01a6ec5a9087b0f611d90805dff4f9e25b8d",
            "ibasn6a08.png": "30e559de4768346e8f55b340b0f29ca17b259e2da2de614f1fb21d4f747dd396",
            "ibasn6a16.png": "35eea9e75f8a4abb003a5f6c265078ef779856c75f5d68fda26ec55f322f497d",
        }
        self.assertEqual({p.name for p in folder.glob("ibas*.png")}, set(hashes))
        for name, digest in hashes.items():
            wire = (folder / name).read_bytes()
            self.assertEqual(sha(wire), digest)
            self.assertEqual(wire[28], 1)
            with Image.open(io.BytesIO(wire)) as im:
                im.load()
            at, idats = 8, []
            while at < len(wire):
                length, kind = struct.unpack_from(">I4s", wire, at)
                if kind == b"IDAT":
                    idats.append((at, length))
                at += 12 + length
            self.assertEqual(at, len(wire))
            cuts = [idats[0][0]]
            if any(start + 8 < 512 < start + 8 + n for start, n in idats):
                cuts.append(512)
            for cut in cuts:
                yield name, wire, cut

    def test_external_pngsuite_all_nine_basic_interlaced_files(self):
        for name, wire, cut in self.external_cases():
            with self.subTest(sample=name, cut=cut):
                raw = plant(wire, cut)
                out, result = self.run_pipeline(raw)
                self.check_exact(out, result, raw, wire, cut)

    def test_limits_and_filter_boundaries(self):
        from collections import Counter
        probe = object.__new__(photos.PhotoAssembler)
        probe.skipped = Counter()
        def header(w, h, depth, color, interlace):
            return probe.header(chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, depth, color,
                                                          0, 0, interlace)))
        self.assertIsNone(header(0xffffffff, 2, 8, 2, 1))
        self.assertIsNone(header(4000, 4000, 16, 6, 1))  # decoded over 64 MiB
        self.assertIsNone(header(1, 1, 8, 2, 2))
        info = header(17, 15, 8, 2, 1)
        self.assertEqual(len(info["layout"]), 7)
        # Compare byte-by-byte against a second independent grid counter,
        # including a filter byte in a fragment which starts mid-pass.
        expected = set()
        at = 0
        for pass_no in "1234567":
            for y in range(15):
                count = sum(GRID[y % 8][x % 8] == pass_no for x in range(17))
                if count:
                    expected.add(at)
                    at += 1 + 3 * count
        self.assertEqual(at, info["expected"])
        for off in range(at):
            self.assertEqual(probe.valid_filters(info["layout"], off, b"\x05"), off not in expected)
            self.assertTrue(probe.valid_filters(info["layout"], off, b"\x04"))

    def test_invalid_streams_do_not_publish(self):
        cases = (("rgb", 17, 17, "late-filter"), ("rgb", 17, 17, "short"),
                 ("rgb", 17, 17, "extra-byte"), ("rgb", 17, 17, "unknown-method"),
                 ("mono", 1, 1, "empty-pass-filter"))
        for fmt, w, h, bad in cases:
            with self.subTest(bad=bad):
                wire, cut = encode(fmt, w, h, 672, bad=bad)
                out, result = self.run_pipeline(plant(wire, cut))
                self.assertEqual(result["Candidates"], 0)
                self.assertFalse(list(out.glob("*.png")))

    def test_ambiguous_distinct_compatible_streams_do_not_publish(self):
        wire, cut = encode("rgb", 13, 11, 13)
        other, _ = encode("rgb", 13, 11, 14)
        self.assertEqual(wire[:cut], other[:cut])
        self.assertNotEqual(sha(wire), sha(other))
        out, result = self.run_pipeline(plant(wire, cut, other[cut:]))
        self.assertEqual(result["Candidates"], 0)
        self.assertGreater(result["Skipped"].get("png_ambiguous", 0), 0)
        self.assertFalse(list(out.glob("*.png")))


class PngAdam7StreamingTests(PngAdam7RecoveryTests):
    streaming = True


def compare_baseline():
    """Frozen baseline of the changed module vs working module, shared dependencies."""
    import importlib.util
    import subprocess
    base = "6e71d05d9a0f4577adad4e0f29df313ff585aee2"
    cases = PngAdam7RecoveryTests()
    with tempfile.TemporaryDirectory(prefix="owned-adam7-before-after-") as directory:
        root = Path(directory)
        old_file = root / "adam7_before.py"
        old_file.write_bytes(subprocess.check_output(
            ["git", "show", base + ":helpers/recovery_engine/fragmented_photos.py"], cwd=ROOT, timeout=30))
        spec = importlib.util.spec_from_file_location("adam7_before", old_file)
        old = importlib.util.module_from_spec(spec)
        # recover() fingerprints the loaded helper and its dependencies.
        sys.modules[spec.name] = old
        spec.loader.exec_module(old)
        for label, module in (("before@" + base[:7], old), ("working", photos)):
            exact = total = wrong = 0
            for name, wire, cut in cases.external_cases():
                raw = plant(wire, cut)
                dest = root / label / (name + "-" + str(cut))
                dest.mkdir(parents=True)
                source = dest / "input.raw"
                source.write_bytes(raw)
                out = dest / "out"
                result = module.recover(source, out)
                cases.assertEqual(result["Status"], "complete")
                cases.assertEqual(source.read_bytes(), raw)
                bodies = [(out / item["Path"]).read_bytes() for item in result["Files"]]
                if wire in bodies:
                    exact += 1
                wrong += sum(body != wire for body in bodies)
                total += 1
            print(f"{label}: {exact}/{total} exact placements; {wrong} nonmatching reports")


if __name__ == "__main__":
    if sys.argv[1:] == ["--compare-baseline"]:
        compare_baseline()
    else:
        unittest.main()
