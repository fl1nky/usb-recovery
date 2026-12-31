"""Tiny, generated controls for the CFReDS adapter; no NIST data is embedded.

    python tests/test_nist_graphic_corpus.py
    python tests/test_nist_graphic_corpus.py --make-control NEW_DIRECTORY

The optional export is for runner smoke tests, NOT an independent benchmark.
"""
import bz2
from tempfile import TemporaryDirectory
import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

import nist_graphic_corpus as corpus


def jpeg(seed, width, height):
    """Dependency-free, baseline grayscale JPEG of deterministic 8x8 tiles."""
    def segment(code, payload):
        return b"\xff" + bytes([code]) + struct.pack(">H", len(payload) + 2) + payload
    entropy = []
    previous = 0
    for i in range((width // 8) * (height // 8)):
        value = (i * 73 + (i // 7) * 29 + seed) % 224 - 112
        delta, previous = value - previous, value
        n = abs(delta).bit_length()
        bits = delta if delta >= 0 else (1 << n) - 1 + delta
        entropy.append(f"{n:04b}" + (f"{bits:0{n}b}" if n else "") + "0")
    bits = "".join(entropy)
    bits += "1" * (-len(bits) % 8)
    scan = bytes(int(bits[i:i+8], 2) for i in range(0, len(bits), 8)).replace(b"\xff", b"\xff\x00")
    qt = segment(0xdb, b"\x00" + bytes([8]) * 64)
    sof = segment(0xc0, struct.pack(">BHHBBBB", 8, height, width, 1, 1, 0x11, 0))
    dc = b"\x00" + bytes([0, 0, 0, 12] + [0]*12) + bytes(range(12))
    ac = b"\x10\x01" + bytes(15) + b"\x00"
    sos = segment(0xda, b"\x01\x01\x00\x00\x3f\x00")
    return b"\xff\xd8" + qt + sof + segment(0xc4, dc + ac) + sos + scan + b"\xff\xd9"


def populate(path, compressed=()):
    path.mkdir()
    out, inn = jpeg(17, 384, 288), jpeg(91, 128, 112)
    outer, inner = "control-outer.jpg", "control-inner.jpg"
    n, m = len(out), len(inn)
    unit = n // (3 * 512) * 512
    remainder = n - 2*unit
    s2 = 30 + unit//512 + (remainder + 511)//512
    inner_start = 18
    after_inner = inner_start + (m+511)//512
    T, C = corpus.Target, corpus.Case
    cases = (
        C("L0", "contiguous", 55, (T(outer, n, ((17, n),)),)),
        C("L2", "non-sequential", 55, (T(outer, n, (
            (30, unit), (s2, unit), (30+unit//512, remainder))),)),
        C("L3", "missing tail", 55, (T(outer, n, ((16, 1024),), True),)),
        C("L4", "nested", 55, (T(outer, n, ((16, 1024), (after_inner, n-1024))),
                                T(inner, m, ((inner_start, m),)))),
    )
    originals = {outer: out, inner: inn}
    pins = {}
    for name, body in originals.items():
        (path/name).write_bytes(body)
        pins[name] = hashlib.sha256(body).hexdigest()
    for c in cases:
        # Distinct fill by sector, including padding. Never substitute zeroes.
        disk = bytearray(b"".join(bytes([13 + k]) * 512 for k in range(56)))
        for t in c.targets:
            logical = 0
            for sector, length in t.extents:
                pos = sector*512
                disk[pos:pos+length] = originals[t.name][logical:logical+length]
                logical += length
        pins[c.filename] = hashlib.sha256(disk).hexdigest()
        if c.id in compressed:
            (path/(c.filename+".bz2")).write_bytes(bz2.compress(disk))
        else:
            (path/c.filename).write_bytes(disk)
    return cases, pins


def make_control(out):
    with TemporaryDirectory() as tmp:
        src = Path(tmp)/"inputs"
        cases, _ = populate(src, ("L2", "L4"))
        return corpus.build(src, out, cases=cases, synthetic=True)


class CorpusTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.src, self.dst = self.root/"src", self.root/"out"
        self.cases, self.pins = populate(self.src, ("L2", "L4"))

    def build(self, pins_path=None):
        return corpus.build(self.src, self.dst, pins_path, cases=self.cases, synthetic=True)

    def test_published_geometry(self):
        l0, l2, l3, l4 = corpus.CASES
        physical = lambda c: [(s*512, n) for t in c.targets for s, n in t.extents]
        self.assertEqual(physical(l0), [(29133824, 60716)])
        self.assertEqual(physical(l2), [(25209344, 19968), (25250304, 19968), (25229312, 20780)])
        self.assertEqual(physical(l3), [(5120000, 30208)])
        self.assertEqual(physical(l4), [(5120000, 30208), (5211648, 30508), (5150208, 61038)])
        self.assertTrue(l3.targets[0].partial)
        self.assertEqual([x.original_size for x in l4.targets], [60716, 61038])

    def test_mixed_formats_and_oracles(self):
        manifest = self.build()
        self.assertEqual(manifest, json.loads((self.dst/"manifest.json").read_text()))
        self.assertEqual(manifest["dataset_kind"], "synthetic-control")
        self.assertNotIn("reference_layout", manifest)
        self.assertFalse(manifest["pins_checked"])
        self.assertEqual([c["id"] for c in manifest["cases"]], ["L0", "L2", "L3", "L4"])
        for row in manifest["cases"]:
            if (self.src/row["source_image"]).exists():
                raw = (self.src/row["source_image"]).read_bytes()
            else:
                raw = bz2.decompress((self.src/(row["source_image"]+".bz2")).read_bytes())
            image = (self.dst/row["image"]).read_bytes()
            begin = row["source_offset_bytes"]
            self.assertEqual(image, raw[begin:begin+row["image_bytes"]])
            self.assertEqual(hashlib.sha256(image).hexdigest(), row["image_sha256"])
            self.assertEqual(row["source_sha256"], self.pins[row["source_image"]])
            for o in row["expected"]:
                original = (self.src/o["id"]).read_bytes()
                rebuilt = b"".join(image[x["window_offset"]:x["window_offset"]+x["bytes"]]
                                   for x in o["extents"])
                self.assertEqual(rebuilt, original[:o["size"]])
                self.assertEqual(o["original_sha256"], self.pins[o["id"]])
                self.assertEqual(o["sha256"], hashlib.sha256(rebuilt).hexdigest())
                self.assertEqual(o["original_size"], len(original))
                if row["id"] == "L3":
                    self.assertEqual(o["state"], "partial")
                    self.assertNotEqual(o["sha256"], o["original_sha256"])
                else:
                    self.assertEqual(o["sha256"], o["original_sha256"])
        self.assertEqual(len(manifest["cases"][3]["expected"]), 2)

    def test_control_window_fingerprints_and_source_immutability(self):
        before = {p.name: hashlib.sha256(p.read_bytes()).digest() for p in self.src.iterdir()}
        result = self.build()
        self.assertEqual(before, {p.name: hashlib.sha256(p.read_bytes()).digest() for p in self.src.iterdir()})
        # Generated control fingerprints only; these are NOT hashes of NIST images.
        self.assertEqual([x["image_sha256"] for x in result["cases"]], [
            "7afd6711789c8842d2ec4c5d162cb457df8baece26a6ea2183e3e21dc4150afc",
            "1c0c42b09dec07a9f9bdcd7c4895d69407d5efd2d08a5dc39efe724a79853d25",
            "9fb4afece085bb8d092b7fb11ecb6b8bc648b47683abe3b5ff683c81a976d37b",
            "ceee88de8c29f033cd3af3bc47f65480927ff4aaaf499b086663ffcbe2ada3af"])

    def test_custom_layout_cannot_be_labelled_official_or_escape(self):
        with self.assertRaisesRegex(ValueError, "fixed layout"):
            corpus.build(self.src, self.dst, cases=self.cases)
        bad = (corpus.Case("../escape", "bad", 55, self.cases[0].targets),)
        with self.assertRaisesRegex(ValueError, "invalid case"):
            corpus.build(self.src, self.dst, cases=bad, synthetic=True)
        self.assertFalse(self.dst.exists())

    def test_paths_and_compression_do_not_change_manifest(self):
        one = self.build()
        other_src, other_dst = self.root/"other-src", self.root/"other-out"
        cases, _ = populate(other_src, ("L0", "L3"))
        two = corpus.build(other_src, other_dst, cases=cases, synthetic=True)
        self.assertEqual(one, two)
        self.assertEqual((self.dst/"manifest.json").read_bytes(), (other_dst/"manifest.json").read_bytes())

    def test_full_source_pin_even_outside_crop(self):
        pins_file = self.root/"pins.json"
        pins_file.write_text(json.dumps(self.pins))
        with (self.src/"L0_Graphic.dd").open("r+b") as f:
            f.write(b"x")  # outside scored window
        with self.assertRaisesRegex(ValueError, "pin mismatch"):
            self.build(pins_file)
        self.assertFalse(self.dst.exists())

    def test_explicit_pins(self):
        p = self.root/"p.json"
        p.write_text(json.dumps(self.pins))
        self.assertTrue(self.build(p)["pins_checked"])

    def test_bad_pins(self):
        p = self.root/"p.json"
        p.write_text('{"one":"a","one":"b"}')
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.build(p)
        p.write_text("{}")
        with self.assertRaisesRegex(ValueError, "one lowercase"):
            self.build(p)

    def test_wrong_fragment_and_missing_tail_detection(self):
        path = self.src/"L3_Graphic.dd"
        with path.open("r+b") as f:
            f.seek(16*512+1024)
            f.write((self.src/"control-outer.jpg").read_bytes()[1024:])
        with self.assertRaisesRegex(ValueError, "missing tail"):
            self.build()
        with path.open("r+b") as f:
            f.seek(16*512+15)
            f.write(b"\xff")
        with self.assertRaisesRegex(ValueError, "disagrees"):
            self.build()
        self.assertFalse(self.dst.exists())

    def test_wrong_original_and_bad_sources(self):
        original = self.src/"control-outer.jpg"
        data = bytearray(original.read_bytes())
        data[77] ^= 1
        original.write_bytes(data)
        with self.assertRaisesRegex(ValueError, "disagrees"):
            self.build()
        original.write_bytes(b"bad")
        with self.assertRaisesRegex(ValueError, "wrong original size"):
            self.build()
        self.assertFalse(self.dst.exists())

    def test_ambiguous_or_missing(self):
        extra = self.src/"L0_Graphic.dd.bz2"
        extra.write_bytes(bz2.compress(b"x"))
        with self.assertRaisesRegex(ValueError, "exactly one"):
            self.build()
        extra.unlink()
        (self.src/"L4_Graphic.dd.bz2").unlink()
        with self.assertRaisesRegex(ValueError, "exactly one"):
            self.build()
        self.assertFalse(self.dst.exists())

    def test_invalid_archive(self):
        path = self.src/"L2_Graphic.dd.bz2"
        data = path.read_bytes()
        for bad in (data[:-7], data + b"unrelated", data + data, b"not compressed"):
            with self.subTest(length=len(bad)):
                path.write_bytes(bad)
                with self.assertRaises((ValueError, OSError, EOFError)):
                    self.build()
                self.assertFalse(self.dst.exists())

    def test_resource_limits_and_layout_range(self):
        p = self.root/"bomb.bz2"
        p.write_bytes(bz2.compress(bytes(512*256)))
        with self.assertRaisesRegex(ValueError, "decoded image exceeds"):
            corpus.capture(p, True, 0, 512, 512, maximum=4096)
        with self.assertRaisesRegex(ValueError, "invalid or oversized crop"):
            corpus.capture(p, True, 0, 513, 512)
        with self.assertRaisesRegex(ValueError, "overlapping"):
            corpus._span(corpus.Case("L", "bad", 10, (
                corpus.Target("a", 513, ((5, 513),)), corpus.Target("b", 1, ((6, 1),)))))

    def test_input_aliases_and_existing_output_rejected(self):
        for bad in (self.src, self.src/"out"):
            with self.assertRaisesRegex(ValueError, "new output"):
                corpus.build(self.src, bad, cases=self.cases, synthetic=True)
        self.dst.mkdir()
        (self.dst/"L0.dd").write_bytes(b"keep")
        with self.assertRaisesRegex(ValueError, "new output"):
            self.build()
        self.assertEqual((self.dst/"L0.dd").read_bytes(), b"keep")

    def test_no_link_as_source(self):
        linked = self.root/"linked"
        try:
            linked.symlink_to(self.src, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("local account cannot create a symlink")
        with self.assertRaisesRegex(ValueError, "not a link"):
            corpus.build(linked, self.dst, cases=self.cases, synthetic=True)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--make-control":
        make_control(Path(sys.argv[2]))
        print("Generated synthetic JPEG control only (not NIST data).")
    else:
        unittest.main()
