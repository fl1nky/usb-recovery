"""Owned development examples of the local solid-fill insertion hypothesis.

No disk devices or pre-existing fixtures. The helper is asked to recover from
a read-only image, never given the known JPEG length, hash, gap or split.
Run with --measure to print reproducible source/output sizes, hashes and times.
"""
import hashlib
import io
import json
from pathlib import Path
import random
import struct
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "helpers" / "recovery_engine"))
from fragmented_photos import recover
import jpeg_fragments as jf


def scratch():
    base = ROOT / ".build" / "jpeg-uniform-dev"
    base.mkdir(parents=True, exist_ok=True)
    return tempfile.TemporaryDirectory(dir=base)


def jpeg(seed=4819, restart=0, mode="RGB", dimensions=(53, 37)):
    rng = random.Random(seed)
    bits = rng.randbytes(dimensions[0]*dimensions[1]*(3 if mode=="RGB" else 1))
    out = io.BytesIO()
    Image.frombytes(mode, dimensions, bits).save(out, "JPEG", quality=89, subsampling=0,
                                                restart_marker_blocks=restart)
    return out.getvalue()


def scan_start(raw):
    p = raw.index(b"\xff\xda") + 2
    return p + int.from_bytes(raw[p:p+2], "big")


def segment(kind, data):
    return bytes([255, kind]) + struct.pack(">H", len(data) + 2) + data


def development_cases():
    rgb, gray = jpeg(), jpeg(712, mode="L", dimensions=(61,43))
    restart = jpeg(1219, restart=3)
    cases = []
    for label, raw, cut, count, value, offset in (
        ("quant-header", rgb, rgb.index(b"\xff\xdb") + 17, 3, 0x37, 43),
        ("huffman-header", gray, gray.index(b"\xff\xc4") + 24, 5, 0, 25),
        ("colour-scan", rgb, scan_start(rgb) + 148, 4, 0x92, 83),
        ("restart-scan", restart, scan_start(restart) + 81, 2, 0x71, 31),
        ("touching-equal-byte", gray, scan_start(gray) + 93, 2, gray[scan_start(gray)+92], 89),
    ):
        damaged = raw[:cut] + bytes([value])*(count*512) + raw[cut:]
        cases.append((label, raw, b"\x18"*offset + damaged + b"\x18"*111))
    return cases


def execute(directory, index, image, options=None):
    path = directory / ("fixture-" + str(index))
    destination = directory / ("results-" + str(index))
    path.write_bytes(image)
    original = hashlib.sha256(image).hexdigest()
    t = time.perf_counter()
    report = recover(path, destination, options)
    elapsed = time.perf_counter()-t
    assert report["SourceUnchanged"] and original == hashlib.sha256(path.read_bytes()).hexdigest()
    for row in report["Files"]:
        payload = (destination / row["Path"]).read_bytes()
        assert hashlib.sha256(payload).hexdigest() == row["Sha256"]
        assert b"".join(image[span["ImageOffset"]:span["ImageOffset"]+span["Length"]]
                        for span in row["Extents"]) == payload
    return report, elapsed


class UniformGapDevelopment(unittest.TestCase):
    def test_exact_images_and_extent_replay_via_public_entry(self):
        with scratch() as temp:
            for label, raw, image in development_cases():
                with self.subTest(case=label):
                    result, _ = execute(Path(temp), label, image)
                    if label in ("colour-scan", "touching-equal-byte"):
                        # The previous sector-grid search produced a distinct,
                        # decoder-valid payload on these SAME fixed lab images.
                        # Do not reward an exact oracle match picked from several.
                        self.assertEqual(result["Files"], [])
                        self.assertEqual(result["Skipped"].get("jpeg_uniform_gap_cross_model_ambiguous"), 1)
                        continue
                    self.assertEqual([row["Sha256"] for row in result["Files"]],
                                     [hashlib.sha256(raw).hexdigest()], result["Skipped"])
                    self.assertEqual(result["Files"][0]["Status"], "jpeg_gap_structural_candidate")
                    self.assertIn("not authenticated", result["Files"][0]["Note"])

    def test_valid_contiguous_metadata_fill_left_to_ordinary_carver(self):
        raw = jpeg(818)
        raw = raw[:2] + segment(0xe4, b"example: " + b"\x00"*1600) + raw[2:]
        with scratch() as temp:
            report, _ = execute(Path(temp), "intact", raw)
            self.assertEqual(report["Files"], [])

    def test_no_synthesis_when_an_entropy_tail_is_absent(self):
        raw = jpeg()
        cut = scan_start(raw)+135
        image = b"\x75"*21 + raw[:cut]+b"\xa5"*1024+raw[cut+201:]
        with scratch() as temp:
            report, _ = execute(Path(temp), "loss", image)
            self.assertEqual(report["Files"], [])

    def test_two_different_valid_metadata_payloads_not_chosen(self):
        raw = jpeg(842)
        metadata = b"abc" + b"A"*591 + b"/" + b"B"*597
        raw = raw[:2] + segment(0xe4, metadata) + raw[2:]
        cut = raw.index(b"A"*40) + 40
        image = raw[:cut] + b"A"*512 + raw[cut:]
        with scratch() as temp:
            report, _ = execute(Path(temp), "ambiguous", image)
            self.assertEqual(report["Files"], [])
            self.assertEqual(report["Skipped"].get("jpeg_uniform_gap_ambiguous"), 1)

    def test_budget_is_not_uniqueness(self):
        label, raw, image = development_cases()[0]
        with scratch() as temp:
            report, _ = execute(Path(temp), label, image, {"max_states": 1})
            self.assertEqual(report["Files"], [])
            self.assertEqual(report["Status"], "limited")

    def test_fill_finder_and_per_header_work_bound(self):
        for offset in (3, 19, 255, 256, 511):
            probe = bytes([1, 2, 3])*(offset//3) + bytes(range(offset%3))
            self.assertEqual(list(jf._uniform_runs(probe+b"q"*512+b"Z")), [(offset,512)])
        # A dense series of suspect runs must stop *before* validating any
        # selectively chosen prefix of the search space.
        image = b"\xff\xd8\xff\xe4"+(b"Q"*512+b'x')*65+b"\xff\xd9"
        assembler = type("Budget", (), {"max_states": 4096})()
        with patch.object(jf, "_small_baseline_valid", side_effect=AssertionError("partial validation")):
            with self.assertRaisesRegex(jf.InvalidJpeg, "jpeg_uniform_gap_work_incomplete"):
                jf.uniform_gap_recipe(assembler, 0, image)


if __name__ == "__main__":
    if sys.argv[1:] == ["--measure"]:
        with scratch() as temp:
            for label, raw, image in development_cases():
                result, elapsed = execute(Path(temp), label, image)
                print(json.dumps(dict(case=label, sha256=hashlib.sha256(raw).hexdigest(),
                                      bytes=len(raw), seconds=round(elapsed,4), status=result["Status"],
                                      found=[r["Sha256"] for r in result["Files"]],
                                      skipped=result["Skipped"], verified=result["VerifiedBytes"])))
    else:
        unittest.main()
