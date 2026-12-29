"""Source-only controls for sparse restart JPEGs with markerless physical runs."""
import hashlib
import io
from pathlib import Path
import random
import sys
import tempfile
import unittest

from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'helpers/recovery_engine'))
from fragmented_photos import PhotoAssembler, recover
from jpeg_fragments import header
from jpeg_sector_runs import recover as recover_runs, sector_runs


def encode(seed, *, last=None):
    rng = random.Random(seed)
    img = Image.frombytes('L', (128, 96), rng.randbytes(128 * 96))
    if last is not None:
        img.putpixel((127, 95), last)
    out = io.BytesIO()
    img.save(out, 'JPEG', quality=84, restart_marker_blocks=90)
    raw = out.getvalue()
    assert raw.index(b'\xff\xd0') > 1024  # physical cuts precede first restart
    return raw


def scatter(raw):
    image = bytearray(b'\xcc' * (256 * 1024))
    offsets = (8 * 512, 320 * 512, 64 * 512)
    for at, left, right in zip(offsets, (0, 512, 1024), (512, 1024, len(raw))):
        image[at:at+right-left] = raw[left:right]
    return offsets, image


class SparseSectorTests(unittest.TestCase):
    def assert_recovery(self, *, oversized=False):
        raw = encode(44)
        offsets, image = scatter(raw)
        with tempfile.TemporaryDirectory() as tmp:
            src, dst = Path(tmp)/'source.dd', Path(tmp)/'output'
            src.write_bytes(image)
            if oversized:
                with src.open('ab') as out:
                    chunk = b'\xcc' * (1024 * 1024)
                    for _ in range(63):
                        out.write(chunk)
                    out.write(chunk[:(768 * 1024 + 512)])
                self.assertEqual(src.stat().st_size, 64 * 1024 * 1024 + 512)
            with src.open('rb') as stream:
                assembler = PhotoAssembler(stream)
                frame = header(assembler, offsets[0])
                runs = sector_runs(assembler)
                recipes = recover_runs(assembler, frame, runs)
                self.assertEqual(len(recipes), 1)
                self.assertEqual([at for at, _ in recipes[0]], list(offsets))
                self.assertEqual(b''.join(p for _, p in recipes[0]), raw)
            report = recover(src, dst)
            self.assertTrue(report['SourceUnchanged'])
            self.assertEqual(report['Candidates'], 1, report['Skipped'])
            self.assertEqual(report['Files'][0]['Sha256'], hashlib.sha256(raw).hexdigest())
            self.assertEqual((dst/report['Files'][0]['Path']).read_bytes(), raw)
            self.assertEqual(report['Files'][0]['Extents'], [
                dict(ImageOffset=offsets[0], LogicalOffset=0, Length=512),
                dict(ImageOffset=offsets[1], LogicalOffset=512, Length=512),
                dict(ImageOffset=offsets[2], LogicalOffset=1024, Length=len(raw)-1024)])
            # Re-open source and prove all recorded bytes came from it.
            with src.open('rb') as source:
                for extent in report['Files'][0]['Extents']:
                    source.seek(extent['ImageOffset'])
                    length, at = extent['Length'], extent['LogicalOffset']
                    self.assertEqual(source.read(length), raw[at:at+length])

    def test_fragmented_before_first_restart(self):
        self.assert_recovery()

    def test_fragmented_before_first_restart_in_larger_image(self):
        self.assert_recovery(oversized=True)

    def test_conflicting_complete_tails_are_rejected(self):
        raw = encode(44)
        alternate = next(other for value in range(256)
                         if (other := encode(44, last=value)) != raw
                         and other[:1024] == raw[:1024])
        offsets, image = scatter(raw)
        other_at = 430 * 512
        image[other_at:other_at+len(alternate)-1024] = alternate[1024:]
        with tempfile.TemporaryDirectory() as tmp:
            src, dst = Path(tmp)/'source.dd', Path(tmp)/'output'
            src.write_bytes(image)
            report = recover(src, dst)
            self.assertEqual(report['Candidates'], 0)
            self.assertGreater(report['Skipped'].get('jpeg_sparse_ambiguous', 0), 0)
            self.assertEqual(src.read_bytes(), image)

    def test_exhaustion_is_not_a_positive_result(self):
        raw = encode(44)
        _, image = scatter(raw)
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp)/'source.dd'
            src.write_bytes(image)
            with src.open('rb') as stream:
                assembler = PhotoAssembler(stream, {'max_states': 1})
                frame = header(assembler, 8 * 512)
                self.assertEqual(recover_runs(assembler, frame, sector_runs(assembler)), [])
                self.assertGreater(assembler.skipped['jpeg_sparse_search_incomplete'], 0)

    def test_lost_eoi_does_not_get_invented(self):
        raw = encode(44)
        offsets, image = scatter(raw[:-2])
        with tempfile.TemporaryDirectory() as tmp:
            src, dst = Path(tmp)/'source.dd', Path(tmp)/'output'
            src.write_bytes(image)
            report = recover(src, dst)
            self.assertEqual(report['Candidates'], 0, report['Skipped'])
            self.assertEqual(src.read_bytes(), image)


if __name__ == '__main__':
    unittest.main()
