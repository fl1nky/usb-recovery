"""Source-only, independently encoded JPEG controls for displaced restart islands."""
from pathlib import Path
import hashlib
import io
import random
import sys
import tempfile
import unittest

from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'helpers/recovery_engine'))
from fragmented_photos import PhotoAssembler, recover
from jpeg_fragments import recover_jpegs


def encode(seed):
    # Generate the reference outside the carver. The scorer, not the carver,
    # knows the reference, cut, or where each piece was put in the image.
    rng = random.Random(seed)
    photo = Image.frombytes('L', (80, 56), bytes(rng.randrange(256) for _ in range(80 * 56)))
    out = io.BytesIO()
    photo.save(out, 'JPEG', quality=82, restart_marker_blocks=7)
    raw = out.getvalue()
    assert raw.count(b'\xff\xd1') == 1, 'fixture encoder must support restart markers'
    return raw, raw.index(b'\xff\xd1') + 2


def scatter(raw, cut, head, tail, *, other=None):
    image = bytearray(b'\xcc' * (72 * 1024))
    image[head:head + cut] = raw[:cut]
    image[tail:tail + len(raw) - cut] = raw[cut:]
    if other is not None:
        at, data = other
        image[at:at + len(data)] = data
    return bytes(image)


def search(image):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / 'source.img'
        path.write_bytes(image)
        with path.open('rb') as source:
            assembler = PhotoAssembler(source)
            assembler.index()
            results = list(recover_jpegs(assembler))
        assert path.read_bytes() == image
        return results, assembler.skipped


class ShiftedRestart(unittest.TestCase):
    def assert_exact(self, head, tail, seed=71):
        raw, cut = encode(seed)
        image = scatter(raw, cut, head, tail)
        found, skipped = search(image)
        self.assertEqual(len(found), 1, skipped)
        recipe, status, _ = found[0]
        self.assertEqual(status, 'jpeg_restart_structural_candidate')
        self.assertEqual([(at, len(part)) for at, part in recipe],
                         [(head, cut), (tail, len(raw) - cut)])
        for at, part in recipe:
            self.assertEqual(part, image[at:at + len(part)])
        payload = b''.join(part for _, part in recipe)
        self.assertEqual(hashlib.sha256(payload).hexdigest(), hashlib.sha256(raw).hexdigest())
        self.assertEqual(payload, raw)

    def test_existing_sector_grid_still_works(self):
        for seed in range(71, 81):
            with self.subTest(seed=seed):
                self.assert_exact(8 * 512, 96 * 512, seed)
        # An embedded SOI must not suppress the traditional absolute grid.
        self.assert_exact(8 * 512 + 1, 96 * 512)

    def test_displaced_grid_exact_at_both_sides_of_a_sector(self):
        for phase in (1, 511):
            for seed in range(71, 81):
                with self.subTest(phase=phase, seed=seed):
                    self.assert_exact(8 * 512 + phase, 96 * 512 + phase, seed)

    def test_full_photo_report_and_on_disk_bytes(self):
        raw, cut = encode(71)
        head, tail = 8 * 512 + 1, 96 * 512 + 1
        image = scatter(raw, cut, head, tail)
        with tempfile.TemporaryDirectory() as tmp:
            src, dst = Path(tmp) / 'source.img', Path(tmp) / 'output'
            src.write_bytes(image)
            report = recover(src, dst)
            self.assertEqual((report['Status'], report['Candidates']), ('complete', 1))
            self.assertTrue(report['SourceUnchanged'])
            self.assertEqual(report['SourceSha256'], hashlib.sha256(image).hexdigest())
            row, = report['Files']
            self.assertEqual((row['Status'], row['Sha256']),
                             ('jpeg_restart_structural_candidate', hashlib.sha256(raw).hexdigest()))
            self.assertEqual((dst / row['Path']).read_bytes(), raw)
            self.assertEqual(row['Extents'], [
                dict(ImageOffset=head, LogicalOffset=0, Length=cut),
                dict(ImageOffset=tail, LogicalOffset=cut, Length=len(raw) - cut),
            ])
            self.assertEqual(src.read_bytes(), image)

    def test_missing_eoi_is_not_fabricated(self):
        raw, cut = encode(71)
        found, skipped = search(scatter(raw[:-2], cut, 8 * 512 + 1, 96 * 512 + 1))
        self.assertEqual(found, [], skipped)

    def test_distinct_valid_tails_on_different_grids_are_ambiguous(self):
        raw, cut = encode(71)
        alt, other_cut = encode(72)
        self.assertNotEqual(raw[cut:], alt[other_cut:])
        with Image.open(io.BytesIO(raw)) as original, Image.open(io.BytesIO(raw[:cut] + alt[other_cut:])) as hybrid:
            self.assertNotEqual(original.tobytes(), hybrid.tobytes())
        image = scatter(raw, cut, 8 * 512 + 1, 96 * 512 + 1,
                        other=(60 * 512, alt[other_cut:]))
        found, skipped = search(image)
        self.assertEqual(found, [])
        self.assertGreater(skipped['jpeg_restart_ambiguous'], 0)


if __name__ == '__main__':
    unittest.main()
