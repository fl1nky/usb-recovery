"""Bounded JPEG marker-pass, cancellation/resume, and known-byte controls."""
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from PIL import Image
import sys
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'helpers/recovery_engine'))
import fragmented_photos as photos
import jpeg_fragments as jf
from JpegShiftedRestartTests import encode, scatter


class CountedStream:
    def __init__(self, stream):
        self.stream = stream
        self.bytes = self.calls = 0

    def read(self, length=-1):
        block = self.stream.read(length)
        self.bytes += len(block)
        self.calls += 1
        return block

    def __getattr__(self, name):
        return getattr(self.stream, name)


def malformed_image():
    image = bytearray(b'\xcc' * (8*1024*1024))
    # Every SOI is indexed, but an immediate EOI is never a valid header.
    for index in range(64):
        at = 512 + index * 8192
        image[at:at+4] = b'\xff\xd8\xff\xd9'
    return image


def mixed_image():
    raw, cut = encode(71)
    head, tail = 8*512+1, 96*512+1
    image = bytearray(scatter(raw, cut, head, tail))
    image[512:516] = b'\xff\xd8\xff\xd9'
    return raw, cut, head, tail, image


class LazyMarkerTests(unittest.TestCase):
    def test_many_malformed_headers_do_not_trigger_full_marker_pass(self):
        image = malformed_image()
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp)/'source.dd'
            src.write_bytes(image)
            with src.open('rb') as raw:
                stream = CountedStream(raw)
                assembler = photos.PhotoAssembler(stream)
                assembler.index()
                self.assertEqual(len(assembler.jpeg_starts),64)
                stream.bytes = stream.calls = 0
                before_verified = assembler.verified
                self.assertEqual(list(jf.recover_jpegs(assembler)),[])
                # 64 reads of MAX_HEADER: no second 8 MiB sequential scan.
                self.assertEqual((stream.bytes,stream.calls), (64*jf.MAX_HEADER,64))
                self.assertEqual(assembler.verified-before_verified,64*jf.MAX_HEADER)
                self.assertEqual(assembler.skipped['jpeg_header_marker'],64)

    def test_multiple_viable_headers_share_a_single_index(self):
        image = bytearray(b'\xcc'*(256*1024))
        image[512:516] = b'\xff\xd8\xff\xd9'
        for at, color in [(4096, 50), (131072, 130)]:
            out = io.BytesIO()
            Image.new('L',(16,16),color).save(out,'JPEG')
            payload = out.getvalue()
            image[at:at+len(payload)] = payload
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp)/'source.dd'
            src.write_bytes(image)
            with src.open('rb') as stream:
                assembler = photos.PhotoAssembler(stream)
                assembler.index()
                with patch.object(jf,'marker_index',wraps=jf.marker_index) as index:
                    self.assertEqual(list(jf.recover_jpegs(assembler)),[])
                    self.assertEqual(index.call_count,1)
                self.assertEqual(assembler.skipped['jpeg_header_marker'],1)

    def test_marker_limit_still_blocks_viable_candidate(self):
        _, _, _, _, image = mixed_image()
        with tempfile.TemporaryDirectory() as tmp:
            src,dst = Path(tmp)/'source.dd',Path(tmp)/'output'
            src.write_bytes(image)
            with patch.object(jf,'MAX_MARKERS',1):
                report = photos.recover(src,dst)
            self.assertEqual(report['Status'],'limited')
            self.assertEqual(report['Skipped']['jpeg_marker_limit'],1)
            self.assertEqual(report['Candidates'],0)
            self.assertTrue(report['SourceUnchanged'])
            self.assertTrue((dst/'job.incomplete').exists())

    def test_read_budget_error_not_a_completed_candidate(self):
        _, _, _, _, image = mixed_image()
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp)/'source.dd'
            src.write_bytes(image)
            with src.open('rb') as stream:
                assembler = photos.PhotoAssembler(stream)
                assembler.index()
                # Header fits; the first actual marker-index read boundary
                # detects an exhausted time/verification budget.
                original = assembler.read
                def budget(offset,length):
                    if length==0:
                        raise photos.LimitReached('verification_budget')
                    return original(offset,length)
                completed = []
                assembler.jpeg_starts = photos._CompletedStarts(
                    assembler.jpeg_starts,lambda kind,i:completed.append(i),0)
                with patch.object(assembler,'read',side_effect=budget):
                    with self.assertRaisesRegex(photos.LimitReached,'verification_budget'):
                        list(jf.recover_jpegs(assembler))
                self.assertEqual(completed,[1])

    def test_cancel_during_marker_pass_resumes_exact_candidate(self):
        raw, cut, head, tail, image = mixed_image()
        with tempfile.TemporaryDirectory() as tmp:
            src,dst = Path(tmp)/'source.dd',Path(tmp)/'output'
            src.write_bytes(image)
            anchors = []
            def progress(done,total):
                # Cancel inside the real marker pass without mocking executing
                # helper code (the checkpoint binds to that code's fingerprint).
                frame = sys._getframe(1)
                while frame is not None:
                    if frame.f_code is jf.marker_index.__code__:
                        raise InterruptedError('owned cancellation during marker pass')
                    frame = frame.f_back
            with self.assertRaisesRegex(InterruptedError,'owned cancellation during marker pass'):
                photos.recover(src,dst,progress=progress,checkpoint_progress=anchors.append)
            state = json.loads(Path(anchors[-1]['Path']).read_text('utf-8'))
            self.assertEqual(state['Cursor']['Jpeg'],1)
            self.assertEqual(state['Files'],[])
            report=photos.recover(src,dst,{'resume_checkpoint':anchors[-1]})
            self.assertEqual((report['Status'],report['Candidates']),('complete',1))
            self.assertTrue(report['ResumedFromCheckpoint'])
            row,=report['Files']
            self.assertEqual((dst/row['Path']).read_bytes(),raw)
            self.assertEqual(row['Sha256'],hashlib.sha256(raw).hexdigest())
            self.assertEqual(row['Extents'],[
                dict(ImageOffset=head,LogicalOffset=0,Length=cut),
                dict(ImageOffset=tail,LogicalOffset=cut,Length=len(raw)-cut)])
            self.assertEqual(src.read_bytes(),image)


if __name__ == '__main__':
    unittest.main()
