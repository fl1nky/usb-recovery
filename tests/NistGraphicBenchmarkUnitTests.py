"""Offline guards for the paired runner. No git history, compiler, network or devices."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import nist_graphic_benchmark as b


class RunnerGuards(unittest.TestCase):
    def setUp(self):
        tree = tempfile.TemporaryDirectory()
        self.addCleanup(tree.cleanup)
        self.root = Path(tree.name)
        self.raw = self.root / "raw"
        self.raw.mkdir()
        self.bins = {k: self.root / k for k in ("complete", "partial")}
        for d in self.bins.values():
            d.mkdir()

    def row(self, name, data, status):
        (self.raw / name).write_bytes(data)
        return {"Path": name, "Bytes": len(data), "Sha256": b.sha(data), "Status": status}

    def test_fragmented_bins_use_report_not_oracle_or_extension(self):
        # The same bytes must land in both bins if the engine made both declarations;
        # the caller never corrects an engine declaration using the answer key.
        rows = [self.row("full.jpg", b"identical", "jpeg_gap_ambiguous_candidate"),
                self.row("part.jpg", b"identical", "progressive_partial_precision_candidate")]
        counts = b.project_stage(rows, self.raw, "fragmented", self.bins)
        self.assertEqual(len(counts), 2)
        for folder in self.bins.values():
            self.assertEqual([p.read_bytes() for p in folder.iterdir()], [b"identical"])

    def test_orphan_payload_stops_scoring(self):
        self.row("orphan.jpg", b"orphan", "jpeg_gap_structural_candidate")
        with self.assertRaisesRegex(ValueError, "Undeclared exports"):
            b.project_stage([], self.raw, "fragmented", self.bins)

    def test_changed_payload_stops_scoring(self):
        row = self.row("a.jpg", b"first", "jpeg_gap_structural_candidate")
        (self.raw / "a.jpg").write_bytes(b"other")
        with self.assertRaisesRegex(ValueError, "does not match"):
            b.project_stage([row], self.raw, "fragmented", self.bins)

    def test_reject_unsafe_paths(self):
        for name in ("../other", "other/thing.jpg", r"C:\somewhere", "A:stream", "."):
            with self.subTest(name=name), self.assertRaises(ValueError):
                b.safe_leaf(name)
        for name in (r"\\.\PhysicalDrive2", r"\\server\share\img"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                b.plain(name)

    def test_blocked_worker_has_null_score_not_zero(self):
        image = self.root / "sample.dd"
        image.write_bytes(bytes(512))
        with mock.patch.object(b, "run_guarded", side_effect=RuntimeError("timeout")):
            got = b.measure_pin(self.root, self.root, image, b.digest(image), [], self.root/"trial")
        self.assertEqual(got["status"], "not-scored")
        self.assertIsNone(got["score"])
        self.assertEqual(got["reason"], "timeout")

    def simulate_report(self, status, marker):
        image = self.root / "sample.dd"
        image.write_bytes(bytes(512))
        source_sha = b.digest(image)

        def fake_exec(_, work):
            out = work/"exports"
            if work.name == "contiguous":
                (out/"extra-photo-search.json").write_text(json.dumps(
                    {"status": "complete", "candidates": 0, "files": []}))
            else:
                out.mkdir()
                if marker:
                    (out/"job.incomplete").touch()
                (out/"report.json").write_text(json.dumps(
                    {"Status": status, "Candidates": 0, "Files": [], "SourceUnchanged": True,
                     "SourceSha256": source_sha, "Skipped": {"limit": 1}}))
            return 0.1

        with mock.patch.object(b, "run_guarded", fake_exec):
            return b.measure_pin(self.root, self.root, image, source_sha, [], self.root/"trial")

    def test_limited_worker_has_null_score_not_zero(self):
        got = self.simulate_report("limited", marker=True)
        self.assertEqual(got["status"], "incomplete-stage-not-scored")
        self.assertIsNone(got["score"])
        self.assertEqual(got["stages"]["fragmented"]["skipped"], {"limit": 1})

    def test_completed_worker_with_retained_incomplete_marker_is_not_scored(self):
        got = self.simulate_report("complete", marker=True)
        self.assertEqual(got["status"], "not-scored")
        self.assertIsNone(got["score"])
        self.assertIn("incomplete job marker", got["reason"])

    def test_duplicate_manifest_or_report_fields_rejected(self):
        p = self.root/"manifest.json"
        p.write_bytes(b'{"cases":[{"expected":[1], "expected":[]}]}')
        with self.assertRaisesRegex(ValueError, "Duplicate JSON field"):
            b.read_json(p)
        with self.assertRaisesRegex(ValueError, "Duplicate JSON field"):
            b.decode_json(b'{"Status":"complete","Status":"limited"}')

    def test_case_digest_mismatch_never_reaches_worker(self):
        # No archive, compiler, Pillow encoding, network or external corpus is required.
        # paired() imports Pillow for its version; make this guard independent of install.
        image = self.root/"L0.dd"
        image.write_bytes(bytes(512))
        mf = self.root/"manifest.json"
        mf.write_text(json.dumps({"schema_version": 1, "cases": [
            {"id": "L0", "image": image.name, "image_bytes": 512, "image_sha256": "0"*64,
             "expected": [{"id": "placeholder", "state": "unrecoverable"}]}]}))
        tmp = self.root/"scratch"
        tmp.mkdir()
        with mock.patch.dict("sys.modules", {"PIL": mock.Mock(__version__="test")}), \
                mock.patch.object(b, "compile_pin", return_value=(None, None, {})), \
                mock.patch.object(b, "measure_pin") as run:
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                b.paired(mf, tmp)
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
