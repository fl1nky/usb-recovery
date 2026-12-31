"""Tiny ground-truth fault injections, no disk image/engine/network required."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from nist_graphic_score import Limits, ScoreError, _consume_file, _version, score_case


def sig(data: bytes):
    return {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def original(data: bytes):
    return {"original_" + k: v for k, v in sig(data).items()}


def row(name: str, data: bytes, state="complete", **extra):
    return {"id": name, "state": state, **sig(data), **extra}


class ExactExportScoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.out, self.part = self.root / "complete", self.root / "partial"
        self.out.mkdir()
        self.part.mkdir()
        self.script = Path(__file__).with_name("nist_graphic_score.py")

    def test_hash_size_and_counts_not_filename_or_extension(self):
        target = row("wanted.jpg", b"abcd")
        missing = row("lost", b"z")
        # A digest alone is not a match if the expected byte length disagrees.
        wrong_len = dict(row("wrong-length", b"ab"), size=3)
        (self.out / "wanted.jpg").write_bytes(b"dcba")
        (self.out / "unrelated.bin").write_bytes(b"abcd")
        (self.out / "length-only.jpg").write_bytes(b"ab")
        (self.out / "empty").touch()
        r = score_case([target, missing, wrong_len], self.out)
        self.assertEqual((r["matched_complete"], r["unexpected_complete"],
                          r["missing_complete"]), (1, 3, 2))
        self.assertEqual((r["precision"], r["recall"]), (1/4, 1/3))
        self.assertEqual(r["unmatched_ids"], ["lost", "wrong-length"])
        expected = [o for o in r["outputs"] if o["matched_id"]]
        self.assertEqual([(o["path"], o["matched_id"]) for o in expected],
                         [("unrelated.bin", "wanted.jpg")])

    def test_repeated_contents_use_occurrence_quota_even_with_nested_exports(self):
        (self.out / "nested").mkdir()
        for p in (self.out / "d", self.out / "a", self.out / "nested/c"):
            p.write_bytes(b"same")
        rows = [row("j1", b"same"), row("j2", b"same"), row("j3", b"different")]
        r = score_case(rows, self.out)
        self.assertEqual((r["complete_exports"], r["matched_complete"], r["duplicate_complete"],
                          r["missing_complete"], r["unexpected_complete"]), (3, 2, 1, 1, 0))
        self.assertEqual([o["matched_id"] for o in r["outputs"]], ["j1", "j2", None])
        self.assertEqual(r["false_complete"], 0)

    def test_explicit_partial_wrong_bin_and_absent_original(self):
        rows = [row("complete", b"cat"), row("partial", b"pr", "partial", **original(b"prefix")),
                {"id": "missing", "state": "unrecoverable", **original(b"absent")}]
        for name, data in {"a": b"cat", "b": b"pr", "c": b"absent", "d": b"prefix",
                           "e": b"non-target", "f": b"cat"}.items():
            (self.out / name).write_bytes(data)
        for name, data in {"a": b"pr", "b": b"pr", "c": b"cat", "d": b"absent",
                           "e": b"unrelated"}.items():
            (self.part / name).write_bytes(data)
        r = score_case(rows, self.out, self.part)
        self.assertEqual((r["matched_complete"], r["matched_partial"], r["expected_unrecoverable"]),
                         (1, 1, 1))
        self.assertEqual((r["false_complete"], r["known_absent_original"], r["off_target_complete"],
                          r["mislabelled_partial_as_complete"], r["unexpected_complete"],
                          r["duplicate_complete"]), (3, 2, 5, 1, 1, 1))
        self.assertEqual((r["duplicate_partial"], r["mislabelled_complete_as_partial"],
                          r["absent_original_as_partial"], r["unexpected_partial"]), (1, 1, 1, 1))

    def test_partial_bytes_not_promoted_and_no_prefix_guess(self):
        rows = [row("p", b"prefix", "partial", **original(b"prefix-original"))]
        (self.out / "wrong-status.jpg").write_bytes(b"prefix")
        (self.part / "close-but-no-credit").write_bytes(b"pref")
        r = score_case(rows, self.out, self.part)
        self.assertEqual((r["matched_complete"], r["false_complete"], r["matched_partial"],
                          r["missing_partial"], r["partial_recall"], r["recall"]), (0, 1, 0, 1, 0, None))

    def test_signature_shared_with_absent_original_does_not_inflate_false_alarm(self):
        rows = [row("target", b"xyz"),
                {"id": "absent", "state": "unrecoverable", **original(b"xyz")}]
        for n in ("1", "2"):
            (self.out / n).write_bytes(b"xyz")
        r = score_case(rows, self.out)
        self.assertEqual((r["matched_complete"], r["duplicate_complete"], r["false_complete"]), (1, 1, 0))

    def test_empty_completed_run_distinct_from_missing_input(self):
        rows = [row("a", b"x")]
        r = score_case(rows, self.out)
        self.assertEqual((r["matched_complete"], r["precision"], r["recall"]), (0, None, 0))
        with self.assertRaises((ScoreError, OSError)):
            score_case(rows, self.out / "absent")
        with self.assertRaises((ScoreError, OSError)):
            score_case(rows, self.out, self.root / "missing-partial")

    def test_duplicate_labels_bad_signatures_and_ambiguous_partial_rejected(self):
        cases = [
            [row("a", b"x"), row("a", b"y")], [dict(row("a", b"x"), size=True)],
            [dict(row("a", b"x"), sha256="not a sha256")], [dict(row("a", b"x"), state="guessed")],
            [dict(row("a", b"x"), size=-1)], [row("c", b"x", original_size=1)],
            [row("a", b"abc", "partial", **original(b"abc"))],
            [{"id": "z", "state": "unrecoverable", "size": 0}],
        ]
        for rows in cases:
            with self.subTest(rows=rows), self.assertRaises(ScoreError):
                score_case(rows, self.out)

    def test_traversal_overlap_and_manifest_paths(self):
        rows = [row("../../never-read-an-id-as-a-path", b"x")]
        for complete, partial in [(self.out / ".." / "complete", None),
                                  (self.out, self.out), (self.root, self.part), (self.out, self.root)]:
            with self.subTest(paths=(complete, partial)), self.assertRaises(ScoreError):
                score_case(rows, complete, partial)
        # Expected IDs and case.image remain inert labels, not file references.
        manifest = self.root / "manifest.json"
        manifest.write_text(json.dumps({"cases": [{"id": "L0", "image": "../../must-not-open",
                                                   "expected": rows}]}), encoding="utf-8")
        p = self.cli(manifest)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(json.loads(p.stdout)["missing_complete"], 1)

    def test_limit_is_applied_before_first_hash_and_shared_between_bins(self):
        rows = [row("a", b"x")]
        (self.out / "one").write_bytes(b"123")
        (self.part / "two").write_bytes(b"456")
        with patch("nist_graphic_score._consume_file", side_effect=AssertionError("premature hash")):
            for limits in (Limits(max_entries=1), Limits(max_file_bytes=2),
                           Limits(max_total_bytes=5), Limits(max_rows=0)):
                with self.subTest(limits=limits), self.assertRaises(ScoreError):
                    score_case(rows, self.out, self.part, limits=limits)
        (self.out / "nested").mkdir()
        with self.assertRaises(ScoreError):
            score_case(rows, self.out, limits=Limits(max_depth=0))

    @unittest.skipUnless(os.name == "nt", "Windows lstat/fstat ctime semantics")
    def test_windows_path_and_open_handle_have_comparable_identity_except_ctime(self):
        stable = {"st_dev": 1, "st_ino": 10, "st_size": 5, "st_mtime_ns": 200}
        a = SimpleNamespace(**stable, st_ctime_ns=20)
        b = SimpleNamespace(**stable, st_ctime_ns=150)
        self.assertEqual(_version(a), _version(b))
        for key in stable:
            replacement = dict(stable)
            replacement[key] += 1
            self.assertNotEqual(_version(a), _version(SimpleNamespace(**replacement, st_ctime_ns=20)))

    def test_changed_entry_aborts_instead_of_scoring_new_bytes(self):
        path = self.out / "target"
        path.write_bytes(b"old")
        before = path.lstat()
        path.write_bytes(b"different length")
        with self.assertRaises(ScoreError):
            _consume_file(path, before, content=False)

    def test_hardlinked_file_is_refused(self):
        src = self.root / "outside-root"
        src.write_bytes(b"secret")
        try:
            os.link(src, self.out / "alias")
        except OSError as exc:
            self.skipTest(f"hard links unavailable: {exc}")
        with self.assertRaises(ScoreError):
            score_case([row("target", b"x")], self.out)

    @unittest.skipIf(os.name == "nt", "Windows junction covered separately; symlink privilege unnecessary")
    def test_symlink_fifo_root_and_descendant_refused(self):
        rows = [row("target", b"x")]
        pointer = self.root / "dir-link"
        pointer.symlink_to(self.out, target_is_directory=True)
        with self.assertRaises(ScoreError):
            score_case(rows, pointer)
        (self.out / "escape").symlink_to(self.part, target_is_directory=True)
        with self.assertRaises(ScoreError):
            score_case(rows, self.out)
        (self.out / "escape").unlink()
        os.mkfifo(self.out / "fifo")
        with self.assertRaises(ScoreError):
            score_case(rows, self.out)

    @unittest.skipUnless(os.name == "nt", "Windows junction coverage")
    def test_windows_junction_without_admin_is_refused(self):
        # Both endpoints are private empty dirs inside this specific temp case.
        junction = self.out / "link"
        result = subprocess.run(["cmd", "/d", "/c", "mklink", "/J", str(junction), str(self.part)],
                                capture_output=True, timeout=5)
        if result.returncode:
            self.skipTest("local filesystem does not support a junction")
        try:
            with self.assertRaises(ScoreError):
                score_case([row("target", b"x")], self.out)
            with self.assertRaises(ScoreError):
                score_case([row("target", b"x")], junction)
        finally:
            junction.rmdir()  # Remove only the junction itself; do not recurse into its target.

    def cli(self, manifest: Path):
        return subprocess.run([sys.executable, "-B", str(self.script), "--manifest", str(manifest),
                               "--case", "L0", "--complete-dir", str(self.out)], capture_output=True,
                              text=True, timeout=10)

    def test_duplicate_json_keys_or_case_ids_no_valid_cli_score(self):
        path = self.root / "manifest.json"
        for text in ['{"cases":[],"cases":[]}',
                     json.dumps({"cases": [{"id": "L0", "expected": [row("x", b"a")]}] * 2}),
                     json.dumps({"cases": [{"id": "OTHER", "expected": []}]})]:
            with self.subTest(text=text):
                path.write_text(text, encoding="utf-8")
                p = self.cli(path)
                self.assertEqual(p.returncode, 2)
                self.assertEqual(p.stdout, "")
                self.assertIn("no score:", p.stderr)


if __name__ == "__main__":
    unittest.main()
