"""Offline CLI checks; operates only on synthetic data inside a fresh temp directory."""

import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "update-roadmap-data.py"


class RoadmapDataValidationTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.script = self.root / "scripts" / SCRIPT.name
        self.source = self.root / "docs" / "development" / "roadmap-progress-ru.json"
        self.html = self.root / ".build" / "USB-Recovery-Roadmap.html"
        self.script.parent.mkdir()
        self.source.parent.mkdir(parents=True)
        shutil.copyfile(SCRIPT, self.script)
        self.data = {
            "schema": 1, "updated": "2027-01-01", "revision": "a" * 40,
            "baseline": "fixture", "scope": "Fixture", "actualHours": "Not measured",
            "weights": {"done": 1, "partial": 0.5, "todo": 0},
            "history": [{"ids": ["R1"], "label": "First", "date": "2027-01-01", "revision": "a" * 7, "note": "Original"}],
            "changes": [{"wave": "1", "date": "01.01", "revision": "a" * 7, "title": "Fixture", "detail": "Checked"}],
            "pillars": [],
        }
        for i, status in enumerate(["done", "partial", "todo", "todo", "todo", "todo"], start=1):
            gate = {"id": f"R{i}", "title": "Каталог → экспорт", "status": status, "evidence": "Synthetic",
                    "verified": None if status == "todo" else "2027-01-01", "hours": [0, 0] if status == "done" else [2, 3]}
            self.data["pillars"].append({"id": f"s{i}", "title": "Pillar", "gates": [gate]})
        self.save_data()

    def save_data(self):
        self.source.write_text(json.dumps(self.data), encoding="utf-8")

    def save_html(self):
        self.html.parent.mkdir()
        # Match the generated HTML's UTF-8/LF form independently of the platform default.
        self.html.write_bytes(('USB Recovery — дорожная карта\n<div id="gate-grid"></div><div id="history-bars"></div>\n'
                               '<script id="roadmap-data" type="application/json">\n' + json.dumps(self.data) +
                               '\n</script>\n').encode("utf-8"))

    def cli(self, *args):
        return subprocess.run([sys.executable, "-B", str(self.script), *args], cwd=self.root, timeout=15,
                              capture_output=True, text=True, encoding="utf-8", errors="replace")

    def test_validate_in_fresh_checkout_is_read_only(self):
        files_before = {p.relative_to(self.root): p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        run = self.cli("--validate")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("6 gates: 1 done, 1 partial, 4 todo", run.stdout)
        self.assertIn("10-15 person-hours", run.stdout)
        self.assertFalse(self.html.parent.exists())
        self.assertEqual(files_before, {p.relative_to(self.root): p.read_bytes()
                                        for p in self.root.rglob("*") if p.is_file()})

    def test_invalid_standalone_data_is_rejected(self):
        self.data["pillars"][1]["gates"][0]["id"] = "R1"
        self.save_data()
        run = self.cli("--validate")
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("duplicate gate ID", run.stderr)

    def test_summary_lists_every_gate_without_html(self):
        run = self.cli("--summary")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("6 gates: 1 done, 1 partial, 4 todo", run.stdout)
        self.assertIn("R1 | done | 0-0 ч | Каталог → экспорт", run.stdout)
        self.assertIn("R6 | todo | 2-3 ч | Каталог → экспорт", run.stdout)
        self.assertEqual(len([s for s in run.stdout.splitlines() if s.startswith("  R")]), 6)
        self.assertFalse(self.html.parent.exists())

    def test_check_needs_existing_html(self):
        run = self.cli("--check")
        self.assertNotEqual(run.returncode, 0)
        self.assertFalse(self.html.exists())

    def test_snapshot_validation_vs_history_comparison(self):
        self.save_html()
        html_before = self.html.read_bytes()
        before = self.cli("--check")
        self.assertEqual(before.returncode, 0, before.stderr)
        # Structurally valid on its own, but the prior document proves this is a rewrite.
        self.data["history"][0]["note"] = "Rewritten prior note"
        self.save_data()
        standalone = self.cli("--validate")
        self.assertEqual(standalone.returncode, 0, standalone.stderr)
        run = self.cli("--check")
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("append a correction", run.stderr)
        self.assertEqual(self.html.read_bytes(), html_before)

    def test_modes_are_exclusive(self):
        run = self.cli("--check", "--validate")
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("not allowed", run.stderr)


if __name__ == "__main__":
    unittest.main()
