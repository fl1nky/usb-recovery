"""Synthetic and standalone document checks for the graph viewer."""
import importlib.util
import json
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("graphify_visual", ROOT / "scripts" / "graphify_visual.py")
visual = importlib.util.module_from_spec(spec)
spec.loader.exec_module(visual)


class GraphifyVisualTests(unittest.TestCase):
    def fixture(self):
        return {
            "nodes": [
                {"id": "a", "label": "Pipeline.Build()", "source_file": "src/Recovery/Recovery/Pipeline.cs", "community": 1},
                {"id": "b", "label": "Other", "source_file": "src/Recovery/Recovery/Other.cs", "community": 1},
                {"id": "c", "label": "</script><img src=https://invalid.example/x>", "source_file": "src/Recovery/UI/Form.cs", "community": 2},
            ],
            "links": [
                {"source": "a", "target": "b", "confidence": "EXTRACTED", "relation": "calls"},
                {"source": "a", "target": "c", "confidence": "INFERRED", "relation": "calls"},
                {"source": "c", "target": "b", "confidence": "EXTRACTED", "relation": "calls"},
            ],
        }

    def test_exact_community_aggregation(self):
        data = visual.compact_graph(self.fixture(), "deadbeef")
        self.assertEqual(len(data["nodes"]), 3)
        self.assertEqual(len(data["edges"]), 3)
        self.assertEqual(data["cross"], [["1", "2", 2]])
        self.assertEqual(data["cross_edges"], 2)
        self.assertEqual(sorted(len(x["members"]) for x in data["clusters"]), [1, 2])
        self.assertEqual(data["confidence"], {"EXTRACTED": 2, "INFERRED": 1})
        self.assertEqual(set(x["g"] for x in data["clusters"]), {"pipeline", "ui"})

    def test_safe_serialization_and_csp(self):
        page = visual.render_map(self.fixture(), "deadbeef")
        self.assertIn("connect-src 'none'", page)
        self.assertIn("script-src 'sha256-", page)
        self.assertNotIn("<img src=https://invalid.example", page)
        data = re.search(r'<script id="graph-data" type="application/json">(.*?)</script>', page, re.S)
        self.assertIsNotNone(data)
        self.assertEqual(json.loads(data.group(1))["nodes"][2][0], self.fixture()["nodes"][2]["label"])
        self.assertIn('href="USB-Recovery-Roadmap.html"', page)
        self.assertIn("prefers-reduced-motion", page)

    def test_reject_remote_assets_and_scripts(self):
        for body in [
            '<script src="https://cdn.invalid/x.js"></script>',
            '<script>fetch("https://invalid.example")</script>',
            '<style>@import "https://invalid.example/style.css";</style><script>1</script>',
            '<a href="https://invalid.example/">x</a><script>1</script>',
            '<img src="local.png"><script>1</script>',
            '<button onclick="doSomething()">x</button><script>1</script>',
        ]:
            with self.subTest(body=body), self.assertRaises(ValueError):
                visual.restrict_html("<html><head></head><body>" + body + "</body></html>")
        with self.assertRaises(ValueError):
            visual.restrict_upstream('<html><head></head><script>1</script></html>')


if __name__ == "__main__":
    unittest.main()
