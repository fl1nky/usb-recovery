"""Offline smoke tests for the committed-source boundary, no Graphify install."""
import importlib.util
import pathlib
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("graphify_dev", ROOT / "scripts" / "graphify-dev.py")
dev = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dev)


class SnapshotBoundary(unittest.TestCase):
    def test_allowlist(self):
        for path in ["src/Recovery/UI/Form.cs", "src/Recovery.Native/Bridge/a.c",
                     "src/Recovery.Native/rust/src/lib.rs", "helpers/recovery_engine/a.py"]:
            self.assertTrue(dev.tracked_code(path), path)
        for path in ["src/Recovery/docs/file.pdf", "src/Recovery/keys.json", "src/Recovery/secrets.py",
                     "src/Recovery/credentials.cs", "src/Recovery/.env",
                     "helpers/recovery_engine/private.db", "helpers/recovery_engine/sub/a.py",
                     "src/Recovery/backups/a.cs", "src/Recovery/../x.cs", "src/Recovery/x:stream.cs",
                     ".build/data.py", "docs/demo.py", "tests/private_backup.py", "C:/users/me.cs"]:
            self.assertFalse(dev.tracked_code(path), path)

    def test_committed_only(self):
        # A synthetic repo under the ignored development cache, no user data.
        base = dev.local_base()
        with tempfile.TemporaryDirectory(prefix="boundary-test-", dir=base) as temp:
            top = pathlib.Path(temp)
            repo = top / "repo"
            repo.mkdir()
            empty_template = top / "empty-template"
            empty_template.mkdir()
            dev.git(repo, "init", "--template=" + str(empty_template), "--quiet")
            paths = {
                "src/Recovery/Example.cs": b"class Example {}\n",
                "helpers/recovery_engine/example.py": b"def example(): return 42\n",
                "docs/local.md": b"EXCLUDED\n",
                "src/Recovery/config.json": b'{"test":true}',
            }
            for rel, data in paths.items():
                target = repo / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
            dev.git(repo, "add", ".")
            dev.git(repo, "-c", "user.name=Graphify Fixture", "-c", "user.email=fixture@example.invalid",
                    "-c", "core.hooksPath=" + str(empty_template), "commit", "-qm", "synthetic")
            commit = dev.head(repo)
            (repo / "src/Recovery/Example.cs").write_bytes(b"DIRTY EXCLUDED\n")
            (repo / "src/Recovery/new.cs").write_text("UNTRACKED EXCLUDED\n")
            snapshot = top / "snapshot"
            snapshot.mkdir()
            records = dev.snapshot(repo, commit, snapshot)
            expected = {k: v for k, v in paths.items() if dev.tracked_code(k)}
            self.assertEqual({x["path"] for x in records}, set(expected))
            self.assertEqual({f.relative_to(snapshot).as_posix() for f in snapshot.rglob("*") if f.is_file()},
                             set(expected))
            for rel, data in expected.items():
                self.assertEqual((snapshot / rel).read_bytes(), data)
            self.assertEqual({x["sha256"] for x in records}, {dev.sha(v) for v in expected.values()})
            # A documentation-only commit leaves the eligible blob set
            # identical; the wrapper may reuse the previous graph for it.
            before = dev.committed_tree(repo, commit)
            (repo / "docs/local.md").write_text("new documentation only\n")
            dev.git(repo, "add", "docs/local.md")
            dev.git(repo, "-c", "user.name=Graphify Fixture", "-c", "user.email=fixture@example.invalid",
                    "-c", "core.hooksPath=" + str(empty_template), "commit", "-qm", "docs only")
            self.assertEqual(before, dev.committed_tree(repo, dev.head(repo)))
            # The dirty source must be versioned to change the input set.
            dev.git(repo, "add", "src/Recovery/Example.cs")
            dev.git(repo, "-c", "user.name=Graphify Fixture", "-c", "user.email=fixture@example.invalid",
                    "-c", "core.hooksPath=" + str(empty_template), "commit", "-qm", "changed source")
            self.assertNotEqual(before, dev.committed_tree(repo, dev.head(repo)))
            # A Git link mode is rejected even on Windows, without needing
            # actual symlink permissions or opening the link destination.
            blob = dev.git(repo, "rev-parse", commit + ":src/Recovery/Example.cs").decode().strip()
            dev.git(repo, "update-index", "--add", "--cacheinfo", "120000," + blob + ",src/Recovery/Link.cs")
            dev.git(repo, "-c", "user.name=Graphify Fixture", "-c", "user.email=fixture@example.invalid",
                    "-c", "core.hooksPath=" + str(empty_template), "commit", "-qm", "synthetic link")
            with self.assertRaises(RuntimeError):
                dev.committed_tree(repo, dev.head(repo))


if __name__ == "__main__":
    unittest.main()
