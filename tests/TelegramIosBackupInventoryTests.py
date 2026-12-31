"""Synthetic, offline iOS backup inventory tests. No real backup/device."""
from contextlib import contextmanager, closing
import hashlib
import json
import os
from pathlib import Path
import plistlib
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).absolute().parents[1]
sys.path.insert(0, str(ROOT / "helpers/recovery_engine"))
import telegram_ios_backup_inventory as impl

DB = "telegram-data/account-42/postbox/db/db_sqlite"
APP_DB = "Documents/telegram-data/account-8/postbox/db/db_sqlite"
# A true SQLite database is generated separately for positive payload tests.
SCHEMA = "CREATE TABLE Files(fileID TEXT PRIMARY KEY, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB)"


def fingerprint(root):
    return {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in root.rglob("*") if p.is_file() and not p.is_symlink()}


@contextmanager
def writer(path):
    with closing(sqlite3.connect(path)) as conn:
        with conn:
            yield conn


class IosBackupInventoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="synthetic-ios-backup-")
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        self.backup = self.work / "selected-copy"
        self.backup.mkdir()
        self.plist(False)
        with writer(self.backup / "Manifest.db") as conn:
            conn.execute(SCHEMA)
        db = self.work / "toy-db"
        with closing(sqlite3.connect(db)) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA wal_autocheckpoint=0")
            conn.execute("CREATE TABLE toy(x)")
            conn.commit()
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            conn.execute("INSERT INTO toy VALUES (42)")
            conn.commit()
            self.db = db.read_bytes()
            self.wal = db.with_name("toy-db-wal").read_bytes()

    def plist(self, value):
        (self.backup / "Manifest.plist").write_bytes(
            plistlib.dumps({"IsEncrypted": value}, fmt=plistlib.FMT_BINARY))

    def entry(self, relative=DB, domain=impl.GROUP, data=None, flag=1, fid=None):
        fid = fid if fid is not None else hashlib.sha1(f"{domain}-{relative}".encode()).hexdigest()
        with writer(self.backup / "Manifest.db") as conn:
            conn.execute("INSERT INTO Files VALUES(?,?,?,?,?)", (fid, domain, relative, flag, b"opaque"))
        if data is not None:
            path = self.backup / fid[:2] / fid
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(data)
            return path

    def outcome(self):
        before = fingerprint(self.backup)
        result = impl.inventory(self.backup)
        self.assertEqual(fingerprint(self.backup), before)
        self.assertEqual(result["messages_recovered"], 0)
        return result

    def public_worker(self, **fields):
        request = dict(protocol=1, operation="telegram_ios_backup_inventory", source=str(self.backup))
        request.update(fields)
        before = fingerprint(self.work)
        process = subprocess.run([sys.executable, "-B", str(ROOT / "helpers/recovery_engine/engine.py")],
            input=json.dumps(request), encoding="utf-8", capture_output=True, timeout=30)
        self.assertEqual(fingerprint(self.work), before, "Presence checks create no files and modify no inputs")
        self.assertEqual(process.stderr, "")
        report = json.loads(process.stdout.splitlines()[-1])
        self.assertEqual(report["type"], "result")
        self.assertTrue(set(report) <= {"protocol", "event", "type", "status", "code", "warnings",
                                       "files", "readable_sources", "messages"})
        return process.returncode, report, process.stdout

    def test_public_worker_only_aggregate_status_for_owned_readable_copy(self):
        base = self.entry(data=self.db)
        self.entry(DB+"-wal",data=self.wal)
        other = self.entry(domain="AppDomain-com.other",data=b"other app secret marker")
        rc,result,stdout = self.public_worker()
        self.assertEqual((rc,result["status"],result["code"]),(0,"complete","OK"))
        self.assertEqual((result["files"],result["readable_sources"],result["messages"]),(2,1,0))
        self.assertEqual(result["warnings"],["IOS_BACKUP_READABLE_CANDIDATES"])
        for secret in (base.name,other.name,"account-42","AppDomain-com.other",
                       "other app secret marker",str(self.backup),hashlib.sha256(self.db).hexdigest()):
            self.assertNotIn(secret,stdout)

    def test_public_worker_other_app_only_and_encrypted_backup(self):
        self.entry(domain="AppDomain-com.other",data=b"not Telegram")
        rc,result,_ = self.public_worker()
        self.assertEqual((rc,result["files"],result["readable_sources"],result["messages"]),(0,0,0,0))
        self.assertEqual(result["warnings"],["IOS_BACKUP_NO_MATCH"])
        self.plist(True)
        self.entry(data=self.db)
        (self.backup/"Manifest.db").write_bytes(b"synthetic unreadable encrypted index")
        rc,result,_ = self.public_worker()
        self.assertEqual((rc,result["status"],result["warnings"]),(0,"partial",["IOS_BACKUP_ENCRYPTED"]))
        self.assertEqual((result["files"],result["readable_sources"],result["messages"]),(0,0,0))

    def test_public_worker_refuses_unrequested_output_secrets_and_missing_path(self):
        for fields in ({"destination":str(self.work/"new-output")},
                       {"secrets":{"password":"NOT_PROCESSED"}},
                       {"options":{"auto_extract":True}},
                       {"source":""}):
            with self.subTest(fields=fields):
                rc,result,stdout = self.public_worker(**fields)
                self.assertEqual((rc,result["status"],result["code"]),(2,"error","INVALID_REQUEST"))
                self.assertNotIn("NOT_PROCESSED",stdout)
        rc,result,_ = self.public_worker(source=str(self.work/"missing"))
        self.assertEqual((rc,result["status"],result["messages"]),(0,"partial",0))

    def test_exact_candidates_hash_and_domain_isolation(self):
        base = self.entry(data=self.db)
        wal = self.entry(DB + "-wal", data=self.wal)
        other = self.entry(relative=DB, domain="AppDomain-com.other", data=b"private")
        unrelated = self.entry("telegram-data/accounts-metadata/db/db_sqlite",
                               data=b"unrelated account metadata")
        shm = self.entry(DB + "-shm", data=b"shared memory")
        self.entry(APP_DB, domain=impl.APP, data=self.db)
        original_open = impl._checked_open
        opened = []

        def observed(path):
            opened.append(path)
            return original_open(path)

        with patch.object(impl, "_checked_open", side_effect=observed):
            got = self.outcome()
        self.assertEqual(got["status"], "readable_candidates_require_authorized_copy")
        self.assertEqual(len(got["candidates"]), 3)
        hashes = {x["relative_path"]: x["sha256"] for x in got["candidates"]}
        self.assertEqual(hashes[DB], hashlib.sha256(self.db).hexdigest())
        self.assertEqual(hashes[DB + "-wal"], hashlib.sha256(self.wal).hexdigest())
        self.assertEqual(hashes[APP_DB], hashes[DB])
        self.assertIn(base, opened)
        self.assertIn(wal, opened)
        self.assertNotIn(other, opened)
        self.assertNotIn(unrelated, opened)
        self.assertNotIn(shm, opened)

    def test_encrypted_flag_stops_before_index(self):
        self.plist(True)
        with patch.object(impl, "_manifest_rows", side_effect=AssertionError):
            result = self.outcome()
        self.assertEqual(result["status"], "backup_encrypted_not_opened")
        self.assertEqual(result["candidates"], [])

    def test_unknown_encryption(self):
        self.plist("False")
        self.assertEqual(self.outcome()["status"], "backup_encryption_unknown")

    def test_missing_metadata(self):
        (self.backup / "Manifest.plist").unlink()
        self.assertEqual(self.outcome()["status"], "backup_metadata_missing")

    def test_absence_is_not_proof_of_exclusion_or_deletion(self):
        self.entry(domain="AppDomain-someone-else", data=self.db)
        self.assertEqual(self.outcome()["status"], "absent_or_excluded_or_unrecognized")

    def test_missing_payload(self):
        self.entry()
        result = self.outcome()
        self.assertEqual(result["status"], "no_readable_database_candidates")
        self.assertEqual(result["candidates"][0]["state"], "missing_payload")

    def test_opaque_app_db_and_orphan_wal(self):
        self.entry(data=b"opaque" * 40)
        self.entry(DB + "-wal", data=self.wal)
        got = self.outcome()
        self.assertEqual([x["state"] for x in got["candidates"]],
                         ["encrypted_damaged_or_unsupported", "base_missing_or_unreadable"])
        self.assertTrue(all("sha256" not in x for x in got["candidates"]))

    def test_bad_wal_magic(self):
        self.entry(data=self.db)
        self.entry(DB + "-wal", data=b"x" * 32)
        got = self.outcome()
        self.assertEqual(got["candidates"][1]["state"], "encrypted_damaged_or_unsupported")
        self.assertNotIn("sha256", got["candidates"][1])

    def test_wal_page_size_mismatch(self):
        self.entry(data=self.db)
        # Keep a recognizable magic but corrupt the page geometry.
        self.entry(DB + "-wal", data=self.wal[:8] + b"\x00\x00\x00\x80" + self.wal[12:])
        got = self.outcome()
        self.assertEqual(got["candidates"][1]["state"], "encrypted_damaged_or_unsupported")
        self.assertNotIn("sha256", got["candidates"][1])

    def test_wrong_mapping_and_traversal(self):
        self.entry(fid=".." + "/" + "f" * 30)
        self.entry("telegram-data/account-1/../account-3/postbox/db/db_sqlite")
        self.entry("telegram-data/account-18446744073709551616/postbox/db/db_sqlite")
        got = self.outcome()
        self.assertEqual(len(got["candidates"]), 1)
        self.assertEqual(got["candidates"][0]["state"], "invalid_manifest_mapping")
        self.assertNotIn("backup_path", got["candidates"][0])

    def test_nonfile_flag(self):
        self.entry(flag=4, data=self.db)
        got = self.outcome()
        self.assertEqual(got["candidates"][0]["state"], "not_regular_manifest_entry")

    def test_ambiguous_path_rejected_before_payload(self):
        self.entry(data=self.db)
        self.entry(fid="a" * 40, data=self.db)
        with patch.object(impl, "_inspect_payload", side_effect=AssertionError):
            self.assertEqual(self.outcome()["status"], "ambiguous_manifest_mapping")

    def test_no_sidecar_wal_journal(self):
        for name in ("Manifest.db-wal", "Manifest.db-shm", "Manifest.db-journal"):
            with self.subTest(name=name):
                path = self.backup / name
                path.write_bytes(b"fixture")
                self.assertEqual(self.outcome()["status"], "manifest_sidecars_unsupported")
                path.unlink()

    def test_unsupported_schema_and_corrupt_index(self):
        index = self.backup / "Manifest.db"
        with writer(index) as conn:
            conn.execute("DROP TABLE Files")
            conn.execute("CREATE VIEW Files AS SELECT 1 as fileID")
        self.assertEqual(self.outcome()["status"], "manifest_schema_unsupported")
        index.write_bytes(b"x" * 120)
        self.assertEqual(self.outcome()["status"], "manifest_encrypted_or_unsupported")

    def test_invalid_plist_fails_closed(self):
        for blob in (b"<plist>", b"bplist00", b"\0" * 250):
            with self.subTest(blob=blob[:8]):
                (self.backup / "Manifest.plist").write_bytes(blob)
                result = self.outcome()
                self.assertIn(result["status"], ("metadata_invalid", "backup_encryption_unknown"))
                self.assertFalse(result["candidates"])

    def test_payload_changed_after_hash_rejects_all(self):
        payload = self.entry(data=self.db)
        real = impl._inspect_payload

        def changed(*args):
            count = real(*args)
            with payload.open("ab") as stream:
                stream.write(b"changed")
            return count

        with patch.object(impl, "_inspect_payload", side_effect=changed):
            result = impl.inventory(self.backup)
        self.assertEqual(result["status"], "source_changed")
        self.assertFalse(result["candidates"])

    def test_limit_no_candidates(self):
        self.entry(data=self.db)
        with patch.object(impl, "MAX_PAYLOAD", 100):
            got = self.outcome()
        self.assertEqual(got["candidates"][0]["state"], "payload_size_limit")
        with patch.object(impl, "MAX_ROWS", 0):
            self.assertEqual(self.outcome()["status"], "manifest_candidate_limit")

    def test_hardlink_rejected(self):
        path = self.entry(data=self.db)
        os.link(path, self.work / "same-bytes")
        result = self.outcome()
        self.assertEqual(result["candidates"][0]["state"], "unsafe_file")

    def test_symlink_rejected(self):
        path = self.entry(data=self.db)
        outside = self.work / "outside"
        path.rename(outside)
        try:
            path.symlink_to(outside)
        except OSError:
            self.skipTest("symlink permission unavailable")
        result = impl.inventory(self.backup)
        self.assertEqual(result["candidates"][0]["state"], "unsafe_file")
        self.assertEqual(outside.read_bytes(), self.db)

    def test_parent_link_rejected(self):
        path = self.entry(data=self.db)
        outside = self.work / "external"
        path.parent.rename(outside)
        try:
            path.parent.symlink_to(outside, target_is_directory=True)
        except OSError:
            self.skipTest("directory symlink permission unavailable")
        result = impl.inventory(self.backup)
        self.assertEqual(result["candidates"][0]["state"], "unsafe_directory")
        self.assertEqual((outside / path.name).read_bytes(), self.db)

    def test_cancel_does_not_read_metadata(self):
        with patch.object(impl, "_read_bounded", side_effect=AssertionError):
            self.assertEqual(impl.inventory(self.backup, cancel=lambda: True)["status"],
                             "inventory_cancelled")

    def test_changed_source_fails_whole_inventory(self):
        self.entry(data=self.db)
        real = impl._inspect_payload

        def changed(*args):
            count = real(*args)
            with (self.backup / "Manifest.db").open("ab") as stream:
                stream.write(b"changed")
            return count

        with patch.object(impl, "_inspect_payload", side_effect=changed):
            result = impl.inventory(self.backup)
        self.assertEqual(result["status"], "source_changed")
        self.assertEqual(result["candidates"], [])


if __name__ == "__main__":
    unittest.main()
