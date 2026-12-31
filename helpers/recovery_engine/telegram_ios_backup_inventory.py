"""Experimental, read-only inventory of a selected, already readable iOS backup.

Neither a device client nor a Telegram/backup decryptor. Only the exact official
Telegram domains and narrow account Postbox DB/WAL paths are considered. No
payload is copied, no SQLite from the app is opened, no credential is requested.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager, closing
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import sqlite3
import stat
import time
from xml.parsers.expat import ExpatError

APP = "AppDomain-ph.telegra.Telegraph"
GROUP = "AppDomainGroup-group.ph.telegra.Telegraph"
DOMAINS = (APP, GROUP)
ACCOUNT = r"account-(0|[1-9][0-9]{0,19})"
PATTERNS = {
    GROUP: re.compile(r"telegram-data/" + ACCOUNT + r"/postbox/db/(db_sqlite(?:-wal)?)"),
    APP: re.compile(r"(?:Documents/)?telegram-data/" + ACCOUNT + r"/postbox/db/(db_sqlite(?:-wal)?)"),
}
ID_RE = re.compile(r"[0-9a-f]{40}")
SQLITE_MAGIC = b"SQLite format 3\0"
WAL_MAGIC = (b"\x37\x7f\x06\x82", b"\x37\x7f\x06\x83")
MIB = 1024 * 1024
MAX_PLIST = 4 * MIB
MAX_MANIFEST = 32 * MIB
MAX_PAYLOAD = 1024 * MIB
MAX_TOTAL = 2 * 1024 * MIB
MAX_ROWS = 128
CHUNK = MIB
MAX_QUERY_CALLS = 50000
REPARSE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


class InventoryError(ValueError):
    """Fixed status, without disclosing unrelated file names."""


def _local_root(source):
    raw = Path(source)
    if ".." in raw.parts:
        raise InventoryError("unsafe_root")
    root = raw.absolute()
    if os.name == "nt" and (not re.fullmatch(r"[a-zA-Z]:\\", root.anchor) or
        any(":" in part or part.endswith((".", " ")) for part in root.parts[1:])):
        raise InventoryError("unsafe_root")
    _directories(root)
    return root


def _unlinked(st):
    return not stat.S_ISLNK(st.st_mode) and not (getattr(st, "st_file_attributes", 0) & REPARSE)


def _identity(st):
    return (st.st_dev, st.st_ino, stat.S_IFMT(st.st_mode))


def _stamp(st):
    birth_or_change = (getattr(st, "st_birthtime_ns", st.st_ctime_ns)
                       if os.name == "nt" else st.st_ctime_ns)
    return (_identity(st), st.st_size, st.st_mtime_ns, birth_or_change, st.st_nlink)


def _directories(path):
    result = []
    for part in tuple(reversed(path.parents)) + (path,):
        st = part.lstat()
        if not _unlinked(st) or not stat.S_ISDIR(st.st_mode):
            raise InventoryError("unsafe_directory")
        result.append(_identity(st))
    return tuple(result)


def _regular(st):
    if not _unlinked(st) or not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise InventoryError("unsafe_file")
    return _stamp(st)


@contextmanager
def _checked_open(path):
    """Check all ancestors and identity before use and again after reading.

    The caller must supply a stationary, offline backup copy, not a live or
    hostile concurrently modified directory. O_NOFOLLOW applies when available.
    """
    ancestry = _directories(path.parent)
    initial = _regular(path.lstat())
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0) |
                 getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as stream:
        if (_regular(os.fstat(stream.fileno())) != initial or
                _regular(path.lstat()) != initial or _directories(path.parent) != ancestry):
            raise InventoryError("source_changed")
        yield stream, initial
        if (_regular(os.fstat(stream.fileno())) != initial or
                _regular(path.lstat()) != initial or _directories(path.parent) != ancestry):
            raise InventoryError("source_changed")


def _check_same(path, stamp):
    _directories(path.parent)
    if _regular(path.lstat()) != stamp:
        raise InventoryError("source_changed")


def _read_bounded(path, maximum):
    with _checked_open(path) as (stream, stamp):
        if not 0 < stamp[1] <= maximum:
            raise InventoryError("metadata_size_limit")
        data = stream.read(maximum + 1)
        if len(data) != stamp[1]:
            raise InventoryError("source_changed")
        return data, stamp


def _no_manifest_sidecars(root):
    # A frozen rollback-mode index only. Never ignore a manifest WAL or journal.
    for name in ("Manifest.db-wal", "Manifest.db-shm", "Manifest.db-journal"):
        try:
            (root / name).lstat()
        except FileNotFoundError:
            continue
        raise InventoryError("manifest_sidecars_unsupported")


def _manifest_rows(data, cancel):
    if not data.startswith(SQLITE_MAGIC) or len(data) < 100:
        raise InventoryError("manifest_encrypted_or_unsupported")
    if data[18:20] != b"\x01\x01":
        raise InventoryError("manifest_journal_mode_unsupported")
    if not hasattr(sqlite3.Connection, "deserialize"):
        raise InventoryError("sqlite_snapshot_unavailable")
    started = time.monotonic()
    calls = 0

    def stop():
        nonlocal calls
        calls += 1
        return int(calls > MAX_QUERY_CALLS or time.monotonic() - started > 15 or
                   (cancel is not None and cancel()))

    # No SQLite file connection to the backup. No journal or sidecar writes.
    with closing(sqlite3.connect(":memory:")) as conn:
        conn.deserialize(data)
        conn.execute("PRAGMA trusted_schema=OFF")
        conn.execute("PRAGMA query_only=ON")
        conn.execute("PRAGMA temp_store=MEMORY")
        conn.set_progress_handler(stop, 1000)
        schema = conn.execute(
            "SELECT type,sql FROM sqlite_master WHERE name='Files' COLLATE BINARY"
        ).fetchall()
        if (len(schema) != 1 or schema[0][0] != "table" or
                not isinstance(schema[0][1], str) or
                not re.match(r"CREATE\s+TABLE\b", schema[0][1], re.I)):
            raise InventoryError("manifest_schema_unsupported")
        info = conn.execute("PRAGMA table_xinfo(Files)").fetchall()
        expected = (("fileID", "TEXT", 1), ("domain", "TEXT", 0),
                    ("relativePath", "TEXT", 0), ("flags", "INTEGER", 0),
                    ("file", "BLOB", 0))
        got = tuple((r[1], "INTEGER" if r[2].upper() == "INT" else r[2].upper(), r[5])
                    for r in info)
        if got != expected or any(r[6] != 0 for r in info):
            raise InventoryError("manifest_schema_unsupported")

        # Restrict the query to necessary metadata fields in the recognized
        # domains. The NSKeyedArchiver BLOB is not queried or interpreted.
        def authorize(action, a, b, database, trigger):
            allowed = action == sqlite3.SQLITE_SELECT
            if action == sqlite3.SQLITE_READ:
                allowed = (database == "main" and a == "Files" and
                           b in {"fileID", "domain", "relativePath", "flags"})
            elif action == sqlite3.SQLITE_FUNCTION:
                allowed = b in {"glob", "length", "typeof"}
            return sqlite3.SQLITE_OK if allowed and trigger is None else sqlite3.SQLITE_DENY

        conn.set_authorizer(authorize)
        rows = conn.execute("""
            SELECT fileID, domain, relativePath, flags FROM Files
            WHERE (domain COLLATE BINARY IN (?,?))
              AND typeof(relativePath)='text' AND length(relativePath)<=192
              AND relativePath GLOB '*/postbox/db/db_sqlite*'
              AND typeof(fileID)='text' AND length(fileID)<=80
            LIMIT ?
            """, (*DOMAINS, MAX_ROWS + 1)).fetchall()
        if stop():
            raise InventoryError("inventory_cancelled_or_limit")
    if len(rows) > MAX_ROWS:
        raise InventoryError("manifest_candidate_limit")
    return rows


def _candidate(row):
    file_id, domain, relative, flag = row
    if type(domain) is not str or domain not in PATTERNS or type(relative) is not str:
        return None
    match = PATTERNS[domain].fullmatch(relative)
    if match is None or int(match[1]) > (1 << 64) - 1:
        return None
    # Bind the manifest id to the logical path; never use arbitrary id/path
    # strings as filesystem paths. SHA-1 is the format's lookup identifier,
    # not proof of authenticity of the payload.
    identifier = hashlib.sha1((domain + "-" + relative).encode("ascii")).hexdigest()
    result = {"domain": domain, "relative_path": relative, "kind": match[2],
              "state": "unexamined"}
    if type(file_id) is not str or not ID_RE.fullmatch(file_id) or file_id != identifier:
        result["state"] = "invalid_manifest_mapping"
    elif type(flag) is not int or flag != 1:
        result["state"] = "not_regular_manifest_entry"
    else:
        result["backup_path"] = f"{file_id[:2]}/{file_id}"
    return result


def _page_size(n):
    return 512 <= n <= 65536 and n & (n - 1) == 0


def _db_page_size(header, size):
    if (len(header) != 100 or not header.startswith(SQLITE_MAGIC) or
            header[18] not in (1, 2) or header[19] not in (1, 2) or
            header[21:24] != b"\x40\x20\x20"):
        return None
    n = int.from_bytes(header[16:18], "big")
    n = 65536 if n == 1 else n
    return n if _page_size(n) and size >= n and size % n == 0 else None


def _wal_matches_header(header, size, expected_page_size):
    if len(header) != 32 or header[:4] not in WAL_MAGIC:
        return False
    version = int.from_bytes(header[4:8], "big")
    n = int.from_bytes(header[8:12], "big")
    return (version == 3007000 and _page_size(n) and n == expected_page_size and
            size >= 32 and (size - 32) % (24 + n) == 0)


def _inspect_payload(root, candidate, remaining, cancel, observed, expected_page_size=None):
    path = root.joinpath(*candidate["backup_path"].split("/"))
    is_wal = candidate["kind"].endswith("-wal")
    try:
        with _checked_open(path) as (stream, stamp):
            size = stamp[1]
            candidate["size"] = size
            if size > min(MAX_PAYLOAD, remaining):
                candidate["state"] = "payload_size_limit"
                return 0
            prefix = stream.read(100 if not is_wal else 32)
            if is_wal:
                header_ok = _wal_matches_header(prefix, size, expected_page_size)
            else:
                page_size = _db_page_size(prefix, size)
                header_ok = page_size is not None
            if not header_ok:
                candidate["state"] = "encrypted_damaged_or_unsupported"
                return 0
            digest = hashlib.sha256(prefix)
            total = len(prefix)
            while total < size:
                if cancel is not None and cancel():
                    raise InventoryError("inventory_cancelled")
                data = stream.read(min(CHUNK, size - total))
                if not data:
                    raise InventoryError("source_changed")
                digest.update(data)
                total += len(data)
            if stream.read(1):
                raise InventoryError("source_changed")
        observed.append((path, stamp))
        if not is_wal:
            candidate["page_size"] = page_size
        candidate.update(state="readable_header_candidate", sha256=digest.hexdigest())
        return size
    except FileNotFoundError:
        candidate["state"] = "missing_payload"
    except InventoryError as exc:
        if str(exc).startswith("inventory_cancelled") or str(exc) == "source_changed":
            raise
        candidate["state"] = str(exc)
    except OSError:
        candidate["state"] = "unreadable_payload"
    return 0


def inventory(source, cancel=None):
    """Return bounded experimental inventory, with no side effects on the backup."""
    base = {"schema": 1, "experimental": True, "status": "unsupported",
            "candidates": [], "messages_recovered": 0}
    try:
        if cancel is not None and cancel():
            raise InventoryError("inventory_cancelled")
        root = _local_root(source)
        plist_path = root / "Manifest.plist"
        manifest_path = root / "Manifest.db"
        plist_data, plist_st = _read_bounded(plist_path, MAX_PLIST)
        plist = plistlib.loads(plist_data)
        # Only the declaration is used. Do not query or retain backup key material.
        encryption = plist.get("IsEncrypted") if type(plist) is dict else None
        del plist, plist_data
        if type(encryption) is not bool:
            raise InventoryError("backup_encryption_unknown")
        if encryption:
            raise InventoryError("backup_encrypted_not_opened")
        _no_manifest_sidecars(root)
        data, manifest_st = _read_bounded(manifest_path, MAX_MANIFEST)
        rows = _manifest_rows(data, cancel)
        del data
        candidates = [candidate for row in rows if (candidate := _candidate(row)) is not None]
        selected = {}
        for candidate in candidates:
            identity = (candidate["domain"], candidate["relative_path"])
            if identity in selected:
                raise InventoryError("ambiguous_manifest_mapping")
            selected[identity] = candidate
        # Main first. Never hash an orphan sidecar or treat it as a base.
        candidates.sort(key=lambda c: (c["domain"], c["relative_path"]))
        remaining = MAX_TOTAL
        observed = []
        for candidate in candidates:
            if cancel is not None and cancel():
                raise InventoryError("inventory_cancelled")
            if candidate["state"] != "unexamined":
                continue
            expected_page_size = None
            if candidate["kind"].endswith("-wal"):
                main = selected.get((candidate["domain"], candidate["relative_path"][:-4]))
                if main is None or main["state"] != "readable_header_candidate":
                    candidate["state"] = "base_missing_or_unreadable"
                    continue
                expected_page_size = main["page_size"]
            remaining -= _inspect_payload(root, candidate, remaining, cancel, observed, expected_page_size)
        for path, stamp in observed:
            _check_same(path, stamp)
        _check_same(plist_path, plist_st)
        _check_same(manifest_path, manifest_st)
        _no_manifest_sidecars(root)
        base["candidates"] = candidates
        if not candidates:
            base["status"] = "absent_or_excluded_or_unrecognized"
        elif any(c["kind"] == "db_sqlite" and c["state"] == "readable_header_candidate"
                 for c in candidates):
            base["status"] = "readable_candidates_require_authorized_copy"
        else:
            base["status"] = "no_readable_database_candidates"
    except InventoryError as exc:
        base["status"] = str(exc)
    except FileNotFoundError:
        base["status"] = "backup_metadata_missing"
    except sqlite3.Error:
        base["status"] = "manifest_sqlite_error_or_limit"
    except (plistlib.InvalidFileException, ValueError, OverflowError, TypeError, RecursionError, IndexError, ExpatError):
        base["status"] = "metadata_invalid"
    except OSError:
        base["status"] = "backup_unreadable_or_changed"
    return base


def inventory_status(request):
    """Public worker operation: fixed, aggregate status only.

    Unlike the standalone developer CLI, this result intentionally includes
    no logical paths, account identifiers, backup IDs or file digests.
    """
    if (set(request) != {"protocol", "operation", "source"} or
            type(request["source"]) is not str or not request["source"].strip() or
            len(request["source"]) > 32767 or "\0" in request["source"]):
        return {"status": "error", "code": "INVALID_REQUEST"}
    report = inventory(request["source"])
    status = report["status"]
    cases = {
        "readable_candidates_require_authorized_copy": ("complete", "IOS_BACKUP_READABLE_CANDIDATES"),
        "absent_or_excluded_or_unrecognized": ("complete", "IOS_BACKUP_NO_MATCH"),
        "no_readable_database_candidates": ("complete", "IOS_BACKUP_NO_READABLE_DB"),
        "backup_encrypted_not_opened": ("partial", "IOS_BACKUP_ENCRYPTED"),
        "backup_encryption_unknown": ("partial", "IOS_BACKUP_ENCRYPTION_UNKNOWN"),
        "backup_metadata_missing": ("partial", "IOS_BACKUP_METADATA_MISSING"),
        "unsafe_root": ("partial", "IOS_BACKUP_UNSAFE_PATH"),
        "unsafe_directory": ("partial", "IOS_BACKUP_UNSAFE_PATH"),
        "unsafe_file": ("partial", "IOS_BACKUP_UNSAFE_PATH"),
        "inventory_cancelled": ("error", "IOS_BACKUP_CANCELLED"),
        "inventory_cancelled_or_limit": ("partial", "IOS_BACKUP_LIMIT"),
        "manifest_candidate_limit": ("partial", "IOS_BACKUP_LIMIT"),
        "metadata_size_limit": ("partial", "IOS_BACKUP_LIMIT"),
        "source_changed": ("partial", "IOS_BACKUP_SOURCE_CHANGED"),
    }
    state, warning = cases.get(status, ("partial", "IOS_BACKUP_UNSUPPORTED"))
    candidates = report["candidates"]
    readable = sum(c["kind"] == "db_sqlite" and c["state"] == "readable_header_candidate" for c in candidates)
    if state == "error":
        return {"status": state, "code": "CANCELLED"}
    return {"status": state, "code": "OK" if state == "complete" else "PARTIAL_DATA",
            "warnings": [warning], "files": len(candidates), "readable_sources": readable,
            "messages": 0}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backup", help="Explicit owner-authorized fixed local backup copy")
    args = parser.parse_args()
    print(json.dumps(inventory(args.backup), ensure_ascii=True, indent=2))


if __name__ == "__main__":
    main()
