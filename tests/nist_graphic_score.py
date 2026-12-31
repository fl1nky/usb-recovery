"""Independent exact-byte, occurrence-aware scoring of a frozen export directory.

No recovery implementation, disk image, metadata sidecar, filename hint or decoder
is used. The caller supplies payloads in folders representing the engine's *own*
complete/partial declarations; not a post-hoc grouping by the ground truth.
The two inputs must be local, nonoverlapping, stable ordinary directory trees.
Do not score an interrupted run or a tree being concurrently modified.
"""

from __future__ import annotations

import argparse
from collections import defaultdict, deque
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
from typing import Any


class ScoreError(ValueError):
    """No valid score can be produced; do not convert this to a zero score."""


@dataclass(frozen=True)
class Limits:
    max_rows: int = 1024
    max_entries: int = 4096  # Includes directories, shared across both export roots.
    max_depth: int = 16
    max_file_bytes: int = 32 * 1024 * 1024
    max_total_bytes: int = 128 * 1024 * 1024
    max_manifest_bytes: int = 2 * 1024 * 1024


DEFAULT_LIMITS = Limits()
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_CHUNK = 64 * 1024
_REPARSE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
Signature = tuple[int, str]


def _identifier(value: Any) -> str:
    if (not isinstance(value, str) or not 1 <= len(value) <= 256
            or not value.isprintable() or not value.strip()):
        raise ScoreError("ID must be a nonblank printable string (max 256 characters)")
    # Pure labels, never joined to any path.
    return value


def _signature(row: dict, prefix: str = "") -> Signature:
    size, digest = row.get(prefix + "size"), row.get(prefix + "sha256")
    if type(size) is not int or size < 1:
        raise ScoreError(f"invalid or missing {prefix}size for {row['id']!r}")
    if not isinstance(digest, str) or _HASH.fullmatch(digest) is None:
        raise ScoreError(f"invalid or missing {prefix}sha256 for {row['id']!r}")
    return size, digest


def _truth(rows: Any, limits: Limits):
    if not isinstance(rows, list) or not rows or len(rows) > limits.max_rows:
        raise ScoreError("expected must be a nonempty, size-limited list of occurrences")
    truth: dict[str, str] = {}
    by_state: dict[str, dict[Signature, list[str]]] = {
        "complete": defaultdict(list), "partial": defaultdict(list)
    }
    absent: set[Signature] = set()
    for row in rows:
        if not isinstance(row, dict):
            raise ScoreError("expected occurrence must be an object")
        label = _identifier(row.get("id"))
        state = row.get("state")
        if label in truth or state not in ("complete", "partial", "unrecoverable"):
            raise ScoreError(f"duplicate occurrence or invalid state: {label!r}")
        truth[label] = state
        sig = None
        if state != "unrecoverable":
            sig = _signature(row)
            if sig[0] > limits.max_file_bytes:
                raise ScoreError("expected payload would exceed the per-file scoring limit")
            by_state[state][sig].append(label)
        elif "size" in row or "sha256" in row:
            raise ScoreError("unrecoverable rows may specify original_* only")
        if "original_size" in row or "original_sha256" in row:
            original = _signature(row, "original_")
            if state == "partial" and original[0] <= sig[0]:
                raise ScoreError("partial must be shorter than its intact original")
            if state == "complete" and original != sig:
                raise ScoreError("intact original conflicts with complete expectation")
            if state != "complete":
                absent.add(original)
    return truth, by_state, absent


def _check_type(info: os.stat_result, directory: bool) -> None:
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & _REPARSE:
        raise ScoreError("symlink or reparse point in scoring input")
    if directory and not stat.S_ISDIR(info.st_mode):
        raise ScoreError("expected an ordinary directory")
    if not directory and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1):
        raise ScoreError("expected an ordinary, singly linked regular file")


def _reserved_win_part(name: str) -> bool:
    reserved = getattr(os.path, "isreserved", None)
    return ":" in name or (reserved(name) if reserved else Path(name).is_reserved())


def _local(path: os.PathLike | str, *, directory: bool) -> Path:
    raw = os.fspath(path)
    if not isinstance(raw, str) or not raw or len(raw) > 32767 or "\x00" in raw:
        raise ScoreError("invalid local path")
    node = Path(raw)
    if (".." in node.parts or raw.startswith(("//", "\\\\"))
            or (os.name == "nt" and (node.drive and not node.is_absolute()
                or any(_reserved_win_part(p) for p in node.parts if p != node.anchor)))):
        raise ScoreError("parent traversal, network, device and alternate-stream paths are not accepted")
    node = node.absolute()
    # Do not resolve(): inspecting a resolved path would hide an intermediate link.
    for parent in reversed(node.parents):
        _check_type(parent.lstat(), True)
    _check_type(node.lstat(), directory)
    return node


def _version(info: os.stat_result) -> tuple:
    # On Windows, path stat and handle stat may expose different ctime meanings
    # even for an unchanged closed file. File ID + size + mtime are comparable.
    key = info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns
    return key if os.name == "nt" else (*key, info.st_ctime_ns)


def _consume_file(path: Path, planned: os.stat_result, *, content: bool):
    """Read exactly a pre-approved regular file, without unbounded growth."""
    flags = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
             | getattr(os, "O_BINARY", 0))
    with os.fdopen(os.open(path, flags), "rb") as stream:
        active = os.fstat(stream.fileno())
        _check_type(active, False)
        if _version(planned) != _version(active):
            raise ScoreError("scoring input changed after enumeration")
        result = bytearray() if content else hashlib.sha256()
        remaining = planned.st_size
        while remaining:
            piece = stream.read(min(_CHUNK, remaining))
            if not piece:
                raise ScoreError("scoring input was truncated during reading")
            remaining -= len(piece)
            if content:
                result.extend(piece)
            else:
                result.update(piece)
        if stream.read(1) or _version(os.fstat(stream.fileno())) != _version(planned):
            raise ScoreError("scoring input changed during reading")
    return bytes(result) if content else result.hexdigest()


def _enumerate(roots: list[tuple[str, Path]], limits: Limits):
    entries = total = 0
    files = []
    for declared, root in roots:
        stack = [(root, 0)]
        while stack:
            directory, depth = stack.pop()
            _check_type(directory.lstat(), True)
            with os.scandir(directory) as children:
                for item in children:
                    entries += 1
                    if entries > limits.max_entries:
                        raise ScoreError("export entry limit exceeded")
                    if os.name == "nt" and _reserved_win_part(item.name):
                        raise ScoreError("reserved name in export tree")
                    path = Path(item.path)
                    info = path.lstat()  # DirEntry.stat() can omit file identity/link count on Windows.
                    is_dir = stat.S_ISDIR(info.st_mode)
                    _check_type(info, is_dir)
                    if is_dir:
                        if depth + 1 > limits.max_depth:
                            raise ScoreError("export depth limit exceeded")
                        stack.append((path, depth + 1))
                        continue
                    total += info.st_size
                    if info.st_size > limits.max_file_bytes or total > limits.max_total_bytes:
                        raise ScoreError("export byte limit exceeded")
                    files.append((declared, path.relative_to(root).as_posix(), path, info))
    # Stable assignment to repeated truth occurrences; no dependence on enumeration order.
    return sorted(files, key=lambda x: (x[0], x[1]))


def score_case(expected: list, complete_dir: os.PathLike | str,
               partial_dir: os.PathLike | str | None = None, *,
               limits: Limits = DEFAULT_LIMITS) -> dict:
    """Return one self-contained case report. Incomplete/invalid input raises."""
    truth, by_state, absent = _truth(expected, limits)
    complete = _local(complete_dir, directory=True)
    roots = [("complete", complete)]
    if partial_dir is not None:
        partial = _local(partial_dir, directory=True)
        if partial.is_relative_to(complete) or complete.is_relative_to(partial):
            raise ScoreError("complete and partial export roots overlap")
        roots.append(("partial", partial))
    files = _enumerate(roots, limits)  # Apply the whole-case budget before hashing anything.
    available = {kind: {sig: deque(ids) for sig, ids in table.items()}
                 for kind, table in by_state.items()}
    counters = dict.fromkeys((
        "expected_complete", "expected_partial", "expected_unrecoverable", "complete_exports",
        "partial_exports", "matched_complete", "matched_partial", "duplicate_complete",
        "duplicate_partial", "unexpected_complete", "unexpected_partial",
        "mislabelled_partial_as_complete", "mislabelled_complete_as_partial",
        "known_absent_original", "absent_original_as_partial",
    ), 0)
    for state in truth.values():
        counters["expected_" + state] += 1

    outputs, matched = [], set()
    for kind, relative, path, info in files:
        sig = (info.st_size, _consume_file(path, info, content=False))
        counters[kind + "_exports"] += 1
        other = "partial" if kind == "complete" else "complete"
        occurrence = None
        if queue := available[kind].get(sig):
            occurrence = queue.popleft()
            matched.add(occurrence)
            category = "matched_" + kind
        elif sig in by_state[kind]:  # Duplicate of allowed contents, not a fresh occurrence.
            category = "duplicate_" + kind
        elif sig in by_state[other]:
            category = "mislabelled_" + other + "_as_" + kind
        elif sig in absent:
            category = "known_absent_original" if kind == "complete" else "absent_original_as_partial"
        else:
            category = "unexpected_" + kind
        counters[category] += 1
        outputs.append({"export": kind, "path": relative, "size": sig[0], "sha256": sig[1],
                        "category": category, "matched_id": occurrence})

    for kind in ("complete", "partial"):
        counters["missing_" + kind] = counters["expected_" + kind] - counters["matched_" + kind]
    counters["false_complete"] = counters["mislabelled_partial_as_complete"] + counters["known_absent_original"]
    counters["off_target_complete"] = counters["complete_exports"] - counters["matched_complete"]

    def rate(n: int, d: int):
        return n / d if d else None

    return {**counters, "precision": rate(counters["matched_complete"], counters["complete_exports"]),
            "recall": rate(counters["matched_complete"], counters["expected_complete"]),
            "partial_recall": rate(counters["matched_partial"], counters["expected_partial"]),
            "scope": ("Exact (size, SHA-256) multiset for these targets only; matched bytes do not "
                      "prove physical origin. Unexpected exports may be valid non-target files. "
                      "A partial counts only when correctly declared and exactly equal to the oracle."),
            "unmatched_ids": [label for label, state in truth.items()
                              if state != "unrecoverable" and label not in matched],
            "outputs": outputs}


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ScoreError("duplicate key in manifest JSON")
        result[key] = value
    return result


def _case_from_manifest(path: os.PathLike | str, case_id: str) -> list:
    identifier = _identifier(case_id)
    path = _local(path, directory=False)
    info = path.lstat()
    if info.st_size > DEFAULT_LIMITS.max_manifest_bytes:
        raise ScoreError("manifest byte limit exceeded")
    data = json.loads(_consume_file(path, info, content=True), object_pairs_hook=_unique_pairs)
    cases = data.get("cases") if isinstance(data, dict) else None
    if not isinstance(cases, list) or not 1 <= len(cases) <= DEFAULT_LIMITS.max_rows:
        raise ScoreError("manifest must contain a bounded cases list")
    ids = set()
    found = None
    for case in cases:
        if not isinstance(case, dict):
            raise ScoreError("invalid manifest case")
        key = _identifier(case.get("id"))
        if key in ids:
            raise ScoreError("duplicate manifest case ID")
        ids.add(key)
        if key == identifier:
            found = case.get("expected")
    if found is None:
        raise ScoreError("selected case or its expected list is absent")
    return found


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--manifest", required=True)
    p.add_argument("--case", required=True)
    p.add_argument("--complete-dir", required=True)
    p.add_argument("--partial-dir")
    args = p.parse_args(argv)
    try:
        result = score_case(_case_from_manifest(args.manifest, args.case), args.complete_dir, args.partial_dir)
    except (ValueError, OSError, RecursionError) as exc:
        print(f"no score: {exc}", file=sys.stderr)
        return 2
    print(json.dumps({"case": args.case, **result}, indent=2, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
