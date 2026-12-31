"""Make small, byte-for-byte JPEG windows from four *local* NIST CFReDS images.

Inputs (flat directory): 09260002.jpg, 02010026.jpg and L{0,2,3,4}_Graphic.dd
or single-member .dd.bz2; limit 128 MiB per physical and decompressed file.
Obtain inputs from https://cfreds-archive.nist.gov/FileCarving/ and its
Original Files / Graphic links. This tool performs no network or device access.

    python tests/nist_graphic_corpus.py --source-dir INPUT --output-dir NEW
    # Optionally add --pins pins.json, a trusted {basename: sha256} mapping
    # for the two original files and the four *decompressed* .dd images.

Output: manifest.json and L0.dd/L2.dd/L3.dd/L4.dd. The windows are contiguous
slices of the supplied images, NOT reconstructed drives. SHA-256 of each
original, entire raw source and window is recorded. Layout and byte equality
alone do not authenticate the provenance of independently supplied inputs.
"""
from __future__ import annotations

import argparse
import bz2
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

INDEX = "https://cfreds-archive.nist.gov/FileCarving/"
SECTOR = 512
GUARD = 8  # sectors on each side, taken from the image without modification
BLOCK = 128 * 1024
MAX_IMAGE = 128 * 1024 * 1024  # per raw source and per compressed source
MAX_WINDOW = 256 * 1024
MAX_ORIGINAL = 128 * 1024


@dataclass(frozen=True)
class Target:
    name: str
    original_size: int
    # (absolute start sector, byte count) in LOGICAL file order, not disk order
    extents: tuple[tuple[int, int], ...]
    partial: bool = False


@dataclass(frozen=True)
class Case:
    id: str
    scenario: str
    last_documented_sector: int  # inclusive, not a claim about trailing padding
    targets: tuple[Target, ...]

    @property
    def filename(self):
        return f"{self.id}_Graphic.dd"


OUTER = "09260002.jpg"
INNER = "02010026.jpg"
# NIST ImageLayouts.htm, Graphics, L0/L2/L3/L4. Do not combine sector slack
# with the byte count; e.g. L2's logical fragment 3 precedes fragment 2 on disk.
CASES = (
    Case("L0", "contiguous", 126502, (Target(OUTER, 60716, ((56902, 60716),)),)),
    Case("L2", "non-sequential", 126502, (Target(
        OUTER, 60716, ((49237, 19968), (49317, 19968), (49276, 20780))),)),
    Case("L3", "missing tail", 94210, (Target(OUTER, 60716, ((10000, 30208),), True),)),
    Case("L4", "nested", 96622, (
        Target(OUTER, 60716, ((10000, 30208), (10179, 30508))),
        Target(INNER, 61038, ((10059, 61038),)))),
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def local_path(path):
    path = Path(path)
    if os.fspath(path).startswith(("\\\\", "//")) or ".." in path.parts:
        raise ValueError(f"expected a local path without '..': {path}")
    is_reserved = getattr(os.path, "isreserved", lambda p: Path(p).is_reserved())
    if os.name == "nt" and any(":" in p or is_reserved(p) for p in path.parts if p != path.anchor):
        raise ValueError(f"device and alternate data stream names are not accepted: {path}")
    return path.absolute()


def safe_dir(path):
    path = local_path(path)
    for part in (*reversed(path.parents), path):
        st = part.lstat()
        if not stat.S_ISDIR(st.st_mode) or _reparse(st):
            raise ValueError(f"expected a regular directory, not a link/device: {part}")
    return path


def _reparse(st):
    return bool(getattr(st, "st_file_attributes", 0) &
                getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))


def regular(path, maximum):
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or _reparse(st) or not 0 < st.st_size <= maximum:
        raise ValueError(f"not a regular input of allowed size: {path.name}")
    return st.st_size


def raw_chunks(stream, compressed, maximum):
    """Single BZip2 member, verified through EOF/CRC; bounded output per call."""
    if not compressed:
        while part := stream.read(BLOCK):
            yield part
        return
    dec = bz2.BZ2Decompressor()
    stored = 0
    while not dec.eof:
        part = b""
        if dec.needs_input:
            part = stream.read(BLOCK)
            if not part:
                raise ValueError("truncated bzip2 stream")
            stored += len(part)
            if stored > maximum:
                raise ValueError("compressed input exceeds limit")
        chunk = dec.decompress(part, max_length=BLOCK)
        if chunk:
            yield chunk
    if dec.unused_data or stream.read(1):
        raise ValueError("unexpected data after bzip2 stream")


def capture(path, compressed, start, stop, min_length, maximum=MAX_IMAGE):
    regular(path, maximum)
    if not (0 <= start < stop <= min_length <= maximum and stop - start <= MAX_WINDOW):
        raise ValueError("invalid or oversized crop")
    captured, pos, digest = bytearray(), 0, hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in raw_chunks(stream, compressed, maximum):
            end = pos + len(chunk)
            if end > maximum:
                raise ValueError("decoded image exceeds limit")
            digest.update(chunk)
            a, b = max(pos, start), min(end, stop)
            if a < b:
                captured.extend(chunk[a-pos:b-pos])
            pos = end
    if pos < min_length or len(captured) != stop - start or pos % SECTOR:
        raise ValueError(f"short or non-sector-aligned image: {path.name}")
    return bytes(captured), pos, digest.hexdigest()


def _span(case):
    ranges = sorted((s * SECTOR, s * SECTOR + n) for target in case.targets
                    for s, n in target.extents)
    if not ranges or any(end <= start for start, end in ranges):
        raise ValueError("invalid extent")
    if any(b > c for (_, b), (c, _) in zip(ranges, ranges[1:])):
        raise ValueError("overlapping source extents")
    return (ranges[0][0] - GUARD * SECTOR,
            ((ranges[-1][1] + SECTOR - 1) // SECTOR + GUARD) * SECTOR)


def oracle_row(target, window, start, original):
    logical, extents = 0, []
    for sector, length in target.extents:
        pos = sector * SECTOR - start
        if not (0 <= pos < pos + length <= len(window)) or (
                window[pos:pos + length] != original[logical:logical + length]):
            raise ValueError(f"{target.name}: fragment disagrees with original at sector {sector}")
        extents.append({"source_sector": sector, "window_offset": pos,
                        "original_offset": logical, "bytes": length})
        logical += length
    if target.partial:
        if not 0 < logical < len(original) or original[logical:] in window:
            raise ValueError(f"{target.name}: expected a missing tail")
    elif logical != len(original):
        raise ValueError(f"{target.name}: declared complete with missing bytes")
    return {"id": target.name, "state": "partial" if target.partial else "complete",
            "size": logical, "sha256": sha(original[:logical]),
            "original_size": len(original), "original_sha256": sha(original), "extents": extents}


def load_pins(path, wanted):
    if path is None:
        return None
    path = local_path(path)
    safe_dir(path.parent)
    regular(path, 8 * 1024)
    with path.open("rb") as f:
        data = f.read(8 * 1024 + 1)
    if len(data) > 8 * 1024:
        raise ValueError("pin file exceeds limit")
    def unique(pairs):
        items = dict(pairs)
        if len(items) != len(pairs):
            raise ValueError("duplicate key in pin file")
        return items
    pins = json.loads(data, object_pairs_hook=unique)
    if not isinstance(pins, dict) or set(pins) != wanted or any(
            not isinstance(v, str) or not re.fullmatch(r"[0-9a-f]{64}", v) for v in pins.values()):
        raise ValueError("pins must give one lowercase SHA-256 per original and raw source")
    return pins


def build(source_dir, output_dir, pins_path=None, *, cases=CASES, synthetic=False):
    """No output is opened until ALL four windows and original bytes pass."""
    src, dst = safe_dir(source_dir), local_path(output_dir)
    safe_dir(dst.parent)
    if os.path.lexists(dst) or src in dst.parents or dst in src.parents:
        raise ValueError("choose a new output directory separate from the source directory")

    if not synthetic and cases != CASES:
        raise ValueError("the published corpus has a fixed layout")
    if not 1 <= len(cases) <= len(CASES) or len({c.id for c in cases}) != len(cases):
        raise ValueError("invalid number of cases or duplicate ID")
    for c in cases:
        if (not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", c.id) or not 1 <= len(c.targets) <= 2 or
                any(not re.fullmatch(r"[A-Za-z0-9_-]{1,64}\.jpg", t.name) for t in c.targets)):
            raise ValueError("invalid case or target name")
    originals = {}
    wanted = {case.filename for case in cases} | {t.name for c in cases for t in c.targets}
    pins = load_pins(pins_path, wanted)
    def check_pin(name, digest):
        if pins is not None and digest != pins[name]:
            raise ValueError(f"SHA-256 pin mismatch for {name}")

    for case in cases:
        for target in case.targets:
            if target.name not in originals:
                path = src / target.name
                if regular(path, MAX_ORIGINAL) != target.original_size:
                    raise ValueError(f"wrong original size: {target.name}")
                with path.open("rb") as f:
                    data = f.read(target.original_size + 1)
                if len(data) != target.original_size or not data.startswith(b"\xff\xd8\xff"):
                    raise ValueError(f"wrong JPEG original: {target.name}")
                check_pin(target.name, sha(data))
                originals[target.name] = data
    rows, windows = [], []
    for case in cases:
        names = [name for name in (case.filename, case.filename + ".bz2")
                 if os.path.lexists(src / name)]
        if len(names) != 1:
            raise ValueError(f"expected exactly one of {case.filename} and its .bz2 in source directory")
        start, stop = _span(case)
        window, raw_size, raw_hash = capture(src / names[0], names[0].endswith(".bz2"), start, stop,
                                             (case.last_documented_sector + 1) * SECTOR)
        check_pin(case.filename, raw_hash)
        expected = [oracle_row(t, window, start, originals[t.name]) for t in case.targets]
        image_name = case.id + ".dd"
        rows.append({"id": case.id, "scenario": case.scenario, "image": image_name,
                     "image_sha256": sha(window), "image_bytes": len(window),
                     "source_image": case.filename, "source_offset_bytes": start,
                     "source_bytes": raw_size, "source_sha256": raw_hash, "expected": expected})
        windows.append((image_name, window))

    manifest = {"schema_version": 1, "dataset_kind": "synthetic-control" if synthetic
                else "nist-layout-local-inputs", "sector_bytes": SECTOR, "cases": rows,
                "pins_checked": pins is not None,
                "scope": "Contiguous JPEG-only windows, not full-disk or tool certification results."}
    if not synthetic:
        manifest.update({"reference_layout": INDEX + "ImageLayouts.htm",
                         "reference_originals": INDEX + "TestFiles/index.html",
                         "reference_images": INDEX, "provenance_note":
                         "Byte agreement and local SHA-256 identify these inputs; they do not prove their origin."})
    files = windows + [("manifest.json", (json.dumps(manifest, indent=2) + "\n").encode())]
    dst.mkdir()
    # Manifest last; never overwrite. Leave a failed I/O destination for inspection.
    for name, body in files:
        with (dst / name).open("xb") as f:
            f.write(body)
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--source-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--pins", type=Path, help="trusted JSON pins: two JPEG and four raw .dd digests")
    args = parser.parse_args()
    try:
        manifest = build(args.source_dir, args.output_dir, args.pins)
    except (OSError, EOFError, ValueError) as e:
        print(f"corpus unavailable: {e}", file=sys.stderr)
        return 2
    print(f"Verified {len(manifest['cases'])} JPEG windows against supplied reference originals: "
          f"{args.output_dir / 'manifest.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
