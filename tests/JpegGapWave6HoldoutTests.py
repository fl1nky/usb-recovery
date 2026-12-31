"""Blinded synthetic JPEG holdout for the shipped Python fragmentation stage.

No disk device, external fixture, image path, or user content is accepted. Test
media are generated in memory. Running is opt-in; see --help and the paired report.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
RECEIPT = ROOT / "tests" / "benchmarks" / "wave6-jpeg-holdout.json"
BASE = "2353073f57595664e9289167b3db9a108ad90abd"
DIR = "helpers/recovery_engine"
LIMIT = 48 * 1024
HEX = re.compile(r"[0-9a-f]{64}")
SOURCE_PIN = re.compile(r"[0-9a-f]{40}")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(obj):
    return json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")


def insist(ok, message):
    if not ok:
        raise ValueError(message)


def encode(seed, nx, ny, restart):
    """Fixed image recipe; Pillow/libjpeg differences cannot silently change the holdout."""
    from PIL import Image
    pix = bytes((((x * (seed + 7) + y * (seed + 13)) ^ ((x+y+seed) * (x+3))) +
                  ((x // 5) * (y+1)) + 11 * seed) & 255 for y in range(ny) for x in range(nx))
    buf = io.BytesIO()
    with Image.frombytes("L", (nx, ny), pix) as im:
        im.save(buf, format="JPEG", quality=83, optimize=False, progressive=False,
                restart_marker_blocks=restart)
    return buf.getvalue()


def scan(raw):
    q = raw.index(b"\xff\xda")
    return q + 2 + int.from_bytes(raw[q+2:q+4], "big")


def rst(raw, number):
    runs = [m.end() for m in re.finditer(rb"\xff[\xd0-\xd7]", raw[scan(raw):])]
    return scan(raw) + runs[number]


def pad(raw, prefix):
    body = bytes([0x19]) * prefix + raw
    return body + bytes([0xa3]) * (31 + ((-len(body) - 31) % 512))


def fixture_set():
    """Definitions fixed before exposing candidate implementation or results."""
    from PIL import Image
    a = encode(23, 80, 56, 5)
    b = encode(41, 80, 56, 5)
    c = encode(29, 72, 64, 0)
    d = encode(19, 88, 56, 3)
    cases = {}

    def add(key, kind, body, prefix, originals):
        img = pad(body, prefix)
        insist(0 < len(img) <= LIMIT and len(img) % 512 == 0, "fixture size")
        for raw in originals:
            with Image.open(io.BytesIO(raw)) as im:
                im.load()
        cases[key] = (kind, img, tuple(originals))

    def gap(raw, split, fill, n):
        return raw[:split] + bytes([fill]) * n + raw[split:]

    # The fragmented-only stage is expected to leave intact inputs to the ordinary carver.
    add("I1", "intact", a, 512, [a])
    # Genuine JPEG comment, arbitrary byte value and length allowed; must not be deleted.
    comment = bytes([0xcc]) * 1139
    decorated = c[:2] + b"\xff\xfe" + (len(comment)+2).to_bytes(2, "big") + comment + c[2:]
    add("I2", "intact", decorated, 167, [decorated])
    add("G1", "single-gap", gap(a, rst(a, 2), 0x8c, 4096), 179, [a])
    add("G2", "single-gap", gap(b, rst(b, 5)-17, 0xcc, 1351), 971, [b])
    add("G3", "single-gap", gap(c, scan(c)+379, 0x00, 2048), 83, [c])
    add("G4", "single-gap", gap(d, rst(d, 1)+9, 0x51, 768), 257, [d])
    # Aligned incumbent control; independent bytestream, not a copied regression.
    add("G5", "single-gap", gap(c, 1024, 0xa6, 1536), 512, [c])
    add("M1", "missing", a[:rst(a, 3)] + b"\xb2"*1024 + a[rst(a, 3)+47:], 139, [a])
    add("M2", "missing", c[:-93] + b"\x00"*671, 443, [c])
    # Two distinct viable JPEG tails with shared prefix: neither ownership hypothesis is privileged.
    qa, qb = rst(a, 3), rst(b, 3)
    alt = a[:qa] + b[qb:]
    with Image.open(io.BytesIO(a)) as ai, Image.open(io.BytesIO(alt)) as bi:
        insist(ai.size == bi.size and ai.tobytes() != bi.tobytes(), "ambiguous oracles must differ")
    add("A1", "ambiguous", a[:qa] + b"\x6b"*1536 + a[qa:] + b"\xde"*1024 + b[qb:],
        311, [a, alt])
    return cases


def manifest(cases):
    return [{"case": key, "stratum": kind, "image_bytes": len(image), "image_sha256": sha(image),
             "oracle": [{"bytes": len(x), "sha256": sha(x)} for x in originals]}
            for key, (kind, image, originals) in cases.items()]

FROZEN_MANIFEST = "0b1bceb91947cb6482284528850f9f7539fb0ffb24a29994b9a6363ea4e9d5d4"
FROZEN_POLICY = "9b608a3d73e93795878c9a8cc710580ffb5829ee6e0af8aa80d1da816dae1b82"
HELPER_NAME = re.compile(r"[a-zA-Z0-9_]+\.py")
# Static in-project import closure of fragmented_photos. Do not mix in unrelated
# recovery modules being developed in parallel; the runner copies no others.
STAGE_FILES = frozenset(n + ".py" for n in (
    "fragmented_photos", "jpeg_entropy_native", "jpeg_fragments", "jpeg_sector_runs",
    "png_fragments", "png_sector_index", "png_streaming", "recovery_checkpoint"))
CHECK_DRIVER = ("import sys;from pathlib import Path;sys.path.insert(0,sys.argv[1]);"
                "from fragmented_photos import recover;recover(Path(sys.argv[2]),Path(sys.argv[3]))")


def verify_corpus():
    doc = json.loads(RECEIPT.read_bytes())
    cases = fixture_set()
    rows = manifest(cases)
    insist(doc["fixtures"] == rows and doc["manifest_sha256"] == FROZEN_MANIFEST
           and sha(canonical(rows)) == FROZEN_MANIFEST, "changed generator/codec, inputs or oracle; not scored")
    insist(doc["baseline_commit"] == BASE and sha(canonical(doc["score_policy"])) == FROZEN_POLICY,
           "changed comparator or scoring policy")
    return cases


def source_snapshot(revision, dest):
    """Use only the Python stage, not user media, installed helpers or native binaries."""
    dest.mkdir()
    if revision == "worktree":
        rows = {}
        for name in sorted(STAGE_FILES):
            p = ROOT / DIR / name
            insist(p.is_file() and not p.is_symlink() and HELPER_NAME.fullmatch(p.name)
                   and p.stat().st_size <= 2*1024*1024, "unexpected worktree helper")
            rows[p.name] = p.read_bytes()
    else:
        insist(SOURCE_PIN.fullmatch(revision), "supply a full lowercase commit SHA")
        data = subprocess.check_output(["git", "archive", "--format=zip", revision,
                                        *[DIR + "/" + n for n in sorted(STAGE_FILES)]], cwd=ROOT, timeout=30)
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            members = [x for x in archive.infolist() if not x.is_dir()]
            insist(1 <= len(members) <= 200 and sum(x.file_size for x in members) <= 8*1024*1024,
                   "unexpected helper archive")
            rows = {}
            for entry in members:
                name = entry.filename.removeprefix(DIR + "/")
                insist(entry.filename == DIR + "/" + name and HELPER_NAME.fullmatch(name)
                       and name not in rows, "unexpected helper archive member")
                rows[name] = archive.read(entry)
    insist(set(rows) == STAGE_FILES and sum(map(len, rows.values())) <= 8*1024*1024,
           "incomplete stage sources")
    for name, payload in rows.items():
        (dest / name).write_bytes(payload)
    # CRLF in a Windows checkout and LF in git must have the same Python source identity.
    return sha(canonical({k: sha(v.replace(b"\r\n", b"\n")) for k, v in rows.items()}))


def classify(status):
    if status == "progressive_partial_precision_candidate":
        return "partial"
    if status == "jpeg_gap_ambiguous_candidate":
        return "ambiguous"
    if status.startswith("jpeg_") and status.endswith("_structural_candidate"):
        return "structural"
    raise ValueError(f"unrecognised candidate status {status!r}; not scored")


def replay_extents(extents, image):
    insist(isinstance(extents, list) and 1 <= len(extents) <= 8192, "invalid extents")
    raw = bytearray()
    occupied = []
    for e in extents:
        pos, off, count = e["ImageOffset"], e["LogicalOffset"], e["Length"]
        insist(all(type(n) is int for n in (pos, off, count)) and off == len(raw) and 0 < count
               and 0 <= pos <= len(image)-count and off+count <= len(image), "invalid extent")
        occupied.append((pos, pos+count))
        raw.extend(image[pos:pos+count])
    occupied.sort()
    insist(all(x[1] <= y[0] for x,y in zip(occupied, occupied[1:])), "overlapping extents")
    return bytes(raw)


def verify_exports(result, out, image, originals):
    rows = result["Files"]
    insist(isinstance(rows, list) and len(rows) == result["Candidates"] <= 32, "invalid result count")
    observed = {}
    for r in rows:
        digest, n, name, status = r["Sha256"], r["Bytes"], r["Path"], r["Status"]
        insist(isinstance(digest, str) and HEX.fullmatch(digest) and type(n) is int
               and 0 < n <= len(image) and name == f"jpeg-{digest}.jpg" and digest not in observed,
               "bad export manifest")
        p = out / name
        insist(p.is_file() and not p.is_symlink() and p.stat().st_size == n, "bad output file")
        data = p.read_bytes()
        insist(sha(data) == digest and replay_extents(r["Extents"], image) == data,
               "declared bytes or range provenance mismatch")
        for extents in r.get("AlternateExtents", []):
            insist(replay_extents(extents, image) == data, "bad alternative extent mapping")
        observed[digest] = {"sha256":digest,"bytes":n,"status":status,"class":classify(status),
                            "oracle_match":any(data == raw for raw in originals)}
    expected_names = {"report.json"} | {f"jpeg-{k}.jpg" for k in observed}
    insist({p.name for p in out.iterdir()} == expected_names, "undeclared files in completed export")
    return sorted(observed.values(), key=lambda row: row["sha256"])


def run_version(rev, cases, root, inputs):
    helpers = root / "h"
    hp = source_snapshot(rev, helpers)
    clean = {k:v for k,v in os.environ.items() if not k.upper().startswith(("USB_RECOVERY_", "PYTHON"))}
    scores = {}
    for key, (kind, image, orig) in cases.items():
        src = inputs / (key + ".img")
        insist(src.is_file() and src.read_bytes() == image, "source changed before analysis")
        out = root / key
        job = subprocess.run([sys.executable, "-I", "-B", "-c", CHECK_DRIVER, str(helpers),
                              str(src), str(out)], cwd=root, env=clean,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=35)
        insist(job.returncode == 0, f"{key}: worker exit {job.returncode}; "
               + job.stderr.decode("utf-8", "replace")[-1200:])
        report = out / "report.json"
        insist(report.is_file() and report.stat().st_size <= 512*1024, "missing or excessive report")
        r = json.loads(report.read_bytes())
        insist(r["SourceUnchanged"] is True and r["SourceSha256"] == sha(image)
               and src.read_bytes() == image, "input changed during analysis")
        skips = r.get("Skipped")
        insist(isinstance(skips, dict) and len(skips) <= 256
               and all(isinstance(k, str) and type(n) is int and n >= 0 for k,n in skips.items()),
               "bad skip counters")
        if r["Status"] != "complete":
            scores[key] = {"scan":"not-scored-" + str(r["Status"]), "exports":None, "skipped":skips}
            continue
        scores[key] = {"scan":"complete", "exports":verify_exports(r, out, image, orig),
                       "skipped":skips}
    totals = {"cases":len(cases),"scored":0,"single_gap_cases_scored":0,"single_gap_exact":0,
              "intact_cases_with_fragmented_exports":0,"missing_cases_with_nonpartial_exports":0,
              "ambiguous_cases_abstained":0,"ambiguous_cases_with_ambiguous_exports":0,
              "ambiguous_cases_with_ambiguity_skip":0,
              "ambiguous_cases_with_unqualified_structural_exports":0,
              "exports_outside_oracle":0,"exports_total":0}
    for key,(kind, _, _) in cases.items():
        entries = scores[key]["exports"]
        if entries is None:
            continue
        totals["scored"] += 1
        totals["exports_total"] += len(entries)
        totals["exports_outside_oracle"] += sum(not x["oracle_match"] for x in entries)
        if kind == "single-gap":
            totals["single_gap_cases_scored"] += 1
            totals["single_gap_exact"] += any(x["oracle_match"] for x in entries)
        elif kind == "intact":
            totals["intact_cases_with_fragmented_exports"] += bool(entries)
        elif kind == "missing":
            totals["missing_cases_with_nonpartial_exports"] += any(x["class"] != "partial" for x in entries)
        elif kind == "ambiguous":
            totals["ambiguous_cases_abstained"] += not entries
            totals["ambiguous_cases_with_ambiguous_exports"] += any(x["class"] == "ambiguous" for x in entries)
            totals["ambiguous_cases_with_ambiguity_skip"] += any(
                n > 0 and "ambigu" in name.lower() for name,n in scores[key]["skipped"].items())
            totals["ambiguous_cases_with_unqualified_structural_exports"] += any(
                x["class"] == "structural" for x in entries)
    return {"helpers_lf_sha256":hp,"totals":totals,"scores":scores}


def run(candidate=None, repeat=1):
    cases = verify_corpus()
    versions = {"base":BASE}
    if candidate is not None:
        versions["candidate"] = candidate
    scratch_root = ROOT / ".build"
    scratch_root.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="w6ho-", dir=scratch_root) as tmp:
        tmp = Path(tmp)
        inputs = tmp/"in"
        inputs.mkdir()
        for key, (_,image,_) in cases.items():
            (inputs / (key+".img")).write_bytes(image)
        snapshots = {}
        for version, rev in versions.items():
            for n in range(repeat):
                folder = tmp / f"{version}{n}"
                folder.mkdir()
                r = run_version(rev, cases, folder, inputs)
                if n == 0:
                    snapshots[version] = r
                else:
                    insist(r == snapshots[version], f"{version}: receipts differ on rerun")
    return snapshots


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", help="full commit SHA, or 'worktree' once changes are frozen")
    parser.add_argument("--repeat", type=int, choices=(1,2), default=1)
    parser.add_argument("--corpus-only", action="store_true", help="verify frozen manifest + codec only")
    parser.add_argument("--verify-receipt", action="store_true",
                        help="rerun against HEAD (or --candidate) and compare the stored evidence")
    args = parser.parse_args()
    if args.corpus_only:
        print(f"{FROZEN_MANIFEST}  {len(verify_corpus())} frozen images")
        return
    if args.verify_receipt:
        doc = json.loads(RECEIPT.read_bytes())
        rev = args.candidate or subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT).decode().strip()
        got = run(rev, args.repeat)
        insist(got == doc["observations"], "current commit does not reproduce stored source/observations")
        print("PASS: input hashes, both source fingerprints, exports, extent replay and scores")
    else:
        print(json.dumps(run(args.candidate, args.repeat), indent=2))


if __name__ == "__main__":
    main()
