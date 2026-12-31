"""Paired, offline, target-scoped JPEG recovery on bounded, regular-file windows.

Windows + .NET Framework 4.x csc + Python 3.11+ with Pillow + git objects for both
pins. --smoke is an independent generated fixture, NOT a CFReDS benchmark. After
tests/nist_graphic_corpus.py independently materializes its verified local corpus,
use --manifest <newdir>/manifest.json. No downloading, raw disks or installed app.
The actual managed contiguous and Python fragmented stages run on each window;
not the GUI, a packaged release, an entire disk, or an opt-in Rust speed trial.
"""
import argparse
from collections import Counter
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import zipfile

ROOT = Path(__file__).resolve().parents[1]
PINS = {"baseline": "90b259499968b2d6f737d35041e56acbf8dfc3b1",
        "candidate": "e9e1cc7f4765994a9980955fae6de30ca4edd213"}
MIB = 1024**2
MAX_IMAGE, MAX_INPUT_TOTAL, MAX_REPORT, MAX_SCRATCH = 2*MIB, 8*MIB, 2*MIB, 64*MIB
MAX_CASES, MAX_EXPORTS = 8, 512
SCAN_SECONDS = 75  # identical per-stage timeout, no per-case tuning
HEX = re.compile(r"[0-9a-f]{64}\Z")
COMPLETE_STATUS = {"jpeg_gap_structural_candidate", "jpeg_gap_ambiguous_candidate",
                   "jpeg_restart_structural_candidate", "jpeg_progressive_structural_candidate",
                   "png_crc_zlib_reassembled_candidate"}
PARTIAL_STATUS = {"progressive_partial_precision_candidate"}
CS_DRIVER = """using System.Threading;
using UsbRecovery;
internal static class NistGraphicWorker {
    static void Main(string[] args) {
        ExtraPhotoSearch.Recover(args[0], args[1], CancellationToken.None, null);
    }
}
"""
# Same callable as the shipped protocol handler. -I excludes user/working paths;
# import only extracted pinned helper modules and the installed Pillow dependency.
PY_DRIVER = ("import sys; from pathlib import Path; sys.path.insert(0,sys.argv[1]); "
             "from fragmented_photos import recover; recover(Path(sys.argv[2]),Path(sys.argv[3]))")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def plain(path):
    """Reject devices, UNC, ADS and redirected parents before opening any input."""
    raw = str(path)
    require(not raw.startswith(("\\\\", "//")), "Local regular paths only")
    p = Path(os.path.abspath(raw))
    if os.name == "nt":
        def reserved(seg):
            check = getattr(os.path, "isreserved", None)
            return ":" in seg or (check(seg) if check else Path(seg).is_reserved())
        require(not p.drive.startswith("\\\\") and not any(reserved(s) for s in p.parts[1:]),
                "Device, UNC and alternate streams are not inputs")
    for node in (*reversed(p.parents), p):
        try:
            s = node.lstat()
        except FileNotFoundError:
            continue
        require(not stat.S_ISLNK(s.st_mode) and not getattr(s, "st_file_attributes", 0) & 0x400,
                "Symlinks and reparse points are not benchmark inputs/outputs")
    return p


def regular(path, cap):
    p = plain(path)
    s = p.stat()
    require(stat.S_ISREG(s.st_mode) and s.st_size <= cap, "Not a bounded regular file")
    return p


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def bounded_json_bytes(path):
    with regular(path, MAX_REPORT).open("rb") as f:
        data = f.read(MAX_REPORT + 1)
    require(len(data) <= MAX_REPORT, "JSON file grew beyond limit")
    return data


def decode_json(data):
    def unique(pairs):
        obj = {}
        for k, v in pairs:
            require(k not in obj, "Duplicate JSON field")
            obj[k] = v
        return obj
    return json.loads(data.decode("utf-8-sig"), object_pairs_hook=unique)


def read_json(path):
    return decode_json(bounded_json_bytes(path))


def runtime_env():
    return {k: v for k, v in os.environ.items()
            if not k.upper().startswith(("USB_RECOVERY_", "PYTHON"))}


def compile_pin(revision, work):
    work.mkdir()
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=ROOT, timeout=30)
    actual = git("rev-parse", "--verify", revision + "^{commit}").decode("ascii").strip()
    require(actual == revision, "Pin absent or ambiguous")
    archive = work / "sources.zip"
    git("archive", "--format=zip", "--output=" + str(archive), revision, "src/Recovery",
        ":(glob)helpers/recovery_engine/*.py")
    helpers = work / "helpers"
    helpers.mkdir()
    cs = []
    hashes = {}
    with zipfile.ZipFile(regular(archive, 24*MIB)) as z:
        chosen = [f for f in z.infolist() if f.filename.startswith("src/Recovery/") and
                  f.filename.endswith(".cs") or
                  re.fullmatch(r"helpers/recovery_engine/[a-z_0-9]+\.py", f.filename)]
        require(0 < len(chosen) <= 500 and sum(f.file_size for f in chosen) <= 24*MIB,
                "Unexpected size of pinned sources")
        for f in chosen:
            data = z.read(f)
            hashes[f.filename] = sha(data)
            if f.filename.endswith(".cs"):
                p = work / ("s%04d.cs" % len(cs))
                cs.append(p)
            else:
                p = helpers / Path(f.filename).name
            p.write_bytes(data)
    require(cs and (helpers / "fragmented_photos.py").exists(), "Missing recovery entrypoints")
    driver = work / "driver.cs"
    driver.write_text(CS_DRIVER, encoding="utf-8")
    compiler = Path(os.environ["WINDIR"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    exe = work / "worker.exe"
    libraries = ["System.IO.Compression", "System.IO.Compression.FileSystem", "System.Windows.Forms",
                 "System.Drawing", "System.Web.Extensions", "System.Runtime.WindowsRuntime", "System.Xaml"]
    wpf = ["PresentationCore", "PresentationFramework", "WindowsBase", "WindowsFormsIntegration"]
    opts = ["/nologo", "/optimize+", "/codepage:65001", "/platform:x64", "/main:NistGraphicWorker",
            '/out:"%s"' % exe, *["/reference:%s.dll" % n for n in libraries],
            *['/reference:"%s"' % (compiler.parent / "WPF" / (n+".dll")) for n in wpf],
            *['"%s"' % x for x in cs + [driver]]]
    rsp = work / "compile.rsp"
    rsp.write_text("\n".join(opts) + "\n", encoding="utf-8-sig")
    subprocess.run([str(compiler), "@"+str(rsp)], check=True, timeout=50,
                   cwd=work, stdout=sys.stderr, env=runtime_env())
    return exe, helpers, {"commit": revision, "source_files": len(chosen),
                          "source_manifest_sha256": sha(json.dumps(hashes, sort_keys=True).encode())}


def check_scratch(work):
    count = size = 0
    for d, _, names in os.walk(work):
        for name in names:
            try:
                info = (Path(d) / name).stat()
            except FileNotFoundError:
                continue  # atomic checkpoint rename
            count += 1
            size += info.st_size
            if count > 4096 or size > MAX_SCRATCH:
                raise RuntimeError("Stage scratch budget exceeded; no score")


def run_guarded(argv, work):
    """Isolate stage lifetime; soft-disk guard also accounts for journals/logs."""
    begin = time.monotonic()
    with (work / "worker.log").open("xb") as log:
        proc = subprocess.Popen(argv, cwd=work, stdout=log, stderr=subprocess.STDOUT,
                                stdin=subprocess.DEVNULL, env=runtime_env())
        try:
            while proc.poll() is None:
                if time.monotonic() - begin > SCAN_SECONDS:
                    raise RuntimeError("Stage timed out; no score")
                check_scratch(work)
                time.sleep(0.10)
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait()
    check_scratch(work)
    if proc.returncode:
        # Worker diagnostics may contain local paths; don't put them in the JSON report.
        raise RuntimeError("Stage exit code %d; no score" % proc.returncode)
    return round(time.monotonic() - begin, 3)


def safe_leaf(name):
    require(isinstance(name, str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,150}", name),
            "Expected plain relative filename")
    return name


def project_stage(rows, raw_root, stage, bins):
    """Copy all payloads to score bins by *engine status*, never by truth/filename hints."""
    count = Counter()
    require(len(rows) <= MAX_EXPORTS, "Too many export rows")
    observed = set()
    for i, row in enumerate(rows):
        if stage == "contiguous":
            parts = row["path"].replace("\\", "/").split("/")
            require(len(parts) == 2 and parts[0] == "extra-photos", "Invalid contiguous export path")
            filename, size, key, status = parts[1], row["size"], row["sha256"], "byte-offset-structural"
            dest = "complete"
        else:
            filename, size, key, status = row["Path"], row["Bytes"], row["Sha256"], row["Status"]
            require(status in COMPLETE_STATUS | PARTIAL_STATUS, "Unexpected fragmented candidate status")
            dest = "partial" if status in PARTIAL_STATUS else "complete"
        p = regular(raw_root / safe_leaf(filename), MAX_IMAGE)
        require(p not in observed and isinstance(key, str) and HEX.fullmatch(key.lower()) and
                type(size) is int and size == p.stat().st_size > 0 and digest(p) == key.lower(),
                "Export does not match engine manifest")
        observed.add(p)
        count[status] += 1
        shutil.copyfile(p, bins[dest] / ("%s-%04d%s" % (stage, i, p.suffix)))
    sidecars = {"report.json", "job.incomplete"} if stage == "fragmented" else set()
    raw_files = {p for p in raw_root.iterdir() if p.name not in sidecars} if raw_root.exists() else set()
    require(raw_files == observed, "Undeclared exports in engine output; no score")
    return dict(count)


def measure_pin(exe, helpers, image, image_sha, expected, work):
    from nist_graphic_score import score_case
    work.mkdir()
    bins = {s: work / s for s in ("complete", "partial")}
    for d in bins.values():
        d.mkdir()
    stages = {}
    result = {"stages": stages, "score": None}
    try:
        for stage in ("contiguous", "fragmented"):
            d = work / stage
            d.mkdir()
            out = d / "exports"
            if stage == "contiguous":
                out.mkdir()
                cmd = [str(exe), str(image), str(out)]
            else:
                cmd = [sys.executable, "-I", "-B", "-c", PY_DRIVER, str(helpers), str(image), str(out)]
            wall = run_guarded(cmd, d)
            require(digest(image) == image_sha, "Worker changed identical input")
            if stage == "contiguous":
                r = read_json(out / "extra-photo-search.json")
                raw, rows, status = out / "extra-photos", r["files"], r["status"]
                require(r["candidates"] == len(rows), "Contiguous export count mismatch")
            else:
                r = read_json(out / "report.json")
                raw, rows, status = out, r["Files"], r["Status"]
                require(status != "complete" or not (out / "job.incomplete").exists(),
                        "Engine completed flag contradicts incomplete job marker")
                require(r["SourceUnchanged"] is True and r["SourceSha256"] == image_sha
                        and r["Candidates"] == len(rows), "Fragmented source/export count mismatch")
            stages[stage] = {"status": status, "wall_seconds_including_startup_and_poll": wall,
                             "exports": len(rows), "engine_statuses": project_stage(rows, raw, stage, bins)}
            if stage == "fragmented":
                stages[stage]["skipped"] = r.get("Skipped", {})
            require(status in {"complete", "limited"}, "Unknown engine status")
        if any(s["status"] != "complete" for s in stages.values()):
            result["status"] = "incomplete-stage-not-scored"
        else:
            result["score"] = score_case(expected, bins["complete"], bins["partial"])
            result["status"] = "scored"
    except (OSError, RuntimeError, ValueError, KeyError) as error:
        # Finite budget, unavailable tool or failed scan are never converted to zero recovery.
        result.update(status="not-scored", reason=str(error) if isinstance(error, (ValueError, RuntimeError))
                      else type(error).__name__)
    return result


def make_smoke(directory):
    from PIL import Image
    directory.mkdir()
    # Deterministic patterned pixels; original bytes encoded independently of the recovery engine.
    pixels = bytes((x*31 + y*17 + x*y) % 256 for y in range(48) for x in range(64))
    enc = io.BytesIO()
    with Image.frombytes("L", (64,48), pixels) as im:
        im.save(enc, format="JPEG", quality=86, optimize=False)
    jpeg = enc.getvalue()
    require(len(jpeg) > 1024, "Unexpected JPEG encoder output")
    restarts = io.BytesIO()
    with Image.frombytes("L", (64,48), pixels) as im:
        im.save(restarts, format="JPEG", quality=86, restart_marker_blocks=4)
    joined = restarts.getvalue()
    cut = joined.index(bytes.fromhex("ffd1")) + 2
    # Deliberately leave a hole in the logical JPEG. A permissive contiguous marker
    # parser may export a bytestream containing that gap; score all such outputs too.
    fragments = joined[:cut] + bytes([0xcc])*4096 + joined[cut:]
    cases = []
    for case, state, stored, expected, original in [
            ("S0", "complete", jpeg, jpeg, jpeg),
            ("S1", "partial", jpeg[:1024], jpeg[:1024], jpeg),
            ("S2", "complete", fragments, joined, joined)]:
        window = bytes([0xcc])*512 + stored + bytes([0xcc])*(-len(stored) % 512)
        (directory/(case+".dd")).write_bytes(window)
        cases.append({"id": case, "image": case+".dd", "image_bytes": len(window),
                      "image_sha256": sha(window), "expected": [{"id": "owned.jpg", "state": state,
                          "size": len(expected), "sha256": sha(expected), "original_size": len(original),
                          "original_sha256": sha(original)}]})
    mf = directory / "manifest.json"
    mf.write_text(json.dumps({"schema_version": 1, "cases": cases}), encoding="utf-8")
    return mf


def paired(manifest, scratch, *, synthetic=False):
    from PIL import __version__ as pillow
    mf = regular(manifest, MAX_REPORT)
    manifest_bytes = bounded_json_bytes(mf)
    m = decode_json(manifest_bytes)
    require(m["schema_version"] == 1 and isinstance(m["cases"], list)
            and 0 < len(m["cases"]) <= MAX_CASES, "Unknown or oversized case manifest")
    comp = {}
    result = {"schema": 1, "corpus_kind": "generated-smoke-not-NIST" if synthetic else
              ("adapter-synthetic-control-not-NIST" if m.get("dataset_kind") == "synthetic-control"
               else "external-window-manifest-not-independently-authenticated"),
              "manifest_sha256": sha(manifest_bytes), "pins": {},
              "python": sys.version.split()[0], "pillow": pillow, "case_results": [],
              "scope": "Two raw-photo default stages, native opt-ins off. No packaging, UI, "
                       "PhotoRec, or device comparison. Whole-length structural exports (including ambiguous) are "
                       "candidates, not authenticated originals. Precision is target-scoped."}
    for name, rev in PINS.items():
        exe, helpers, meta = compile_pin(rev, scratch / name)
        comp[name] = exe, helpers
        result["pins"][name] = meta
    total = 0
    case_ids = set()
    for case in m["cases"]:
        ident = safe_leaf(case["id"])
        require(ident not in case_ids, "Repeated case")
        case_ids.add(ident)
        image = regular(mf.parent / safe_leaf(case["image"]), MAX_IMAGE)
        require(image.suffix.lower() == ".dd", "Expected .dd regular window")
        size = image.stat().st_size
        require(type(case.get("image_bytes")) is int and case["image_bytes"] == size > 0 and
                size % 512 == 0 and HEX.fullmatch(case.get("image_sha256", "")),
                "Missing or inconsistent window-byte/hash pins")
        total += size
        require(total <= MAX_INPUT_TOTAL and 0 < len(case["expected"]) <= 64,
                "Input corpus or oracle size limit")
        fixed = scratch / ("input-%02d.dd" % len(case_ids))
        shutil.copyfile(image, fixed)
        key = digest(fixed)
        require(key == case["image_sha256"] == digest(image), "Window digest mismatch")
        truth_keys = ("id", "state", "size", "sha256", "original_size", "original_sha256")
        row = {"id": ident, "window_sha256": key, "window_bytes": size,
               "expected": [{k: entry[k] for k in truth_keys if k in entry}
                            for entry in case["expected"]]}
        if "source_sha256" in case:
            require(isinstance(case["source_sha256"], str) and HEX.fullmatch(case["source_sha256"]),
                    "Invalid manifest source hash")
            row["source_sha256_from_manifest"] = case["source_sha256"]
        for name, (exe, helpers) in comp.items():
            row[name] = measure_pin(exe, helpers, fixed, key, case["expected"],
                                    scratch / ("%s-case-%02d" % (name, len(case_ids))))
            require(digest(fixed) == key, "Paired source changed; abort")
        require(digest(image) == key, "Original window changed; abort")
        result["case_results"].append(row)
    require(sha(bounded_json_bytes(mf)) == result["manifest_sha256"], "Manifest changed during run")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--smoke", action="store_true")
    source.add_argument("--manifest", type=Path)
    parser.add_argument("--report", type=Path, help="new .json file; never overwritten")
    args = parser.parse_args()
    require(os.name == "nt", "Managed paired runner requires Windows; no benchmark was executed")
    target = plain(args.report) if args.report else None
    if target is not None:
        require(not target.exists() and target.suffix.lower() == ".json" and target.parent.is_dir(),
                "Report must be a NEW .json under an existing directory")
    # Keep temporary worker path short for .NET Framework and clean up raw bytes on exit.
    with tempfile.TemporaryDirectory(prefix="usb-nist-") as tmp:
        base = Path(tmp)
        manifest = make_smoke(base / "fixture") if args.smoke else args.manifest
        report = paired(manifest, base, synthetic=args.smoke)
    data = json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    if target:
        with target.open("x", encoding="utf-8", newline="\n") as f:
            f.write(data)
    else:
        sys.stdout.write(data)
    return 0 if all(row[n]["status"] == "scored" for row in report["case_results"] for n in PINS) else 2


if __name__ == "__main__":
    raise SystemExit(main())
