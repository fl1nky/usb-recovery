"""Independent, bounded Windows x64 check of FastVectorScanner on synthetic files only.

No device argument; builds the same small worker for each backend. See
docs/development/native-performance-evaluation.md. Python 3.9+, Git, .NET Framework csc.
"""
import argparse
from collections import Counter
import hashlib
import heapq
import json
import os
from pathlib import Path
import random
import shutil
import statistics
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
INFRA = ROOT / "src/Recovery/Infrastructure"
SOURCE = "src/Recovery/Infrastructure/FastVectorScanner.cs"
BASE = "90b259499968b2d6f737d35041e56acbf8dfc3b1"
WORKER = ROOT / "tests/NativeSignatureBenchmarkWorker.cs"


def exact_matches(data, patterns, limit):
    """Independent byte search, including overlaps, identical patterns and registration order."""
    pending = []
    for i, pattern in enumerate(patterns):
        start = data.find(pattern)
        if start >= 0:
            heapq.heappush(pending, (start, i))
    hits = []
    while pending and len(hits) < limit:
        pos, i = heapq.heappop(pending)
        hits.append((pos, i))
        nxt = data.find(patterns[i], pos + 1)
        if nxt >= 0:
            heapq.heappush(pending, (nxt, i))
    return hits


def fixtures(size_mib):
    size = size_mib << 20
    # Short single-byte, shared-prefix and duplicate patterns; registration order matters.
    edges = [b"Q", b"QRST", b"QRST", b"QR", b"Yabcdef"]
    boundary = bytearray(65549)
    boundary[0:4] = boundary[65533:65537] = b"QRST"
    boundary[65531] = 81
    boundary[-1] = 81
    shorts = b"\x00\x00QRST..\x00Yabcdef\x00QR\x00Q"
    cases = [("boundary-eof", boundary, edges, 65536, 1024, False),
             ("short-read-3", shorts, edges, 3, 1024, False),
             ("dense-cap", b"Q" * 10000, [b"Q", b"QQ", b"Q"], 137, 257, False),
             ("negative", b"Z" * 1024, edges, 11, 40, False)]
    pats = [b"QRST", b"QRSTUVW", b"\x89PNG\r\n\x1a\n", b"%PDF-", b"PK\x03\x04"]
    for name, data in [("random", bytearray(random.Random(68357).randbytes(size))),
                       ("prefix-heavy", bytearray(b"QRxx" * (size // 4)))]:
        for i, pattern in enumerate(pats):
            offset = 123 + (i + 1) * (size // (len(pats) + 1))
            data[offset:offset + len(pattern)] = pattern
        cases.append((name, data, pats, 65536, 100000, True))
    return cases


def compile_worker(csc, out, baseline):
    out.mkdir()
    if baseline:
        old_source = subprocess.check_output(["git", "show", BASE + ":" + SOURCE], cwd=ROOT)
        old_file = out / "FastVectorScanner.cs"
        old_file.write_bytes(old_source)
        files = [old_file]
    else:
        files = [ROOT / SOURCE, INFRA / "NativeSignatureScanV1.cs"]
    exe = out / "Worker.exe"
    subprocess.run([str(csc), "/nologo", "/optimize+", "/platform:x64", "/unsafe+",
                    "/out:" + str(exe), str(WORKER)] + [str(p) for p in files],
                   check=True, stdout=sys.stderr)
    return exe, {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in [WORKER] + files}


def run_worker(exe, path, source, patterns, read_size, cap):
    env = dict(os.environ, USB_RECOVERY_NATIVE_SCAN="1" if source in ("native", "missing-dll") else "0")
    result = subprocess.run([str(exe), str(path), str(read_size), str(cap)] +
                            [pat.hex() for pat in patterns], env=env, cwd=exe.parent,
                            check=True, capture_output=True, timeout=90, text=True)
    lines = result.stdout.splitlines()
    label, ticks, frequency, nread, peak, native, count = lines[0].split()
    if label != "RUN":
        raise RuntimeError("Unknown worker output: " + lines[0][:80])
    hits = [tuple(map(int, row.split(":"))) for row in lines[1:]]
    if int(count) != len(hits):
        raise RuntimeError("Worker result stream incomplete")
    return hits, int(ticks) / int(frequency), int(nread), int(peak), int(native)


def bench(args):
    csc = Path(os.environ["WINDIR"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    with tempfile.TemporaryDirectory(prefix="usb-recovery-synthetic-") as raw:
        temp = Path(raw)
        workers, build_ids = {}, {}
        if not args.skip_baseline:
            workers["historical"], build_ids["historical"] = compile_worker(csc, temp / "old", True)
        if not args.baseline_only:
            workers["managed"], build_ids["current"] = compile_worker(csc, temp / "current", False)
            # Same executable and environment as native; intentionally no DLL.
            workers["missing-dll"] = workers["managed"]
        if args.native_dll:
            target = temp / "with-native"
            target.mkdir()
            workers["native"] = target / "Worker.exe"
            shutil.copyfile(workers["managed"], workers["native"])
            shutil.copyfile(args.native_dll, target / args.native_dll.name)
            build_ids["native_dll_sha256"] = hashlib.sha256(args.native_dll.read_bytes()).hexdigest()
            # Both implementations use ABI v1 and the same DLL basename. The
            # caller must name the source implementation used to build this DLL;
            # these hashes bind that declaration but do not infer DLL provenance.
            native_sources = ROOT / "src/Recovery.Native"
            if args.native_implementation == "c":
                source_root = native_sources / "performance"
                source_paths = ("signature_scan.c", "signature_scan.h")
            else:
                source_root = native_sources / "rust-signature-scan"
                source_paths = ("Cargo.toml", "Cargo.lock", "src/lib.rs")
            build_ids["native_implementation"] = args.native_implementation
            build_ids["native_sources"] = {
                name: hashlib.sha256((source_root / name).read_bytes()).hexdigest()
                for name in source_paths}
        report = {"schema": 1, "baseline_revision": BASE if not args.skip_baseline else None,
                  "builds": build_ids, "native_requested": bool(args.native_dll),
                  "configuration": {"mib": args.mib, "timed_repeats": args.repeats,
                      "platform": sys.platform, "worker_arch": "x64", "python": sys.version.split()[0]},
                  "cases": {}}
        ok = True
        for name, data, pats, short, cap, timed in fixtures(args.mib):
            expected = exact_matches(data, pats, cap)
            path = temp / (name + ".synthetic")
            path.write_bytes(data)
            case = {"sha256": hashlib.sha256(data).hexdigest(), "input_bytes": len(data),
                    "expected_hits": len(expected), "runs": {}}
            lanes = list(workers)
            if timed:
                lanes = [x for x in lanes if x != "missing-dll"]
            for rep in range(args.repeats if timed else 1):
                # Rotate lane order to avoid always giving one implementation a colder cache.
                for lane in lanes[rep % len(lanes):] + lanes[:rep % len(lanes)]:
                    hits, elapsed, nread, rss, native = run_worker(workers[lane], path, lane, pats, short, cap)
                    row = case["runs"].setdefault(lane, {"ordered_exact": True, "backend_ok": True,
                        "full_input_read": True, "extra_hits": 0, "missing_hits": 0,
                        "seconds": [], "peak_working_set_bytes": [], "native_windows": []})
                    backend_ok = native > 0 if lane == "native" and timed else lane == "native" or native == 0
                    row["ordered_exact"] &= hits == expected
                    row["backend_ok"] &= backend_ok
                    row["full_input_read"] &= nread == len(data)
                    row["extra_hits"] = max(row["extra_hits"], sum((Counter(hits) - Counter(expected)).values()))
                    row["missing_hits"] = max(row["missing_hits"], sum((Counter(expected) - Counter(hits)).values()))
                    row["seconds"].append(elapsed)
                    row["peak_working_set_bytes"].append(rss)
                    row["native_windows"].append(native)
                    if lane != "historical":
                        ok &= hits == expected and backend_ok and (not timed or nread == len(data))
            for lane, row in case["runs"].items():
                if timed and row["ordered_exact"] and row["backend_ok"] and row["full_input_read"]:
                    seconds = statistics.median(row["seconds"])
                    row["median_mib_per_second"] = round(len(data) / (1 << 20) / seconds, 2)
            report["cases"][name] = case
        # A baseline failure is an observation about old code, not a passing recovery benchmark.
        report["current_gates_pass"] = bool(ok) if not args.baseline_only else None
        report["native_measured"] = bool(args.native_dll) and all(
            min(report["cases"][name]["runs"]["native"]["native_windows"]) > 0
            for name in ("random", "prefix-heavy"))
        return report, ok


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-dll", type=Path, help="Local x64 DLL built from this checkout; preserve its expected basename.")
    parser.add_argument("--native-implementation", choices=("c", "rust"), default="c",
                        help="Source implementation used to build the supplied DLL (default: c).")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--skip-baseline", action="store_true", help="For shallow clones without the pinned Git object.")
    group.add_argument("--baseline-only", action="store_true", help="Characterize the pinned historical implementation only.")
    parser.add_argument("--repeats", type=int, default=5, choices=range(1, 16), metavar="1..15")
    parser.add_argument("--mib", type=int, default=4, choices=range(1, 33), metavar="1..32")
    args = parser.parse_args()
    if args.baseline_only and args.native_dll:
        parser.error("--baseline-only cannot select a native DLL")
    if args.native_dll and args.native_dll.name.lower() != "usb-recovery-scan.dll":
        parser.error("--native-dll expects the local build named usb-recovery-scan.dll")
    output, success = bench(args)
    print(json.dumps(output, indent=2))
    sys.exit(0 if success else 1)
