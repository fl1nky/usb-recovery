"""Paired managed/C/Rust benchmark on generated signature fixtures only."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import statistics
import tempfile

import native_signature_benchmark as benchmark

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-dll", type=Path, default=ROOT / ".build/perf-rust/abi/usb-recovery-scan.dll")
    parser.add_argument("--c-dll", type=Path, default=ROOT / ".build/perf-native/usb-recovery-scan.dll")
    parser.add_argument("--mib", type=int, choices=range(1, 33), default=16)
    parser.add_argument("--repeats", type=int, choices=range(1, 16), default=9)
    args = parser.parse_args()
    output = ROOT / ".build/perf-rust"
    output.mkdir(parents=True, exist_ok=True)
    csc = Path(os.environ["WINDIR"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    srcs = {"rust": args.rust_dll, "c": args.c_dll}
    report = {"scope": "synthetic input; warm cache; parity, not recovery rate",
              "dll_sha256": {k: hashlib.sha256(v.read_bytes()).hexdigest() for k, v in srcs.items()},
              "mib": args.mib, "measured_repeats": args.repeats, "cases": {}}
    with tempfile.TemporaryDirectory(dir=output, prefix="paired-") as raw:
        temp = Path(raw)
        exe, binding = benchmark.compile_worker(csc, temp / "managed", False)
        report["managed_sources"] = binding
        lanes = {"managed": exe}
        for lane, src in srcs.items():
            dest = temp / lane
            dest.mkdir()
            worker = dest / "Worker.exe"
            shutil.copyfile(exe, worker)
            shutil.copyfile(src, dest / "usb-recovery-scan.dll")
            lanes[lane] = worker
        for name, data, patterns, short, cap, timed in benchmark.fixtures(args.mib):
            if not timed:
                continue
            expected = benchmark.exact_matches(data, patterns, cap)
            path = temp / (name + ".synthetic")
            path.write_bytes(data)
            results = {k: [] for k in lanes}
            peaks = {k: [] for k in lanes}
            order = list(lanes)
            for rep in range(args.repeats + 1):
                for lane in order[rep % 3:] + order[:rep % 3]:
                    hits, elapsed, nread, peak, native = benchmark.run_worker(
                        lanes[lane], path, "native" if lane != "managed" else lane,
                        patterns, short, cap)
                    if hits != expected or nread != len(data) or ((native > 0) != (lane != "managed")):
                        raise AssertionError(f"Parity or backend verification failed: {name}/{lane}")
                    if rep:
                        results[lane].append(elapsed)
                        peaks[lane].append(peak / 1048576)
            report["cases"][name] = {
                "input_sha256": hashlib.sha256(data).hexdigest(),
                "throughput_mib_per_second": {k: round(len(data) / 1048576 / statistics.median(v), 2)
                                              for k, v in results.items()},
                "peak_working_set_mib": {k: round(max(v), 2) for k, v in peaks.items()},
                "seconds": results, "parity": True,
            }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
