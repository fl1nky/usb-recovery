"""Generated-only parity/fallback tests for the optional Rust JPEG checker.

python tests/JpegEntropyNativeBridgeTests.py --dll <built DLL>
Without --dll, verify the default/fallback and canonical-plan checks alone.
No installation, external images, or physical drives are used.
"""
from __future__ import annotations

import argparse
import importlib.util
import os
from pathlib import Path
import random
import shutil
import subprocess
import sys
import tempfile
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
HELPERS = ROOT / "helpers" / "recovery_engine"
sys.path.insert(0, str(HELPERS))
import jpeg_fragments as jf
import jpeg_entropy_native as bridge

SWITCH = "USB_RECOVERY_NATIVE_JPEG_ENTROPY"
DLL = "usb_recovery_jpeg_entropy.dll"
checks = 0


def check(value, description):
    global checks
    checks += 1
    if not value:
        raise AssertionError(description)


def import_bridge(home):
    home.mkdir(parents=True, exist_ok=True)
    path = home / "jpeg_entropy_native.py"
    shutil.copyfile(HELPERS / path.name, path)
    spec = importlib.util.spec_from_file_location("synthetic_" + home.name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def table(rows):
    counts, values = bytearray(16), bytearray()
    for length, syms in rows:
        counts[length - 1] = len(syms)
        values.extend(syms)
    return jf.huffman(bytes(counts), bytes(values))


def stuffed(bits):
    bits += '1' * (-len(bits) % 8)
    data = bytes(int(bits[i:i+8], 2) for i in range(0, len(bits), 8))
    return data.replace(b"\xff", b"\xff\x00")


def python_accept(raw, blocks, mcus):
    try:
        jf.entropy(raw, blocks, mcus)
        return True
    except jf.InvalidJpeg:
        return False


def run(dll_path, location):
    simple = table([(1, [0])])
    blocks = [(simple, simple)]

    # Default path never invokes ctypes or searches for the DLL.
    with patch.dict(os.environ, {SWITCH:"0"}):
        with patch.object(bridge, "_load", side_effect=AssertionError("attempted load while disabled")):
            check(bridge.prepare(blocks) is None, "opt-out")
    check(bridge._canonical(simple) == bytes([1, *([0]*15), 0]), "canonical packing")
    check(bridge._canonical({(1,1):0}) is None, "all-one invalid code")
    check(bridge._canonical({(2,1):0}) is None, "noncanonical code")
    corrupt_fast = dict(simple)
    corrupt_fast["fast8"] = [None] * 256
    check(bridge._canonical(corrupt_fast) is None, "mismatched fast-table is not translated")

    location = Path(location)
    missing_home = location / "absent"
    missing = import_bridge(missing_home)
    bad = import_bridge(location / "malformed")
    (location / "malformed" / DLL).write_bytes(b"not a platform library")
    with patch.dict(os.environ, {SWITCH:"1"}):
        check(missing.prepare(blocks) is None, "missing native file")
        check(bad.prepare(blocks) is None, "bad library falls back")
        if dll_path is None:
            return
        actual_home = location / "actual"
        actual = import_bridge(actual_home)
        shutil.copyfile(dll_path, actual_home / DLL)

        # A real loadable DLL is in the CWD; a missing module-local file
        # must nevertheless leave the Python path active.
        old_cwd = Path.cwd()
        try:
            os.chdir(actual_home)
            missing._load.cache_clear()
            check(missing.prepare(blocks) is None, "must not search CWD")
        finally:
            os.chdir(old_cwd)

        class OldVersion:
            def __call__(self):
                return 2
        class WrongApi:
            ur_jpeg_entropy_abi_version = OldVersion()
        with patch.object(actual.ctypes, "CDLL", return_value=WrongApi()):
            check(actual.prepare(blocks) is None, "wrong ABI not dispatched")
        actual._load.cache_clear()
        p = actual.prepare(blocks)
        check(p is not None, "could not load the real native checker")
        check(p.validate(b"\x3f",1) is True, "actual accept (not fallback)")
        check(p.validate(b"\x00",1) is False, "actual reject (not fallback)")
        check(p.validate(b"\x3f",0) is None, "zero MCUs use Python")
        check(p.validate(b"\x3f",32769) is None, "block budget")
        check(p.validate(bytes(65537),1) is None, "byte budget")
        check(p.validate(bytearray(b"\x3f"),1) is None, "unexpected buffer type")
        check(actual.prepare(blocks*11) is None, "MCU component budget")
        check(actual.prepare([(dict(simple),dict(simple)) for _ in range(5)]) is None, "table budget")
        check(actual.prepare([({(2,1):0},simple)]) is None, "unsupported table fallback")
        check(actual.prepare([(corrupt_fast,simple)]) is None, "inconsistent accelerator fallback")
        with patch.dict(os.environ, {SWITCH:"0"}):
            check(actual.prepare(blocks) is None, "runtime opt-out with DLL still installed")

        # Valid and invalid baseline syntax: amplitude bits, AC EOB and ZRL,
        # stuffing, prefix codes, repeated tables, block phases and padding.
        amp_dc = table([(1,[11])])
        amp_ac = table([(1,[10]), (2,[0])])
        amplitude = stuffed("0" + "1"*11 + "0" + "1"*10 + "10")
        check(b"\xff\x00" in amplitude, "fixture contains stuffed byte")
        dc = table([(1,[0]), (2,[1]), (3,[11]), (9,[2])])
        ac = table([(1,[0]), (2,[0xf0]), (3,[1]), (10,[0x21])])
        illegal_dc = table([(1,[12])])
        illegal_ac = table([(1,[0x10])])
        configs = [blocks, [(amp_dc,amp_ac)], [(dc,ac)], [(dc,ac),(simple,simple)],
                   [(illegal_dc,simple)], [(simple,illegal_ac)]]
        cases = [b"",b"\x3f",b"\x0f",b"\x00",b"\xff",b"\xff\x00",b"\xff\xd0",b"\xff\xd9",
                 amplitude, amplitude[:-1], amplitude + b"\x00", stuffed("0"+"10"*3+"0"),
                 stuffed("0"+"10"*4), stuffed("110"+"0"*11+"0")]
        rng = random.Random(8029)
        # Reuse prepared plans for batches of candidate windows, not per-bit FFI.
        for variant in configs:
            plan = actual.prepare(variant)
            check(plan is not None, "supported canonical table plan")
            for raw in cases:
                for mcus in (1,2,4):
                    check(plan.validate(raw, mcus) == python_accept(raw, variant, mcus),
                          f"known interval mismatch {raw.hex()} {mcus}")
            for _ in range(350):
                raw = rng.randbytes(rng.randrange(32))
                mcus = rng.randint(1,12)
                check(plan.validate(raw, mcus) == python_accept(raw, variant, mcus),
                      f"random interval mismatch {raw.hex()} {mcus}")



        # Exercise the two real call sites. The mock decoder accepts only the
        # exact expected complete bytes, so it remains a required gate; no
        # synthetic entropy verdict is allowed to bypass the real decoder.
        class Assembler:
            max_states = 20
            def __init__(self, data, expected):
                self.data, self.expected = data, expected
                self.decode_calls = 0
            def read(self, start, length):
                return self.data[start:start+length]
            def decode(self, raw, fmt):
                self.decode_calls += 1
                return fmt == "JPEG" and raw == self.expected

        restart = b"H\x3f\xff\xd0\x3f\xff\xd9"
        frame = {"prefix": (0,b"H"), "scan": 1, "blocks": blocks, "mcus": 2, "interval": 1}
        markers = [(2,4,0xd0),(5,7,0xd9)]
        intact = b"H\x3f\xff\xd9"
        intact_frame = dict(frame, mcus=1)
        intact_markers = [(2,4,0xd9)]
        with patch.object(jf, "_native_entropy_plan", return_value=None):
            reference = jf.restart_paths(Assembler(restart,restart), frame, markers)
            check(bool(reference), "Python restart-path witness")
            check(jf.has_contiguous_baseline(Assembler(intact,intact), intact_frame, intact_markers),
                  "Python contiguous witness")

        with patch.object(jf, "_native_entropy_plan", side_effect=actual.prepare), \
             patch.object(jf, "entropy", side_effect=AssertionError("unexpected Python fallback")):
            good = Assembler(restart,restart)
            check(jf.restart_paths(good, frame, markers) == reference and good.decode_calls > 0,
                  "native restart witness matches Python and still runs full decoder")
            bad_restart = Assembler(b"H\x00"+restart[2:],restart)
            check(jf.restart_paths(bad_restart, frame, markers) == [] and bad_restart.decode_calls == 0,
                  "native rejection preserves search result")
            good = Assembler(intact,intact)
            check(jf.has_contiguous_baseline(good,intact_frame,intact_markers) and good.decode_calls == 1,
                  "native contiguous check remains decoder-gated")
            bad_intact = Assembler(b"H\x00"+intact[2:],intact)
            check(not jf.has_contiguous_baseline(bad_intact,intact_frame,intact_markers) and bad_intact.decode_calls == 0,
                  "native contiguous rejection")
            check(not jf.has_contiguous_baseline(Assembler(intact,b""),intact_frame,intact_markers),
                  "native entropy alone does not establish image recovery")

        with patch.object(jf, "entropy") as fallback:
            jf._complete_entropy(b"",blocks,32769,p)
            fallback.assert_called_once_with(b"",blocks,32769)
            check(True, "native limit calls Python interval checker")

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dll", type=Path)
    parser.add_argument("--fixture", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    dll = args.dll.resolve(strict=True) if args.dll is not None else None
    if args.fixture is None:
        # Windows keeps the test DLL mapped for the process lifetime. The parent
        # owns the scratch directory and deletes it only after the child exits.
        out = ROOT / ".build" / "perf-jpeg-integration"
        out.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="bridge-", dir=out) as fixture:
            argv = [sys.executable, __file__, "--fixture", fixture]
            if dll is not None:
                argv.extend(["--dll", str(dll)])
            subprocess.run(argv, check=True)
        return
    run(dll, args.fixture)
    print(f"PASS JPEG native bridge: {checks} checks (real native parity: {dll is not None})")


if __name__ == "__main__":
    main()
