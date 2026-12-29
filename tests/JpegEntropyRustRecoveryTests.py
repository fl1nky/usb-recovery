"""Run the maintained generated-JPEG reconstruction suite using both backends.

Usage: python tests/JpegEntropyRustRecoveryTests.py --dll <built Rust DLL>
Requires the same Pillow dependency as JpegFragmentRecoveryTests.py. The
original suite and source checkout are never modified. The staged helper and
DLL are disposable, and no devices, user images or recovery outputs are read.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
HELPERS = ROOT / "helpers" / "recovery_engine"
DLL = "usb_recovery_jpeg_entropy.dll"
SWITCH = "USB_RECOVERY_NATIVE_JPEG_ENTROPY"

# Run in a separate process to verify normal module-local loading and ensure a
# Windows DLL is completely unmapped before cleaning up the parent scratch dir.
RUN_SUITE = """
from pathlib import Path
import os
import sys
import unittest
import jpeg_entropy_native as native
import jpeg_fragments as fragments
import JpegFragmentRecoveryTests as tests

helper = Path.cwd() / "helpers" / "recovery_engine"
if Path(native.__file__).resolve().parent != helper.resolve() or Path(fragments.__file__).resolve().parent != helper.resolve():
    raise RuntimeError("suite did not import staged helpers")
enabled = os.environ.get("USB_RECOVERY_NATIVE_JPEG_ENTROPY") == "1"
counts = {True: 0, False: 0, None: 0}
if enabled:
    original = native.NativeEntropyPlan.validate
    def track(self, raw, mcus):
        verdict = original(self, raw, mcus)
        counts[verdict] += 1
        return verdict
    native.NativeEntropyPlan.validate = track
else:
    def bad_load():
        raise AssertionError("native library loaded with explicit opt-out")
    native._load = bad_load

result = unittest.TextTestRunner(verbosity=1).run(unittest.defaultTestLoader.loadTestsFromModule(tests))
if enabled:
    print("Native complete-interval decisions: accepted={}, rejected={}, fallback={}".format(counts[True], counts[False], counts[None]))
    if counts[True] == 0 or counts[False] == 0:
        raise RuntimeError("real native dispatch not established")
if not result.wasSuccessful():
    sys.exit(1)
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dll", type=Path, required=True)
    args = parser.parse_args()
    dll = args.dll.resolve(strict=True)
    scratch_root = ROOT / ".build" / "perf-jpeg-integration"
    scratch_root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="recovery-", dir=scratch_root) as directory:
        stage = Path(directory)
        helper = stage / "helpers" / "recovery_engine"
        tests = stage / "tests"
        fixtures = stage / "fixtures"
        for folder in (helper, tests, fixtures):
            folder.mkdir(parents=True)
        for source in HELPERS.glob("*.py"):
            shutil.copyfile(source, helper / source.name)
        shutil.copyfile(dll, helper / DLL)
        shutil.copyfile(ROOT / "tests" / "JpegFragmentRecoveryTests.py", tests / "JpegFragmentRecoveryTests.py")
        env = os.environ.copy()
        env.update({
            "PYTHONPATH": os.pathsep.join(map(str, (helper, tests))),
            "PYTHONDONTWRITEBYTECODE": "1",
            "TEMP": str(fixtures),
            "TMP": str(fixtures),
            "TMPDIR": str(fixtures),
            "OMP_NUM_THREADS": "2",
        })
        for mode, value in (("portable Python", "0"), ("opt-in Rust", "1")):
            print("Generated JPEG suite:", mode, flush=True)
            env[SWITCH] = value
            subprocess.run([sys.executable, "-c", RUN_SUITE], cwd=stage, env=env, check=True, timeout=120)
    print("PASS both generated-JPEG recovery backends")


if __name__ == "__main__":
    main()
