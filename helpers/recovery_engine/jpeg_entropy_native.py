"""Opt-in Rust validation of complete baseline JPEG entropy intervals.

This is a boolean syntax check, not a reconstruction decision, image decoder,
or proof of original data. It accepts the same bounded interval that the
Python entropy checker sees; no I/O or progressive/checkpoint state crosses FFI.
"""
from __future__ import annotations

import ctypes
from functools import lru_cache
import os
from pathlib import Path
import sys


_MAX_RAW = 64 * 1024
_MAX_BLOCKS = 32768
_SWITCH = "USB_RECOVERY_NATIVE_JPEG_ENTROPY"
_DLL = "usb_recovery_jpeg_entropy.dll"


@lru_cache(maxsize=1)
def _load():
    if sys.platform != "win32" or ctypes.sizeof(ctypes.c_void_p) != 8:
        return None
    home = Path(__file__).resolve().parent
    target = home / _DLL
    try:
        # Never search the current directory, image directory, PATH, or an
        # environment-supplied DLL path. Refuse an escaped symlink/reparse path.
        if target.resolve(strict=True).parent != home or not target.is_file():
            return None
        api = ctypes.CDLL(str(target), winmode=0x800)  # LOAD_LIBRARY_SEARCH_SYSTEM32
        version = api.ur_jpeg_entropy_abi_version
        version.argtypes = []
        version.restype = ctypes.c_uint32
        if version() != 1:
            return None
        validate = api.ur_jpeg_entropy_v1
        validate.argtypes = [
            ctypes.c_char_p, ctypes.c_uint32,  # raw bytes, exact length
            ctypes.c_char_p, ctypes.c_uint32,  # concatenated Huffman tables
            ctypes.POINTER(ctypes.c_uint32), ctypes.c_uint32,  # starts, table count
            ctypes.c_char_p, ctypes.c_uint32, ctypes.c_uint32,  # pairs, blocks/MCU, MCUs
        ]
        validate.restype = ctypes.c_int32
        return api
    except (OSError, AttributeError, ValueError, TypeError):
        return None


def _canonical(table):
    # The existing Python checker represents a table as {(length,code):value,
    # 'fast8': [...]} . Translate only exact canonical table entries; a
    # noncanonical/custom table or stale accelerator stays with Python.
    if type(table) is not dict or not 1 <= len(table) <= 257:
        return None
    rows = []
    for key, value in table.items():
        if key == "fast8":
            continue
        if (type(key) is not tuple or len(key) != 2 or
                type(key[0]) is not int or type(key[1]) is not int or
                not 1 <= key[0] <= 16 or not 0 <= key[1] < (1 << key[0]) or
                type(value) is not int or not 0 <= value <= 255):
            return None
        rows.append((key[0], key[1], value))
    if not 1 <= len(rows) <= 256:
        return None
    rows.sort()
    counts = bytearray(16)
    values = bytearray()
    fast = [None] * 256 if "fast8" in table else None
    code, index = 0, 0
    for length in range(1, 17):
        while index < len(rows) and rows[index][0] == length:
            _, actual, value = rows[index]
            # All-one code is reserved for byte-end padding in JPEG.
            if actual != code or code >= (1 << length) - 1 or counts[length - 1] == 255:
                return None
            if fast is not None and length <= 8:
                for prefix in range(code << (8-length), (code+1) << (8-length)):
                    fast[prefix] = (value, length)
            counts[length - 1] += 1
            values.append(value)
            index += 1
            code += 1
        code <<= 1
    if fast is not None and table["fast8"] != fast:
        return None
    return bytes(counts + values)


class NativeEntropyPlan:
    """Immutable snapshot of a fixed baseline frame's tables/block sequence.

    Prepare once for a frame, then call validate once per *complete* interval.
    The caller does not mutate the source frame tables during a search. No
    global plan cache retains frame data across jobs.
    """
    __slots__ = ("_api", "_tables", "_starts", "_pairs", "_table_count", "_blocks")

    def __init__(self, api, tables, offsets, pairs):
        self._api = api
        self._tables = tables
        self._starts = (ctypes.c_uint32 * len(offsets))(*offsets)
        self._pairs = pairs
        self._table_count = len(offsets) - 1
        self._blocks = len(pairs) // 2

    def validate(self, raw, mcus):
        """Return True/False for decided syntax, None for the Python fallback.

        No Python callback crosses into Rust. Limits bound the duration of a
        call; callers keep their existing cancellation/budget checks.
        """
        if (type(raw) is not bytes or len(raw) > _MAX_RAW or
                type(mcus) is not int or not 1 <= mcus <= _MAX_BLOCKS // self._blocks):
            return None
        try:
            verdict = self._api.ur_jpeg_entropy_v1(
                raw, len(raw), self._tables, len(self._tables),
                self._starts, self._table_count, self._pairs, self._blocks, mcus,
            )
        except (OSError, ctypes.ArgumentError):
            return None
        if verdict == 1:
            return True
        if verdict == 0:
            return False
        return None  # unsupported config/limits or future status


def prepare(blocks):
    """Build an interval-level validation plan or keep the managed/Python path.

    The default does not even load a native library. Enabling this development
    switch is not sufficient to make an unsupported table or input native.
    """
    if os.environ.get(_SWITCH) != "1":
        return None
    if type(blocks) not in (list, tuple) or not 1 <= len(blocks) <= 10:
        return None
    api = _load()
    if api is None:
        return None
    table_ids = {}
    flattened = bytearray()
    offsets = [0]
    pairs = bytearray()
    for block in blocks:
        if type(block) not in (tuple, list) or len(block) != 2:
            return None
        for table in block:
            identity = id(table)
            if identity not in table_ids:
                if len(table_ids) == 8:
                    return None
                encoded = _canonical(table)
                if encoded is None:
                    return None
                table_ids[identity] = len(table_ids)
                flattened.extend(encoded)
                offsets.append(len(flattened))
            pairs.append(table_ids[identity])
    return NativeEntropyPlan(api, bytes(flattened), offsets, bytes(pairs))
