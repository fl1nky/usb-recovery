# SPDX-License-Identifier: AGPL-3.0-or-later
"""Black-box, fixed-seed differential tests of the *built DLL*, not a Python port."""
import argparse
import ctypes as C
import random

U32 = C.c_uint32
U64 = C.c_uint64
MAX64 = (1 << 64) - 1


class Match(C.Structure):
    _fields_ = [("offset", U64), ("pattern_id", U32), ("reserved", U32)]


def check(ok, message):
    if not ok:
        raise AssertionError(message)


def pack(patterns):
    ends = [0]
    for pattern in patterns:
        ends.append(ends[-1] + len(pattern))
    return b"".join(patterns), (U32 * len(ends))(*ends)


class Native:
    def __init__(self, path):
        self.dll = C.CDLL(path)
        abi = self.dll.ur_scan_abi_version
        abi.argtypes, abi.restype = [], U32
        check(abi() == 1 and C.sizeof(Match) == 16, "ABI v1 layout mismatch")
        self.fn = self.dll.ur_scan_v1
        self.fn.restype = C.c_int32
        self.fn.argtypes = [C.c_void_p, U32, U64, U32, C.c_void_p, U32, C.POINTER(U32),
                            U32, C.POINTER(U32), C.POINTER(U32), C.POINTER(Match), U32,
                            C.POINTER(U32)]
        self.calls = 0

    def window(self, data, table, begin, stop, base, cap):
        patterns, starts = table
        pos, pattern = U32(begin), U32(0)
        page = (Match * (cap + 1))()  # last item must never be touched
        page[cap].offset, page[cap].pattern_id, page[cap].reserved = MAX64, 42, 37
        while True:
            previous = (pos.value, pattern.value)
            written = U32(0)
            rc = self.fn(data, len(data), base, stop, patterns, len(patterns), starts,
                         len(starts) - 1, C.byref(pos), C.byref(pattern), page, cap,
                         C.byref(written))
            self.calls += 1
            check(rc in (0, 1) and written.value <= cap, ("invalid return", rc, written))
            check((page[cap].offset, page[cap].pattern_id, page[cap].reserved) == (MAX64, 42, 37),
                  "wrote past the supplied page")
            for i in range(written.value):
                check(page[i].reserved == 0, "dirty reserved word")
                yield page[i].offset, page[i].pattern_id
            if rc == 0:
                check((pos.value, pattern.value) == (stop, 0), "invalid DONE cursors")
                return
            check(written.value == cap and previous < (pos.value, pattern.value),
                  "pagination made no progress")

    def stream(self, chunks, pats, base=0, cap=31):
        table = pack(pats)
        carry = b""
        max_len = max(map(len, pats))
        for chunk in chunks:
            if not chunk:  # harness permits empty intermittent pieces
                continue
            data = carry + chunk
            stop = max(0, len(data) - (max_len - 1))
            yield from self.window(data, table, 0, stop, base, cap)
            carry = data[stop:]
            base += stop
            check(len(carry) <= max_len - 1, "overlap budget exceeded")
        yield from self.window(carry, table, 0, len(carry), base, cap)


def oracle(data, pats, base=0, begin=0, stop=None):
    """Independent literal-by-literal overlapping search; sort by (offset,id)."""
    rows = []
    limit = len(data) if stop is None else stop
    for i, pattern in enumerate(pats):
        at = data.find(pattern, begin)
        while 0 <= at < limit:
            rows.append((base + at, i))
            at = data.find(pattern, at + 1)
    return sorted(rows)


def irregular_parts(data, rng):
    i = 0
    while i < len(data):
        n = rng.choice((1, 2, 7, 16, 29, 61))
        yield data[i:i+n]
        i += n


def invalid(n):
    table, starts = pack([b"abc", b"a"])
    page = (Match * 1)()
    page[0].offset = 123456
    for mod, expected in [
            ({0: None}, -1), ({3: 4}, -1), ({4: None}, -1), ({6: None}, -1),
            ({7: 0}, -1), ({7: 65}, -1), ({8: None}, -1), ({9: None}, -1),
            ({10: None}, -1), ({11: 0}, -1), ({12: None}, -1),
            ({6: (U32 * 3)(1, 3, 4)}, -1), ({6: (U32 * 3)(0, 0, 4)}, -1),
            ({6: (U32 * 3)(0, 5, 4)}, -1), ({5: 3}, -1), ({2: MAX64 - 1}, -2),
            ({4: b"x" * 4097, 5: 4097, 6: (U32 * 2)(0, 4097), 7: 1}, -1)]:
        pos, pid, count = U32(0), U32(0), U32(33)
        args = [b"abc", 3, 0, 3, table, len(table), starts, 2, C.byref(pos),
                C.byref(pid), page, 1, C.byref(count)]
        for idx, value in mod.items():
            args[idx] = value
        rc = n.fn(*args)
        if 12 not in mod:
            check(count.value == 0, "invalid input left nonzero output count")
        check(rc == expected and page[0].offset == 123456 and (pos.value, pid.value) == (0, 0),
              ("bad rejection", mod.keys(), rc, expected))
    for pos0, pid0 in [(4, 0), (3, 1), (0, 2), (0, 99)]:
        pos, pid, cnt = U32(pos0), U32(pid0), U32(55)
        check(n.fn(b"abc", 3, 0, 3, table, len(table), starts, 2, C.byref(pos),
                   C.byref(pid), page, 1, C.byref(cnt)) == -1 and cnt.value == 0 and
              (pos.value, pid.value) == (pos0, pid0), "invalid cursor accepted")


def small_and_fuzz(n):
    rng = random.Random(0xBEEF17)
    cases = 0
    # Cover every prefix byte, including both halves of each SIMD nibble row.
    for family in range(4):
        pats = [bytes([family * 64 + i]) for i in range(64)]
        data = bytes(range(255, -1, -1)) + bytes(range(256))
        for start in range(18):
            got = list(n.window(data, pack(pats), start, 401, (1 << 35) + 1, 7))
            check(got == oracle(data, pats, (1 << 35) + 1, start, 401), "prefix membership")
            cases += 1
    # Same-start pagination including all 64 identical entries, prefixes and EOF.
    pats = [b"aba", b"ab", b"a", b"aba", b"ba"] * 12 + [b"a"] * 4
    data = b"ababa" * 7
    for size in (1, 2, 3, 5, 9, 15, 16, 17, 33):
        chunks = [data[i:i+size] for i in range(0, len(data), size)]
        for cap in (1, 2, 7, 23, 100):
            check(list(n.stream(chunks, pats, MAX64-len(data)+1, cap)) ==
                  oracle(data, pats, MAX64-len(data)+1), ("dense pagination", size, cap))
            cases += 1
    for _ in range(420):
        alphabet = rng.choice((2, 9, 32, 256))
        data = bytes(rng.randrange(alphabet) for _ in range(rng.randrange(0, 270)))
        pats = []
        for _ in range(rng.randint(1, 12)):
            length = rng.randint(1, 15)
            if pats and rng.random() < 0.18:
                pat = rng.choice(pats)
            elif data and rng.random() < 0.7:
                idx = rng.randrange(len(data))
                pat = data[idx:idx+length]
            else:
                pat = bytes(rng.randrange(alphabet) for _ in range(length))
            pats.append(pat)
        base = rng.choice([0, (1 << 32)-1, MAX64 - max(0, len(data)-1)])
        begin = rng.randrange(len(data) + 1)
        stop = rng.randrange(begin, len(data) + 1)
        cap = rng.choice([1, 3, 17, 127])
        check(list(n.window(data, pack(pats), begin, stop, base, cap)) ==
              oracle(data, pats, base, begin, stop), "random start window")
        check(list(n.stream(irregular_parts(data, rng), pats, base, cap)) ==
              oracle(data, pats, base), "irregular reads")
        cases += 2
    # Maximum-length signature spanning hundreds of tiny reads, no truncation.
    pattern = (bytes(range(256)) * 16)
    data = b"!" * 57 + pattern + b"\x00"
    check(list(n.stream(irregular_parts(data, rng), [pattern, b"\xff\x00"])) ==
          oracle(data, [pattern, b"\xff\x00"]), "max-length signature")
    # Last physically valid address is UINT64_MAX; no exclusive-end addition.
    check(list(n.window(b"x", pack([b"x"]), 0, 1, MAX64, 1)) == [(MAX64, 0)],
          "final address incorrectly rejected")
    check(list(n.window(b"", pack([b"x"]), 0, 0, MAX64, 1)) == [], "empty window")
    return cases + 3


def large_sparse(n):
    """96MiB logical all-zero image, generated through a reusable 64KiB block.
    No disk-space assumption, no file/device I/O. Known inserted matches are
    the oracle (markers are unique and have disjoint alphabets)."""
    block = 64 * 1024
    size = 96 * 1024 * 1024
    pats = [b"\xff\xd8\xff", b"\x89PNG\r\n\x1a\n", b"%PDF-"]
    rows = [(0, 2), (block-2, 0), (2*block-3, 1), (19*block+123, 2),
            (64*1024*1024-2, 0), (size-len(pats[1]), 1)]
    blank = bytes(block)

    def sparse_blocks():
        for at in range(0, size, block):
            buf = None
            for origin, idx in rows:
                a, b = max(at, origin), min(at+block, origin+len(pats[idx]))
                if a < b:
                    if buf is None:
                        buf = bytearray(blank)
                    buf[a-at:b-at] = pats[idx][a-origin:b-origin]
            yield blank if buf is None else bytes(buf)

    base = (1 << 40) + 123
    check(list(n.stream(sparse_blocks(), pats, base, 1)) == [(base+a,i) for a,i in rows],
          "96MiB sparse logical fixture mismatch")
    # Keep only a 17-record page while consuming more than a quarter million hits.
    count = sum(1 for _ in n.stream((b"\xAA"*65536 for _ in range(4)), [b"\xAA"], 0, 17))
    check(count == 262144, "bounded dense results mismatch")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("dll")
    args = p.parse_args()
    scanner = Native(args.dll)
    invalid(scanner)
    checked = small_and_fuzz(scanner)
    large_sparse(scanner)
    print(f"PASS: {checked} differential cases, malformed args, 96MiB logical sparse, "
          f"262144 dense hits, {scanner.calls} bounded DLL calls.")
