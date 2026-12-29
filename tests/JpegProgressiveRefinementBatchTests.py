# SPDX-License-Identifier: AGPL-3.0-or-later
"""Differential test for batched AC-refinement, with bitstate/error parity."""
import argparse
import random
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "helpers/recovery_engine"))
from jpeg_fragments import Bits, InvalidJpeg, huffman, progressive_block


def scalar_refine(bits, mask, ac, ss, se, eobrun, predictor):
    """Independent literal walk of spectral slots (pre-batching semantics)."""
    coefficient = ss
    if not eobrun:
        while coefficient <= se:
            symbol = bits.symbol(ac)
            run, size = symbol >> 4, symbol & 15
            if size:
                if size != 1:
                    raise InvalidJpeg("jpeg_progressive_refine_size")
                bits.get(1)
            elif run != 15:
                eobrun = (1 << run) + bits.get(run)
                break
            while coefficient <= se:
                if mask & (1 << coefficient):
                    bits.get(1)
                else:
                    run -= 1
                    if run < 0:
                        break
                coefficient += 1
            if coefficient > se:
                raise InvalidJpeg("jpeg_progressive_refine_run")
            if size:
                mask |= 1 << coefficient
            coefficient += 1
    if eobrun:
        while coefficient <= se:
            if mask & (1 << coefficient):
                bits.get(1)
            coefficient += 1
        eobrun -= 1
    return mask, eobrun, predictor


def batched_refine(bits, mask, ac, ss, se, eobrun, predictor):
    return progressive_block(bits, mask, {}, ac, ss, se, 1, eobrun, predictor)


def run(fn, raw, start_state, mask, ac, ss, se, eobrun, predictor):
    bits = Bits(raw)
    bits.at, bits.value, bits.remaining = start_state
    try:
        result = ("valid", fn(bits, mask, ac, ss, se, eobrun, predictor))
    except InvalidJpeg as error:
        result = ("invalid", str(error))
    return result, (bits.at, bits.value, bits.remaining), bits.finish()


def check(raw, bitstate, mask, ac, ss, se, eobrun, predictor):
    args = raw, bitstate, mask, ac, ss, se, eobrun, predictor
    actual = run(batched_refine, *args)
    expected = run(scalar_refine, *args)
    assert actual == expected, (raw.hex(), bitstate, hex(mask), ss, se,
                                eobrun, predictor, expected, actual)
    return actual[0][0]


def validate():
    rng = random.Random(705041)
    cases = valid = 0
    # Cover all run/category values at each initial bit phase, including
    # a wholly occupied band (no target zero), new last coefficient, short
    # tails, EOBRUN and unstuffed markers. Prefix bytes are synthetic.
    for symbol in range(256):
        ac = huffman([1] + [0]*15, [symbol])
        for ss, se in ((1, 1), (2, 17), (1, 63), (63, 63)):
            band = ((1 << (se-ss+1))-1) << ss
            for mask in (0, 1 << ss, 1 << se, band, band & 0xAAAAAAAAAAAAAAAA):
                for raw in (b"", b"\x00", b"\x00\xff", b"\x00\xff\xd0",
                            b"\x00\xff\x00\x3f", b"\x00"*16):
                    rem = (symbol + ss + se) % 8
                    bitstate = (0, 0, rem)
                    valid += check(raw, bitstate, mask, ac, ss, se,
                                   0, -37) == "valid"
                    cases += 1
    # A heterogeneous bank of short and long codes exercises multiple symbols
    # and transitions. Some values deliberately violate refinement semantics.
    banks = [
        huffman([1]+[0]*15, [0]),
        huffman([1, 1, 1, 1]+[0]*12, [0x01, 0xf0, 0x21, 0]),
        huffman([0, 1, 1]+[0]*5+[4]+[0]*4+[3]+[0]*2,
                [0, 0x12, 0x01, 0xf0, 0x21, 0xf1, 0x30, 0x71, 0x02]),
    ]
    for _ in range(12000):
        ss = rng.randint(1,63)
        se = rng.randint(ss,63)
        mask = rng.choice([0, (1<<64)-1, rng.getrandbits(64), 1<<ss, 1<<se])
        # Include preloaded bits at a byte boundary, as well as a raw suffix
        # containing fully stuffed, split-stuffed and torn marker sequences.
        raw = bytes(rng.randrange(256) for _ in range(rng.randrange(0,24)))
        if rng.random() < 0.6:
            raw += rng.choice([b"\xff\x00", b"\xff", b"\xff\xd7", b"\xff\xd9"])
        rem=rng.randrange(0,9)
        state=(0,rng.randrange(256),rem)
        eob=rng.choice([0,0,1,3,32767])
        valid += check(raw,state,mask,rng.choice(banks),ss,se,eob,
                       rng.randrange(-1000,1000)) == "valid"
        cases += 1
    print(f"PASS {cases} refinement cases ({valid} valid), exact result/error/bit cursor/padding parity")


def benchmark():
    workloads=[
        ("sparse-eobrun",0x0000000081000080,1000,1,63,b"\x1f"),
        ("dense-eobrun",0xAAAAAAAAAAAAAAAA,1000,1,63,b"\x00"*4),
        ("new-coefficient",0x0000000001000002,0,1,63,b"\x83"),
    ]
    for name,mask,eob,ss,se,raw in workloads:
        # Short codes: new coefficient then EOB, or direct EOB for the
        # EOBRUN cases. Every invocation is an identical synthetic block.
        ac=huffman([1,1]+[0]*14,[0,0x01])
        args=raw,(0,0,0),mask,ac,ss,se,eob,0
        assert check(*args) == "valid"
        assert run(batched_refine,*args)[2], "benchmark must consume exact bytes and padding"
        samples={scalar_refine:[],batched_refine:[]}
        loops=10000
        for rep in range(8):
            lanes=(scalar_refine,batched_refine) if rep%2 else (batched_refine,scalar_refine)
            for fn in lanes:
                start=time.perf_counter()
                for _ in range(loops):
                    run(fn,*args)
                elapsed=(time.perf_counter()-start)*1000
                if rep:
                    samples[fn].append(elapsed)
        a,b=statistics.median(samples[scalar_refine]),statistics.median(samples[batched_refine])
        print(f"{name}: {a:.3f} -> {b:.3f} ms per {loops} blocks ({a/b:.3f}x)")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--benchmark",action="store_true")
    args=parser.parse_args()
    validate()
    if args.benchmark:
        benchmark()