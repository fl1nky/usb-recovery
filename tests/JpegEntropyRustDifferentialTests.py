# SPDX-License-Identifier: AGPL-3.0-or-later
"""Synthetic differential tests and optional CPU microbenchmark for Rust JPEG ABI v1."""
import ctypes as C
from pathlib import Path
import argparse, sys, random, time, statistics, json
root = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("dll", type=Path, help="Local built Rust DLL")
parser.add_argument("--benchmark", action="store_true", help="Run the optional paired CPU microbenchmark")
parser.add_argument("--json", type=Path, help="Optional output report path")
args = parser.parse_args()
sys.path.insert(0,str(root/'helpers/recovery_engine'))
import jpeg_fragments as jf
dllpath = args.dll.resolve(strict=True)
dll=C.CDLL(str(dllpath)); U32=C.c_uint32
dll.ur_jpeg_entropy_abi_version.restype=U32
assert dll.ur_jpeg_entropy_abi_version()==1
fn=dll.ur_jpeg_entropy_v1
fn.argtypes=[C.c_void_p,U32,C.c_void_p,U32,C.POINTER(U32),U32,C.c_void_p,U32,U32]
fn.restype=C.c_int32
rng=random.Random(437217)
def mk_table(counts,values):
    counts=bytes(counts);values=bytes(values)
    t=jf.huffman(counts,values)
    inv={v:(length,code) for key,v in t.items() if isinstance(key,tuple) for length,code in [key]}
    return counts+values,t,inv
def mk_config(encoded, pairs):
    buf=b"".join(v[0] for v in encoded)
    starts=[0]
    for v in encoded:starts.append(starts[-1]+len(v[0]))
    starts=(U32*len(starts))(*starts)
    py=[(encoded[dc][1],encoded[ac][1]) for dc,ac in pairs]
    return (buf,starts,len(encoded),bytes(x for p in pairs for x in p),len(pairs)),py
def native(raw, cfg, mcus):
    return fn(raw,len(raw),cfg[0],len(cfg[0]),cfg[1],cfg[2],cfg[3],cfg[4],mcus)
def valid_py(raw,py,mcus):
    try:
        # Keep direct independent reference (no native integration patch).
        bits=jf.Bits(raw)
        for _ in range(mcus):
            for d,a in py: jf.block(bits,d,a)
        return int(bits.finish())
    except jf.InvalidJpeg:return 0
def check(raw,cfg,py,mcus):
    rc=native(raw,cfg,mcus); ref=valid_py(raw,py,mcus)
    assert rc==ref,(raw[:64].hex(),rc,ref,mcus)
    return rc
def bits_code(inv,v):
    a,b=inv[v];return f'{b:0{a}b}'
def encode_blocks(mcus,pairs,bank,constant=False):
    arr=[]
    for _ in range(mcus):
        for di,ai in pairs:
            dc=bank[di][2]; ac=bank[ai][2]
            cat=0 if constant else rng.choice([k for k in dc if k<=11])
            arr.append(bits_code(dc,cat))
            if cat:arr.append('1'*cat if rng.random()<0.5 else f'{rng.randrange(1<<cat):0{cat}b}')
            at=1
            if not constant:
                for z in range(rng.randrange(1,7)):
                    possible=[k for k in ac if k and (k==0xf0 and at+16<=64 or 1<=k&15<=10 and at+(k>>4)<64)]
                    if not possible:break
                    sym=rng.choice(possible)
                    arr.append(bits_code(ac,sym))
                    if sym==0xf0:at+=16
                    else:
                        run,size=sym>>4,sym&15
                        arr.append('1'*size if rng.random()<0.5 else f'{rng.randrange(1<<size):0{size}b}')
                        at+=run+1
                    if at==64:break
            if at<64:arr.append(bits_code(ac,0))
    stream=''.join(arr);stream+='1'*(-len(stream)%8)
    return bytes(int(stream[a:a+8],2) for a in range(0,len(stream),8)).replace(b'\xff',b'\xff\x00')
def mk_counts():
    c=[0]*16
    for i,n in [(0,1),(2,2),(4,4),(8,4),(15,2)]:c[i]=n
    return c
dc_values=[0,5,11,1,2,3,4,6,7,8,9,10,12]
ac_values=[0,0xf0,0x01,0x22,0x41,0x0a,0x94,0x70,0xd3,0x18,0x0b,0x31,0xc1]
bank=[mk_table(mk_counts(),dc_values),mk_table(mk_counts(),ac_values),
      mk_table(mk_counts(),list(reversed(dc_values))),mk_table(mk_counts(),list(reversed(ac_values)))]
cases=0; accepted=0; stuffed=0
for i in range(280):
    pairs=rng.choice([[(0,1)],[(2,3)],[(0,1),(2,3)],[(2,1)]*3])
    cfg,py=mk_config(bank,pairs); n=rng.randrange(0,81)
    raw=encode_blocks(n,pairs,bank)
    if b'\xff\x00' in raw:stuffed+=1
    assert check(raw,cfg,py,n)==1
    cases+=1;accepted+=1
    variants=[raw+b'\x00',raw+b'\xff',raw+b'\xff\xd0',raw+b'\xff\xd9',raw[:-1],
              raw.replace(b'\xff\x00',b'\xff'),raw+b'\xff\x00']
    if raw:
        idx=rng.randrange(len(raw));variants.extend([raw[:idx]+bytes([raw[idx]^1])+raw[idx+1:],
                  raw[:idx]+b'\xff\xd7'+raw[idx:],raw[:idx]])
    for q in variants:accepted+=check(q,cfg,py,n);cases+=1
    accepted+=check(raw,cfg,py,n+1);cases+=1
    if n:accepted+=check(raw,cfg,py,n-1);cases+=1
    garbage=bytes(rng.randrange(256) for _ in range(rng.randrange(128)))
    accepted+=check(garbage,cfg,py,rng.randrange(20));cases+=1
# Exact limit and no checkpoint, long random-vs-valid and mixed counts.
zero=[mk_table([1]+[0]*15,[0]),mk_table([1]+[0]*15,[0])]
cfg,py=mk_config(zero,[(0,1)])
assert check(b"\0"*8192,cfg,py,32768)==1
assert check(b"\0"*8191,cfg,py,32768)==0
assert native(b"\0"*8192,cfg,32769)==-2
assert native(b"\0"*65537,cfg,32768)==-2
assert native(b"",cfg,0xffffffff)==-2
assert fn(None,0,cfg[0],len(cfg[0]),cfg[1],cfg[2],cfg[3],cfg[4],0)==1
assert fn(None,1,cfg[0],len(cfg[0]),cfg[1],cfg[2],cfg[3],cfg[4],0)==-1
assert fn(b"",0,cfg[0],len(cfg[0]),cfg[1],cfg[2],b"\xff\x01",1,0)==-1
assert fn(b"",0,cfg[0],len(cfg[0]),(U32*3)(0,34,17),2,b"\0\1",1,0)==-1
assert fn(b"",0,cfg[0],len(cfg[0]),cfg[1],0,b"\0\1",1,0)==-1
allones=bytes([2]+[0]*15+[0,1])
assert fn(b"",0,allones,len(allones),(U32*2)(0,len(allones)),1,b"\0\0",1,0)==-1
oversubscribed=bytes([3]+[0]*15+[0,1,2])
assert fn(b"",0,oversubscribed,len(oversubscribed),(U32*2)(0,len(oversubscribed)),1,b"\0\0",1,0)==-1
assert fn(b"",0,cfg[0],len(cfg[0]),cfg[1],2,b"\0\1",0xffffffff,0xffffffff)==-2
print(f'PASS {cases} actual Python parity cases, {accepted} valid, {stuffed} generated stuffed payloads, malformed/overflow/limits')
# CPU comparison on equal input. Native table construction is included
# in native time; Python uses its precompiled tables. Both validate the entire interval.
bench=[]
if args.benchmark:
    for name, bank, pairs, n, constant in [('zero',zero,[(0,1)],32768,True),
          ('mixed',bank,[(0,1),(2,3)],1200,False)]:
        cfg,py=mk_config(bank,pairs); raw=encode_blocks(n,pairs,bank,constant)
        while len(raw)>65536:
            n//=2;raw=encode_blocks(n,pairs,bank,constant)
        assert check(raw,cfg,py,n)==1
        py_times=[];rs_times=[]
        # 3 calls per sample reduces native timing noise; order alternates.
        loops=3
        for rep in range(8):
            for which in ('py','rs') if rep%2 else ('rs','py'):
                start=time.perf_counter()
                for _ in range(loops):
                    result=valid_py(raw,py,n) if which=='py' else native(raw,cfg,n)
                    assert result==1
                val=(time.perf_counter()-start)*1000/loops
                if rep>0:(py_times if which=='py' else rs_times).append(val)
        p=statistics.median(py_times);r=statistics.median(rs_times)
        bench.append(dict(name=name,bytes=len(raw),blocks=n*len(pairs),python_ms=p,rust_ms=r,speedup=p/r))
    print(json.dumps(bench,indent=2))
if args.json:
    args.json.write_text(json.dumps({'cases':cases,'accepted':accepted,'stuffed_generated':stuffed,'bench':bench},indent=2),encoding='utf-8')
