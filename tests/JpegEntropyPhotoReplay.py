"""Independent replay of complete JPEG recovery, not just bit reader throughput.

Use only own release DLL. Inputs from Pillow, generated 8 MiB images, no devices.
"""
from pathlib import Path
import argparse, hashlib, importlib.util, io, json, os, random, re
import shutil, statistics, subprocess, sys, tempfile, time
from PIL import Image, __version__ as PILLOW

ROOT = Path(__file__).resolve().parents[1]
HELPERS = ROOT / "helpers/recovery_engine"
sys.path.insert(0, str(HELPERS))
from fragmented_photos import PhotoAssembler
import jpeg_fragments as jf


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def encode(seed):
    image = Image.frombytes("L", (80,56), random.Random(seed).randbytes(80*56))
    out = io.BytesIO()
    image.save(out,"JPEG",quality=82,restart_marker_blocks=7)
    jpg = out.getvalue()
    return jpg, jpg.index(b"\xff\xd1")+2


def build(path, kind, gold, cut):
    with path.open("wb") as stream:
        for _ in range(128):
            stream.write(b"\xcc"*65536)
    with path.open("r+b") as stream:
        if kind == "invalid-headers":
            for j in range(64):
                stream.seek(257+j*131072);stream.write(b"\xff\xd8\xff\x05")
            return
        stream.seek(65537);stream.write(gold[:cut])
        stream.seek(2*1024*1024+1)
        stream.write(gold[cut:-2] if kind=="missing-eoi" else gold[cut:])
        if kind == "two-tails":
            alternate, split = encode(72)
            stream.seek(1024*1024+1);stream.write(alternate[split:])


class Meter:
    def __init__(self,file):
        self.file=file;self.bytes=0;self.calls=0
    def fileno(self):
        return self.file.fileno()
    def read(self,n):
        b=self.file.read(n);self.bytes+=len(b);self.calls+=1;return b
    def seek(self,at,*args):
        return self.file.seek(at,*args)


def replay(path, backend, stats):
    for k in stats: stats[k]=0
    os.environ["USB_RECOVERY_NATIVE_JPEG_ENTROPY"] = backend
    with path.open("rb") as file:
        meter=Meter(file); assembler=PhotoAssembler(meter); assembler.index()
        read0=meter.bytes;calls0=meter.calls;budget0=assembler.verified
        begin=time.perf_counter()
        recipes=list(jf.recover_jpegs(assembler))
        elapsed=time.perf_counter()-begin
        items=[]
        for parts,status,_ in recipes:
            payload=b"".join(part for _,part in parts)
            # Replay proof: claimed parts must really exist at claimed offsets.
            for off,part in parts:
                file.seek(off)
                assert file.read(len(part))==part
            items.append(dict(sha256=hashlib.sha256(payload).hexdigest(),
                bytes=len(payload),status=status,extents=[(off,len(part)) for off,part in parts]))
        return dict(seconds=elapsed, bytes_read=meter.bytes-read0, read_calls=meter.calls-calls0,
                    verified=assembler.verified-budget0,skips=dict(assembler.skipped),
                    candidates=items,decisions=dict(stats))


def main(args):
    tmp=args.fixture
    module_path=tmp/"jpeg_entropy_native.py"
    shutil.copyfile(HELPERS/module_path.name,module_path)
    shutil.copyfile(args.dll,tmp/"usb_recovery_jpeg_entropy.dll")
    spec=importlib.util.spec_from_file_location("jpeg_entropy_native",module_path)
    bridge=importlib.util.module_from_spec(spec);spec.loader.exec_module(bridge)
    sys.modules["jpeg_entropy_native"]=bridge
    stats={"valid":0,"invalid":0,"fallback":0}
    original=bridge.prepare
    # Count actual decisions, not environment opt-in alone; delegate unchanged.
    class Counted:
        def __init__(self,plan):
            self.plan=plan
        def validate(self,*a):
            value=self.plan.validate(*a)
            stats["fallback" if value is None else "valid" if value else "invalid"]+=1
            return value
    def prepare(blocks):
        plan=original(blocks)
        return Counted(plan) if plan is not None else None
    bridge.prepare=prepare
    gold,cut=encode(71);gold_sha=hashlib.sha256(gold).hexdigest()
    report={"schema":1,"scope":"Pillow restart-image synthetic paired quality replay; warm cache, not physical I/O",
            "python":sys.version.split()[0],"pillow":PILLOW,
            "sources":{x:digest(HELPERS/x) for x in ("fragmented_photos.py","jpeg_fragments.py","jpeg_entropy_native.py")},
            "rust":{x:digest(ROOT/"src/Recovery.Native/rust-jpeg-entropy"/x) for x in ("Cargo.toml","Cargo.lock","src/lib.rs")},
            "dll_sha256":digest(args.dll),"expected_sha256":gold_sha,"cases":{}}
    for kind in ("split","missing-eoi","two-tails","invalid-headers"):
        path=tmp/"image.dd";build(path,kind,gold,cut);sha=digest(path)
        row={"input_sha256":sha,"managed":[],"native":[]}
        for backend in ("0","1"):
            replay(path,backend,stats)
        for i in range(args.repeats):
            for backend in (("0","1") if i%2 else ("1","0")):
                data=replay(path,backend,stats)
                row["native" if backend=="1" else "managed"].append(data)
        assert digest(path)==sha
        expected=[gold_sha] if kind=="split" else []
        for run in row["managed"]+row["native"]:
            assert [x["sha256"] for x in run["candidates"]]==expected,(kind,run)
            first=row["managed"][0]
            for key in ("bytes_read","read_calls","verified","candidates","skips"):
                assert run[key]==first[key],(kind,key,run,first)
        assert all(not sum(r["decisions"].values()) for r in row["managed"])
        if kind in ("split","missing-eoi","two-tails"):
            assert all(r["decisions"]["valid"]+r["decisions"]["invalid"]>0 for r in row["native"]), (kind,row)
        if kind=="invalid-headers":
            assert row["native"][0]["bytes_read"]==sum(min(jf.MAX_HEADER,8*1024*1024-257-j*131072) for j in range(64))
            assert not sum(row["native"][0]["decisions"].values())
        report["cases"][kind]=row
    return report


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--dll",type=Path,required=True)
    p.add_argument("--repeats",type=int,choices=(1,3,5),default=3)
    p.add_argument("--fixture",type=Path,help=argparse.SUPPRESS)
    args=p.parse_args()
    args.dll=args.dll.resolve(strict=True)
    if args.fixture is None:
        # Windows keeps a loaded DLL locked until the worker process exits.
        with tempfile.TemporaryDirectory(prefix="usb-jpeg-replay-") as directory:
            result=subprocess.run([sys.executable,str(Path(__file__).resolve()),"--dll",
                                   str(args.dll),"--repeats",str(args.repeats),"--fixture",directory],
                                  check=True)
    else:
        print(json.dumps(main(args),indent=2))
