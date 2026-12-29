"""Profile real photo-recovery entry points on generated files; no device/image input.

Python 3.9+, Pillow >=11.3. Optional x64 .NET Framework source compilation for
the real ExtraPhotoSearch stage; no GUI, checkpoints, physical drives, downloads.
"""
import argparse
import cProfile
import hashlib
import io
import json
import os
import re
import zipfile
from pathlib import Path
import random
import statistics
import subprocess
import sys
import tempfile
import time
from PIL import Image, __version__ as PIL_VERSION

ROOT = Path(__file__).resolve().parents[1]
HELPERS = ROOT / "helpers/recovery_engine"
sys.path.insert(0,str(HELPERS))
from fragmented_photos import PhotoAssembler
from jpeg_fragments import recover_jpegs

MIB = 1 << 20


def digest(path):
    sha = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(65536), b""):
            sha.update(block)
    return sha.hexdigest()


class Meter:
    """Count logical I/O, not physical device bytes."""
    def __init__(self, stream):
        self.stream, self.n, self.reads, self.seeks = stream, 0, 0, 0

    def fileno(self):
        return self.stream.fileno()

    def seek(self, pos, whence=0):
        self.seeks += 1
        return self.stream.seek(pos, whence)

    def read(self, length):
        data = self.stream.read(length)
        self.n += len(data)
        self.reads += 1
        return data


def prepare(path, case):
    n = 32 if case == "clean-32" else 8
    block = b"\xcc" * 65536
    with path.open("wb") as f:
        for _ in range(n * 16):
            f.write(block)
    source = None
    with path.open("r+b") as f:
        if case in ("64-invalid-jpeg","64-invalid-png"):
            token = b"\xff\xd8\xff\x05" if case == "64-invalid-jpeg" else b"\x89PNG\r\n\x1a\n"
            for i in range(64):
                f.seek(257 + i * (n * MIB // 64))
                f.write(token)
        if case in ("restart-split","contiguous"):
            rng = random.Random(71)
            size = (80,56) if case == "restart-split" else (1024,768)
            img = Image.frombytes("L",size,rng.randbytes(size[0] * size[1]))
            buf = io.BytesIO()
            args = {"quality":82}
            if case == "restart-split":
                args["restart_marker_blocks"] = 7
            img.save(buf, "JPEG", **args)
            source = buf.getvalue()
            f.seek(65537)
            if case == "contiguous":
                f.write(source)
            else:
                cut = source.index(b"\xff\xd1") + 2
                f.write(source[:cut])
                f.seek(2*MIB+1)
                f.write(source[cut:])
    return source


def ranks(prof):
    rows = []
    for item in prof.getstats():
        code = item.code
        name = (Path(code.co_filename).name + ":" + code.co_name) if hasattr(code, "co_name") else str(code)
        rows.append((name, item.callcount, round(item.inlinetime,6), round(item.totaltime,6)))
    def top(col):
        return sorted(rows, key=lambda x:x[col],reverse=True)[:7]
    return {"columns":["function","calls","self_seconds","inclusive_seconds"],
            "top_self":top(2),"top_inclusive":top(3)}


def py_run(path, target, repeats):
    times = {"index":[],"jpeg":[]}
    def once(profile):
        with path.open("rb") as raw:
            io_meter = Meter(raw)
            asm = PhotoAssembler(io_meter)
            runs = {}
            rows = []
            for label, fn in (("index", asm.index), ("jpeg",lambda: list(recover_jpegs(asm)))):
                b, r, s = io_meter.n, io_meter.reads, io_meter.seeks
                tool = cProfile.Profile() if profile else None
                if tool:
                    tool.enable()
                cpu,wall = time.process_time(),time.perf_counter()
                value = fn()
                wall,cpu = time.perf_counter()-wall,time.process_time()-cpu
                if tool:
                    tool.disable()
                runs[label] = {"logical_bytes":io_meter.n-b, "read_calls":io_meter.reads-r,
                    "seek_calls":io_meter.seeks-s,"wall":wall, "cpu":cpu}
                if tool:
                    runs[label]["cprofile"]=ranks(tool)
                if label == "jpeg":
                    rows=value
            hashes = [hashlib.sha256(b"".join(chunk for _,chunk in recipe)).hexdigest()
                      for recipe, _, _ in rows]
            expected=[] if target is None else [hashlib.sha256(target).hexdigest()]
            if sorted(hashes)!=sorted(expected):
                raise AssertionError("Unexpected Python recovery outcome")
            return runs
    once(False)
    for _ in range(repeats):
        run=once(False)
        for label in times:
            times[label].append(run[label])
    annotated=once(True)
    for label in times:
        raw = times[label]
        row = annotated[label]
        del row["wall"],row["cpu"]
        row["seconds_wall"]=[round(x["wall"],6) for x in raw]
        row["seconds_cpu"]=[round(x["cpu"],6) for x in raw]
        row["median_wall"]=round(statistics.median(x["wall"] for x in raw),6)
        row["median_cpu"]=round(statistics.median(x["cpu"] for x in raw),6)
    return annotated


def compile_app_profile(temp, ref):
    if ref != "HEAD" and not re.fullmatch(r"[a-fA-F0-9]{7,40}", ref):
        raise ValueError("Use HEAD or a trusted commit SHA for --csharp-ref")
    rev = subprocess.check_output(["git","rev-parse","--verify",ref+"^{commit}"],cwd=ROOT,text=True).strip()
    archive=temp/"sources.zip"
    subprocess.run(["git","archive","--format=zip","--output="+str(archive),rev,"src/Recovery"],cwd=ROOT,check=True)
    compiler=Path(os.environ["WINDIR"])/"Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    srcdir=temp/"sources"
    srcdir.mkdir()
    with zipfile.ZipFile(archive) as z:
        names=sorted(n for n in z.namelist() if n.startswith("src/Recovery/") and n.endswith(".cs"))
        if not names or sum(z.getinfo(n).file_size for n in names)>32*MIB:
            raise ValueError("Unexpected source size")
        files=[]
        for i,n in enumerate(names):
            # Copy text sources only to generated fixed names, never extract arbitrary paths.
            path=srcdir/("s%04d.cs"%i)
            path.write_bytes(z.read(n))
            files.append(path)
    exe=temp/"Profile.exe"
    refs=["System.IO.Compression","System.IO.Compression.FileSystem","System.Windows.Forms",
          "System.Drawing","System.Web.Extensions","System.Runtime.WindowsRuntime","System.Xaml"]
    wpf=["PresentationCore","PresentationFramework","WindowsBase","WindowsFormsIntegration"]
    switches=["/nologo","/optimize+","/codepage:65001","/platform:x64","/main:ExtraPhotoProfileWorker",
              '/out:"'+str(exe)+'"']+["/reference:"+n+".dll" for n in refs]
    switches+=['/reference:"'+str(compiler.parent/"WPF"/(n+".dll"))+'"' for n in wpf]
    rsp=temp/"compile.rsp"
    switches+=['"'+str(x)+'"' for x in files+[ROOT/"tests/ExtraPhotoProfileWorker.cs"]]
    rsp.write_text("\n".join(switches)+"\n",encoding="utf-8-sig")
    subprocess.run([str(compiler),"@"+str(rsp)],check=True,stdout=sys.stderr)
    return exe,rev


def cs_run(worker, path, out, gold, repeats):
    p=subprocess.run([str(worker), str(path), str(out), str(repeats)],
                     capture_output=True,check=True,text=True,errors="replace",timeout=120)
    samples=[]
    for line in p.stdout.splitlines():
        if not line.startswith("RUN "):
            continue
        _, rep, count, ticks, freq, cpu, alloc, peak=line.split()
        sub=out/rep/"extra-photos"
        files=sorted(x for x in sub.glob("*") if x.is_file())
        exact = sum(gold is not None and x.stat().st_size==len(gold)
                    and digest(x)==hashlib.sha256(gold).hexdigest() for x in files)
        if int(count)!=len(files):
            raise AssertionError("C# result count does not match exported files")
        samples.append({"wall":round(int(ticks)/int(freq),6),"cpu":round(int(cpu)*1e-7,6),
            "allocated_current_thread":int(alloc),"worker_peak_working_set":int(peak),
            "candidate_bytes":[x.stat().st_size for x in files],"candidates":len(files),"exact":exact})
    if len(samples)!=repeats:
        raise AssertionError("C# did not emit all samples")
    return samples


def main(args):
    with tempfile.TemporaryDirectory(prefix="usb-recovery-profile-") as raw:
        temp=Path(raw)
        worker, revision = compile_app_profile(temp,args.csharp_ref) if args.csharp_ref else (None,None)
        report={"schema":1,"python":sys.version.split()[0],"pillow":PIL_VERSION,"repeats":args.repeats,
                "photo_sources":{n:digest(HELPERS/n) for n in ("fragmented_photos.py","jpeg_fragments.py")},
                "application_source_commit":revision,"cases":{}}
        for name in ("clean-8","clean-32","restart-split","64-invalid-jpeg","64-invalid-png","contiguous"):
            path=temp/"case.img"
            source=prepare(path,name)
            start=digest(path)
            row={"bytes":path.stat().st_size,"source_sha256":start,"expected_bytes":len(source) if source else 0,
                 "expected_sha256":hashlib.sha256(source).hexdigest() if source else None}
            if name in ("clean-8","clean-32","restart-split","64-invalid-jpeg"):
                row["python"]=py_run(path,source,args.repeats)
            if worker:
                row["csharp"]=cs_run(worker,path,temp/name,source,args.repeats)
                for x in row["csharp"]:
                    if name=="contiguous" and (x["exact"],x["candidates"])!=(1,1):
                        raise AssertionError("Contiguous JPEG C# control failed")
                    if source is None and x["candidates"]:
                        raise AssertionError("Clean C# control produced an output")
            if digest(path)!=start:
                raise AssertionError("Source file changed")
            report["cases"][name]=row
        return report


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--csharp-ref",help="Compile real C# sources at a trusted Git commit into a test exe (e.g. 3483f4c).")
    parser.add_argument("--repeats",type=int,choices=range(3,8),default=3,metavar="3..7")
    print(json.dumps(main(parser.parse_args()),indent=2))
