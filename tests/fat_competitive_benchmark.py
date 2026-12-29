"""Held-back structural FAT16 corpus and exact-hash recovery/precision check.

No real disks, no installation. Optional PhotoRec PNG-only whole-space track uses
only the locally cached and independently pinned exe and DLLs.
"""
import argparse
from collections import Counter
import csv
import hashlib
import json
import os
from pathlib import Path
import random
import re
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile
import zipfile
import zlib

ROOT=Path(__file__).resolve().parents[1]
MIB=1<<20
BASE="90b259499968b2d6f737d35041e56acbf8dfc3b1"
NEW="b9ac1f9bbbe3626936951e19ab2f841c8476d1ff"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def filehash(path):
    h=hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda:f.read(65536),b""):
            h.update(chunk)
    return h.hexdigest()


def png(seed):
    # Independent PNG encoding: correct zlib data and each chunk CRC.
    w,h=47,49
    r=random.Random(seed)
    pixels=b"".join(b"\0"+r.randbytes(w*3) for _ in range(h))
    def chunk(t,v):return struct.pack(">I",len(v))+t+v+struct.pack(">I",zlib.crc32(t+v))
    return (b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",struct.pack(">2I5B",w,h,8,2,0,0,0))+
            chunk(b"IDAT",zlib.compress(pixels))+chunk(b"IEND",b""))


def fixture(path, seed):
    disk=bytearray(8*MIB)
    fat_sectors,root_entries=64,512
    data_sector=1+2*fat_sectors+root_entries//16
    disk[:11]=b"\xeb\x3c\x90OWNEDQA "
    struct.pack_into("<HBHBHHBHHHII",disk,11,512,1,1,2,root_entries,len(disk)//512,0xf8,fat_sectors,32,64,0,0)
    disk[36:39]=b"\x80\x00\x29";disk[43:54]=b"QA FAT16   ";disk[54:62]=b"FAT16   ";disk[510:512]=b"\x55\xaa"
    fat1=512;fat2=(1+fat_sectors)*512;root=(1+2*fat_sectors)*512
    def fat(k,v):
        for base in (fat1,fat2):struct.pack_into("<H",disk,base+k*2,v)
    def off(cluster):return (data_sector+cluster-2)*512
    index=0
    def entry(name,start,length,deleted):
        nonlocal index
        p=root+32*index;index+=1
        assert len(name)==11
        disk[p:p+11]=name;disk[p+11]=0x20
        if deleted:disk[p]=0xe5
        struct.pack_into("<H",disk,p+26,start);struct.pack_into("<I",disk,p+28,length)
    fat(0,0xfff8);fat(1,0xffff)
    records=[]
    def place(ident,name,payload,mode,start,step=1):
        chain=list(range(start,start+step*((len(payload)+511)//512),step))
        for i,k in enumerate(chain):
            part=payload[i*512:(i+1)*512]
            at=off(k);disk[at:at+len(part)]=part
            if mode!="free":fat(k,0xffff if i==len(chain)-1 else chain[i+1])
        entry(name,chain[0],len(payload),mode!="live")
        records.append(dict(id=ident,scope="live-control" if mode=="live" else "deleted-target",
            extension=".png" if name.endswith(b"PNG") else ".bin",size=len(payload),sha256=sha(payload),
            expected_extents=[[off(k),min(512,len(payload)-i*512)] for i,k in enumerate(chain)]))
    # Separate placements prevent one mutable extent from being counted twice.
    contig=100+seed
    free=2300+seed
    retained=4200+seed
    live=7000+seed
    place("deleted_png_contiguous",b"CLEAR   PNG",png(seed+17),"free",contig)
    place("deleted_bin_without_signature",b"RANDOM  BIN",random.Random(seed+1).randbytes(18013),"free",free)
    place("deleted_png_retained_chain",b"CHAIN   PNG",png(seed+19),"retained",retained,3)
    live_payload=png(seed+33)
    # A stale deleted entry followed by a present owner in the same directory.
    entry(b"STALE   PNG",live,len(live_payload),True)
    place("live_png_control",b"LIVE    PNG",live_payload,"live",live)
    # Negative row cannot point beyond this small volume.
    entry(b"INVALID BIN",0xfffa,100,True)
    # Fill holes between retained-chain sectors with non-header bytes so a raw
    # contiguous carve cannot coincidentally reconstruct the intended payload.
    retained_row=records[2]
    for at,_ in retained_row["expected_extents"][:-1]:
        disk[at+512:at+1536]=b"\xcc"*1024
    path.write_bytes(disk)
    return records,sha(disk)


def compile_worker(directory, revision):
    directory.mkdir()
    rev=subprocess.check_output(["git","rev-parse","--verify",revision+"^{commit}"],cwd=ROOT,text=True).strip()
    if rev!=revision:
        raise ValueError("Benchmark requires exact pinned commit")
    archive=directory/"sources.zip"
    subprocess.run(["git","archive","--format=zip","--output="+str(archive),rev,"src/Recovery"],cwd=ROOT,check=True)
    src=directory/"src";src.mkdir()
    files=[]
    source_digests={}
    with zipfile.ZipFile(archive) as z:
        names=sorted(n for n in z.namelist() if n.startswith("src/Recovery/") and n.endswith(".cs"))
        if not names or sum(z.getinfo(n).file_size for n in names)>32*MIB:
            raise ValueError("Unexpected source size")
        for i,n in enumerate(names):
            p=src/("s%04d.cs"%i);b=z.read(n);p.write_bytes(b);files.append(p);source_digests[n]=sha(b)
    compiler=Path(os.environ["WINDIR"])/"Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    exe=directory/"Fat.exe"
    refs=["System.IO.Compression","System.IO.Compression.FileSystem","System.Windows.Forms",
          "System.Drawing","System.Web.Extensions","System.Runtime.WindowsRuntime","System.Xaml"]
    wpf=["PresentationCore","PresentationFramework","WindowsBase","WindowsFormsIntegration"]
    opts=["/nologo","/optimize+","/codepage:65001","/platform:x64","/main:FatCompetitiveWorker",
          '/out:"'+str(exe)+'"']+["/reference:"+n+".dll" for n in refs]
    opts+=['/reference:"'+str(compiler.parent/"WPF"/(n+".dll"))+'"' for n in wpf]
    opts+=['"'+str(x)+'"' for x in files+[ROOT/"tests/FatCompetitiveWorker.cs"]]
    rsp=directory/"compile.rsp";rsp.write_text("\n".join(opts)+"\n",encoding="utf-8-sig")
    subprocess.run([str(compiler),"@"+str(rsp)],check=True,stdout=sys.stderr)
    return exe,dict(commit=rev,source_manifest_sha256=sha(json.dumps(source_digests,sort_keys=True).encode()))


def score(paths, truth, extensions, pathroot):
    expected=Counter((x["size"],x["sha256"]) for x in truth
                     if x["scope"]=="deleted-target" and x["extension"] in extensions)
    target=Counter(expected)
    known_live={(x["size"],x["sha256"]) for x in truth if x["scope"]=="live-control"}
    seen=Counter()
    result=[]
    for p in paths:
        key=(p.stat().st_size,filehash(p))
        if target[key]:
            category="exact-target";target[key]-=1
        elif expected[key]:
            category="duplicate-target"
        elif key in known_live:
            category="known-live-nontarget"
        else:
            category="unexpected-or-inexact"
        result.append(dict(path=p.relative_to(pathroot).as_posix(),bytes=key[0],sha256=key[1],classification=category))
        seen[category]+=1
    n=sum(expected.values())
    tp=seen["exact-target"];out=len(result);fp=out-tp
    return dict(expected=n,exact=tp,missing=n-tp,exports=out,off_target_exports=fp,
                unexpected_or_inexact=seen["unexpected-or-inexact"],known_live=seen["known-live-nontarget"],
                duplicates=seen["duplicate-target"],precision=tp/out if out else None,recall=tp/n if n else None,
                output_bytes=sum(x["bytes"] for x in result),files=result)


def fat_run(exe,image,out,truth):
    out.mkdir()
    r=subprocess.run([str(exe),str(image),str(out)],capture_output=True,encoding="utf-8",errors="replace",
                     check=True,timeout=60)
    _,found,ticks,frequency,peak=r.stdout.strip().split()
    files=sorted(p for p in (out/"filesystem/files").rglob("*") if p.is_file())
    scored=score(files,truth,{".png",".bin"},out)
    assert int(found)==len(files), "Stage count mismatch"
    # Cross-check actual copied source ranges and distinguish stale live owners.
    evid={}
    for line in (out/"filesystem/file-extents.jsonl").read_text(encoding="utf-8-sig").splitlines():
        p=json.loads(line);evid[p["path"]]=p
    with image.open("rb") as source:
        for x in scored["files"]:
            if x["classification"]!="exact-target":continue
            row=evid[x["path"]]
            assert row["mappingComplete"] and row["sha256"].lower()==x["sha256"]
            h=hashlib.sha256()
            for extent in row["ranges"]:
                source.seek(extent["Offset"]);data=source.read(extent["Length"])
                assert len(data)==extent["Length"]
                h.update(data)
            assert h.hexdigest()==x["sha256"],"Extent replay not equal to extracted payload"
    rows=list(csv.DictReader((out/"filesystem/metadata.csv").read_text(encoding="utf-8-sig").splitlines()))
    scored["records"]=[dict(method=x["method"],status=x["status"],reason=x["reason"]) for x in rows]
    scored["seconds"]=int(ticks)/int(frequency)
    scored["peak_working_set_bytes"]=int(peak)
    return scored


def photorec_setup(source,out):
    pins=json.loads((ROOT/"scripts/native-build-inputs.json").read_text())
    out.mkdir()
    for entry in pins:
        rel=Path(entry["path"])
        if rel.parent.as_posix()!="tools/testdisk-7.2":continue
        if rel.suffix.lower()!=".dll" and rel.name!="photorec_win.exe":continue
        p=source/rel.name
        if p.stat().st_size!=entry["bytes"] or filehash(p)!=entry["sha256"]:
            raise ValueError("Local PhotoRec binary is not pinned: "+rel.name)
        shutil.copyfile(p,out/p.name)
    return out/"photorec_win.exe"


def photorec_run(exe,image,out,truth):
    import time
    out.mkdir()
    # Raw PNG-only whole-space scanning (not deleted-only metadata recovery).
    before=time.perf_counter()
    r=subprocess.run([str(exe),"/log","/logname",str(out/"photorec.log"),"/d",str(out/"carved"),"/cmd",str(image),
                      "partition_none,fileopt,everything,disable,png,enable,wholespace,search"],
                     stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,cwd=out,stdin=subprocess.DEVNULL,
                     creationflags=subprocess.CREATE_NO_WINDOW,timeout=60)
    if r.returncode!=0:
        return dict(status="not-completed",exit_code=r.returncode)
    log=out/"photorec.log"
    if (out/"photorec.ses").exists() or not log.is_file() or log.stat().st_size>8*MIB:
        return dict(status="completion-unverified")
    scanned=False;declared=None;last=None
    for line in log.read_text(encoding="utf-8",errors="replace").splitlines():
        if not line.strip():continue
        last=line
        if line.startswith(("Cannot write to file ","Cannot create file ","Syntax error ")):
            return dict(status="completion-unverified")
        if re.fullmatch(r"Pass [0-9]+ \(blocksize=[0-9]+\) STATUS_[A-Z0-9_]+",line):
            scanned=True;declared=None
        if line.startswith("Total:"):
            m=re.fullmatch(r"Total: ([0-9]{1,10}) files? found",line)
            declared=int(m.group(1)) if scanned and m else None
    files=sorted(p for p in out.glob("carved.*/*") if p.is_file())
    if not scanned or declared is None or last!="PhotoRec exited normally." or len(files)<declared:
        return dict(status="completion-unverified",observed_files=len(files))
    row=score(files,truth,{".png"},out)
    row.update(status="completed",seconds=time.perf_counter()-before,peak_working_set_bytes=None)
    return row


def main(args):
    with tempfile.TemporaryDirectory(prefix="usb-fat-heldback-") as tmp:
        temp=Path(tmp);historical,a=compile_worker(temp/"base",BASE);new,b=compile_worker(temp/"new",NEW)
        photo=photorec_setup(args.photorec_dir,temp/"testdisk") if args.photorec_dir else None
        report={"schema":1,"scope":"Generated FAT16 metadata, no real devices; optional raw PhotoRec PNG-only different scope",
                "historical":a,"current":b,"photorec_sha256":filehash(photo) if photo else None,
                "worker_sha256":filehash(ROOT/"tests/FatCompetitiveWorker.cs"),
                "generator_sha256":filehash(Path(__file__)),"images":[]}
        for seed in args.seeds:
            image=temp/"source.img";truth,digest=fixture(image,seed)
            record=dict(seed=seed,image_sha256=digest,image_bytes=image.stat().st_size,ground_truth=truth,
                        historical=[],current=[],photorec=None)
            # Alternate process order per repeat. Fresh output folder and process.
            for i in range(args.repeats):
                lanes=[("historical",historical),("current",new)]
                if i%2:lanes.reverse()
                for label,exe in lanes:
                    row=fat_run(exe,image,temp/("%d-%s-%d"%(seed,label,i)),truth)
                    assert filehash(image)==digest,"Recovery wrote to source"
                    record[label].append(row)
                    assert row["exact"]==3 and row["off_target_exports"]==0 and row["missing"]==0,(seed,label,row)
                    assert any("live file/directory" in r["reason"] for r in row["records"]), "Live owner not recognized"
            if photo:
                try:
                    record["photorec"]=photorec_run(photo,image,temp/("%d-photorec"%seed),truth)
                except subprocess.TimeoutExpired:
                    record["photorec"]={"status":"timeout"}
                except OSError as error:
                    # No elevation/UAC or compatibility override. A blocked tool
                    # has no recovery result; do not score it as zero.
                    record["photorec"]={"status":"elevation-required" if getattr(error,"winerror",None)==740 else "launch-failed",
                                         "winerror":getattr(error,"winerror",None)}
                assert filehash(image)==digest,"PhotoRec changed source"
            report["images"].append(record)
            for label in ("historical","current"):
                record[label+"_median_seconds"]=statistics.median(r["seconds"] for r in record[label])
        return report


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--photorec-dir",type=Path,help="Local directory of pinned PhotoRec 7.2 (optional)")
    p.add_argument("--repeats",type=int,default=3,choices=(1,3,5))
    p.add_argument("--seeds",type=int,nargs="+",default=[907,1121],choices=range(1,2000),metavar="1..1999")
    args=p.parse_args()
    if len(args.seeds)>3 or len(set(args.seeds))!=len(args.seeds):
        p.error("Use at most three distinct bounded fixture seeds.")
    print(json.dumps(main(args),indent=2,ensure_ascii=True))

