"""Optional, local-only code map for USB Recovery. Never used by product builds."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import stat
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parents[1]
VERSION = "0.9.139"
LOCK = ROOT / "scripts" / "graphify-requirements-win-py314.txt"
MAX_FILE = 2 * 1024 * 1024
MAX_INPUT = 32 * 1024 * 1024
MAX_RUNS = 6
MAX_GRAPH = 96 * 1024 * 1024
RUN_NAME = re.compile(r"[0-9a-f]{12}-[0-9a-f]{8}\Z")
# Python-level guard, not an OS sandbox for native extension modules.
OFFLINE_RUN = """
import runpy, sys
def deny_external(event, args):
    if (event.startswith("socket.") or event == "subprocess.Popen"
            or event.startswith("os.spawn") or event.startswith("os.exec")
            or event == "os.system" or event.startswith("os.startfile")):
        raise PermissionError("Graphify dev offline guard: " + event)
sys.addaudithook(deny_external)
runpy.run_module("graphify", run_name="__main__")
"""


def require_platform():
    if os.name != "nt" or sys.version_info[:2] != (3, 14) or platform.machine().lower() not in ("amd64", "x86_64"):
        raise RuntimeError("The reviewed wheel lock requires Windows x64, CPython 3.14.")


def safe_dir(root: Path, relative: str, *, create: bool = True) -> Path:
    """Never use an existing link/junction to reach outside this checkout."""
    p = root
    for part in PurePosixPath(relative).parts:
        if part in ("", ".", "..") or "/" in part or "\\" in part or ":" in part:
            raise RuntimeError("Unsafe local Graphify directory")
        p = p / part
        try:
            s = p.lstat()
        except FileNotFoundError:
            if not create:
                raise
            p.mkdir()
            s = p.lstat()
        if not stat.S_ISDIR(s.st_mode) or stat.S_ISLNK(s.st_mode) or getattr(s, "st_file_attributes", 0) & 0x400:
            raise RuntimeError(f"Refusing a non-directory, link or junction: {p}")
    return p


def local_base(root: Path = ROOT) -> Path:
    return safe_dir(root, ".build/graphify-dev")


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def git(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args])


def tracked_code(path: str) -> bool:
    # Narrow production code allowlist; not an arbitrary extension scan.
    parts = PurePosixPath(path).parts
    if not parts or PurePosixPath(path).is_absolute() or any(
        p.startswith(".") or p in ("..",) or any(c in p for c in '\\:*?"<>|\0') for p in parts
    ):
        return False
    if any(p.lower() in ("secrets", "credentials", "private", "backups", "fixtures", "vendor", "__pycache__") for p in parts):
        return False
    if PurePosixPath(path).stem.lower() in {"secrets", "credentials", "private_key", "api_keys", "passwords", "tokens", "auth_tokens"}:
        return False
    ext = PurePosixPath(path).suffix.lower()
    if parts[:2] == ("src", "Recovery"):
        return len(parts) > 2 and ext == ".cs"
    if parts[:2] == ("src", "Recovery.Native"):
        return len(parts) > 2 and ext in {".c", ".h", ".rs", ".cpp", ".hpp"}
    return len(parts) == 3 and parts[:2] == ("helpers", "recovery_engine") and ext == ".py"


def committed_tree(repo: Path, commit: str):
    result = []
    normalized = set()
    for entry in git(repo, "ls-tree", "-r", "-z", commit, "--", "src", "helpers").split(b"\0"):
        if not entry:
            continue
        header, raw = entry.split(b"\t", 1)
        mode, kind, oid = header.decode("ascii").split()
        path = raw.decode("utf-8", "strict")
        if not tracked_code(path):
            continue
        if mode not in ("100644", "100755") or kind != "blob":
            raise RuntimeError(f"Non-regular source blob: {path}")
        if path.casefold() in normalized:
            raise RuntimeError(f"Case-insensitive path collision: {path}")
        normalized.add(path.casefold())
        result.append((path, oid))
    if not result:
        raise RuntimeError("No committed code found")
    return result


def snapshot(repo: Path, commit: str, target: Path):
    """Read Git blobs, not the worktree (so neither untracked nor dirty data leaks)."""
    entries = committed_tree(repo, commit)
    rows, total = [], 0
    with subprocess.Popen(["git", "-C", str(repo), "cat-file", "--batch"],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        try:
            for path, oid in entries:
                proc.stdin.write((oid + "\n").encode("ascii"))
                proc.stdin.flush()
                fields = proc.stdout.readline().decode("ascii").split()
                if len(fields) != 3 or fields[0] != oid or fields[1] != "blob":
                    raise RuntimeError(f"Git did not return the expected blob: {path}")
                count = int(fields[2])
                total += count
                if count < 0 or count > MAX_FILE or total > MAX_INPUT:
                    raise RuntimeError("Committed code exceeded the reviewed snapshot bound")
                data = proc.stdout.read(count)
                if len(data) != count or proc.stdout.read(1) != b"\n":
                    raise RuntimeError(f"Truncated Git blob: {path}")
                h = hashlib.sha1 if len(oid) == 40 else hashlib.sha256
                if h(b"blob " + str(count).encode() + b"\0" + data).hexdigest() != oid:
                    raise RuntimeError(f"Unexpected Git blob hash: {path}")
                dst = target.joinpath(*PurePosixPath(path).parts)
                dst.parent.mkdir(parents=True, exist_ok=True)
                with dst.open("xb") as f:
                    f.write(data)
                rows.append({"path": path, "git_blob": oid, "sha256": sha(data), "bytes": count})
        finally:
            proc.stdin.close()
        if proc.wait():
            raise RuntimeError("git cat-file failed")
    return rows


def clean_env(base: Path, python: Path):
    home = safe_dir(base, "home")
    temp = safe_dir(base, "tmp")
    env = {
        k: os.environ[k] for k in ("SystemRoot", "WINDIR", "SystemDrive", "COMSPEC", "PATHEXT")
        if k in os.environ
    }
    env.update({
        "PATH": os.pathsep.join((str(python.parent), str(Path(os.environ["SystemRoot"]) / "System32"))),
        "HOME": str(home), "USERPROFILE": str(home),
        "APPDATA": str(safe_dir(home, "appdata")), "LOCALAPPDATA": str(safe_dir(home, "localappdata")),
        "XDG_CACHE_HOME": str(safe_dir(home, "cache")), "XDG_CONFIG_HOME": str(safe_dir(home, "config")),
        "TEMP": str(temp), "TMP": str(temp), "PIP_CONFIG_FILE": os.devnull,
        "GRAPHIFY_BACKEND": "none", "GRAPHIFY_NO_AUTO_REFRESH": "1", "GRAPHIFY_NO_TIPS": "1",
        "GRAPHIFY_NO_CTA": "1", "GRAPHIFY_QUERY_LOG_DISABLE": "1", "GRAPHIFY_MAX_WORKERS": "1",
        "OPENBLAS_NUM_THREADS": "1", "OMP_NUM_THREADS": "1",
    })
    return env


def venv_python(base: Path) -> Path:
    return base / "venv" / "Scripts" / "python.exe"


def install(base: Path):
    # This command alone may contact PyPI. All wheels and dependencies are
    # pinned with hashes. Never execute source distributions or install extras.
    wheels = safe_dir(base, "wheels")
    env = clean_env(base, Path(sys.executable))
    subprocess.run([sys.executable, "-I", "-m", "pip", "--isolated", "--disable-pip-version-check",
                    "download", "--no-input", "--require-hashes", "--only-binary=:all:", "--no-cache-dir",
                    "--index-url", "https://pypi.org/simple", "--dest", str(wheels), "-r", str(LOCK)],
                   cwd=base, env=env, check=True)
    local_venv = safe_dir(base, "venv")
    py = venv_python(base)
    if not py.is_file():
        # venv's pip bootstrap is bundled with Python; it does not fetch pip.
        subprocess.run([sys.executable, "-I", "-m", "venv", str(local_venv)],
                       cwd=base, env=env, check=True)
    subprocess.run([str(py), "-I", "-m", "pip", "--isolated", "--disable-pip-version-check", "install",
                    "--no-input", "--force-reinstall", "--no-index", "--no-deps", "--require-hashes",
                    "--only-binary=:all:", "--no-cache-dir", "--find-links", str(wheels), "-r", str(LOCK)],
                   cwd=base, env=clean_env(base, py), check=True)
    subprocess.run([str(py), "-I", "-m", "pip", "--isolated", "--disable-pip-version-check", "check"],
                   cwd=base, env=clean_env(base, py), check=True)
    (base / "installed-lock.sha256").write_text(sha(LOCK.read_bytes()) + "\n", encoding="ascii")


def offline(base: Path, cwd: Path, *args):
    py = venv_python(base)
    if not py.is_file() or not (base / "installed-lock.sha256").is_file() or (base / "installed-lock.sha256").read_text().strip() != sha(LOCK.read_bytes()):
        raise RuntimeError("Run 'python scripts/graphify-dev.py install' once for the pinned environment.")
    env = clean_env(base, py)
    env["GIT_CEILING_DIRECTORIES"] = str(cwd.parent)
    subprocess.run([str(py), "-I", "-B", "-X", "utf8", "-c", OFFLINE_RUN, *args],
                   cwd=cwd, env=env, check=True)


def head(repo=ROOT):
    return git(repo, "rev-parse", "--verify", "HEAD^{commit}").decode("ascii").strip()


def read_regular(path: Path, maximum: int) -> bytes:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400 or info.st_size > maximum:
        raise RuntimeError(f"Unexpected local file or size: {path}")
    return path.read_bytes()


def validate_graph(work: Path, allowed: set[str]):
    graph = safe_dir(work, "graphify-out", create=False) / "graph.json"
    content = json.loads(read_regular(graph, MAX_GRAPH))
    nodes = content.get("nodes", [])
    edges = content.get("links", content.get("edges", []))
    if not nodes or not edges:
        raise RuntimeError("Graphify produced an empty graph.")
    for item in nodes + edges + content.get("hyperedges", []):
        path = item.get("source_file")
        # Graphify also creates unresolved/external symbols with no file.
        # Those are not source reads; reject every non-empty non-allowlisted path.
        if path and str(path).replace("\\", "/") not in allowed:
            raise RuntimeError(f"Unexpected graph source: {path!r}")
    return graph, len(nodes), len(edges)


def build(base: Path):
    commit = head()
    if (base / "latest.txt").exists():
        try:
            work = latest(base)
        except (OSError, ValueError, RuntimeError):
            print("Local graph is stale or incomplete; building committed HEAD.", flush=True)
        else:
            print("Graph already current:", work / "graphify-out" / "graph.json")
            return
    runs = safe_dir(base, "runs")
    if len(list(runs.iterdir())) >= MAX_RUNS:
        raise RuntimeError("Local graph run cap reached (6). Manually remove old run directories under .build/graphify-dev/runs, then build. Nothing was deleted.")
    run_name = commit[:12] + "-" + uuid.uuid4().hex[:8]
    run = safe_dir(runs, run_name)
    work = safe_dir(run, "source")
    rows = snapshot(ROOT, commit, work)
    (run / "inputs.json").write_text(json.dumps({"commit": commit, "version": VERSION, "files": rows}, indent=2) + "\n", encoding="utf-8")
    print(f"Committed source: {commit}; {len(rows)} files, {sum(x['bytes'] for x in rows)} bytes.", flush=True)
    offline(base, work, "extract", ".", "--code-only", "--no-gitignore", "--no-dedup", "--max-workers", "1")
    graph, nodes, edges = validate_graph(work, {x["path"] for x in rows})
    pointer = base / ("latest-" + uuid.uuid4().hex[:8] + ".txt")
    pointer.write_text(run_name + "\n", encoding="ascii")
    pointer.replace(base / "latest.txt")
    print(f"Graph ready: {nodes} nodes, {edges} edges; {graph}")


def latest(base: Path):
    name = read_regular(base / "latest.txt", 128).decode("ascii").strip()
    if not RUN_NAME.fullmatch(name):
        raise RuntimeError("Invalid local graph pointer.")
    run = safe_dir(base, "runs/" + name, create=False)
    work = safe_dir(run, "source", create=False)
    manifest = json.loads(read_regular(run / "inputs.json", 4 * 1024 * 1024))
    current = head()
    if manifest.get("version") != VERSION:
        raise RuntimeError("Graphify version differs. Run build again.")
    expected = {path: oid for path, oid in committed_tree(ROOT, current)}
    recorded = {row["path"]: row["git_blob"] for row in manifest["files"]}
    if expected != recorded:
        raise RuntimeError("Graph is stale (different committed code blobs). Run build again.")
    validate_graph(work, set(expected))
    origin = "" if current == manifest["commit"] else f"; same source blobs as extraction at {manifest['commit']}"
    print(f"Graph revision: {current} (committed code only{origin})", flush=True)
    return work


def html_export(base: Path, work: Path, full: bool):
    from graphify_visual import render_map, restrict_upstream
    out = safe_dir(work, "graphify-out", create=False)
    graph = json.loads(read_regular(out / "graph.json", MAX_GRAPH))
    if full:
        count = len(graph["nodes"])
        # The pinned renderer uses a remote CDN in its small-graph mode.
        # Only the large Canvas variant is eligible for a full offline export.
        if not 5000 < count <= 20000:
            raise RuntimeError("Full offline Canvas export requires 5001–20000 nodes; use html without --full for the community map.")
        offline(base, work, "export", "html", "--node-limit", str(count))
        html = restrict_upstream(read_regular(out / "graph.html", MAX_GRAPH).decode("utf-8"))
        name = "graph-full-offline.html"
    else:
        html = render_map(graph, head())
        name = "graph-map.html"
    target = out / name
    temp = out / ("html-" + uuid.uuid4().hex[:8] + ".tmp")
    with temp.open("xb") as f:
        f.write(html.encode("utf-8"))
    temp.replace(target)
    print(f"Offline HTML ready: {target} ({target.stat().st_size} bytes)")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("install")
    commands.add_parser("build")
    commands.add_parser("status")
    html = commands.add_parser("html")
    html.add_argument("--full", action="store_true", help="Use verified upstream large Canvas renderer instead of community overview.")
    query = commands.add_parser("query")
    query.add_argument("question")
    path = commands.add_parser("path")
    path.add_argument("source")
    path.add_argument("target")
    args = parser.parse_args()
    require_platform()
    base = local_base()
    if args.command == "install":
        install(base)
    elif args.command == "build":
        build(base)
    else:
        cwd = latest(base)
        if args.command == "html":
            html_export(base, cwd, args.full)
        elif args.command == "query":
            offline(base, cwd, "query", args.question)
        elif args.command == "path":
            offline(base, cwd, "path", args.source, args.target)
        else:
            print(cwd / "graphify-out" / "graph.json")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print("Graphify dev:", error, file=sys.stderr)
        raise SystemExit(1)
