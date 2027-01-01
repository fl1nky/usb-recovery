#!/usr/bin/env python3
"""Validate tracked roadmap data or synchronize it into the known local HTML; no network."""
from __future__ import annotations

import argparse
from datetime import date
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "docs" / "development" / "roadmap-progress-ru.json"
START = '<script id="roadmap-data" type="application/json">'
PATTERN = re.compile(re.escape(START) + r"\n(.*?)\n</script>", re.S)
ID = re.compile(r"[A-Z][A-Z0-9]{0,8}[1-9][0-9]*")
MAX_JSON = 1024 * 1024
MAX_HTML = 8 * 1024 * 1024


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def regular(path: Path, limit):
    details = path.lstat()
    require(stat.S_ISREG(details.st_mode) and not path.is_symlink() and
            not (getattr(details, "st_file_attributes", 0) & 0x400),
            "Only a regular, non-reparse file is accepted")
    require(0 < details.st_size <= limit, "Unexpected file size")
    return path.read_bytes()


def unique_object(pairs):
    out = {}
    for key, value in pairs:
        require(key not in out, "Duplicate JSON key")
        out[key] = value
    return out


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique_object,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError("Non-finite JSON number")))


def nonempty(value):
    return isinstance(value, str) and 0 < len(value.strip()) <= 12000


def valid_date(value):
    try:
        return isinstance(value, str) and date.fromisoformat(value).isoformat() == value
    except ValueError:
        return False


def hours(value):
    return isinstance(value, list) and len(value) == 2 and all(type(n) is int for n in value) and 0 <= value[0] <= value[1] <= 100000


def validate(data):
    require(isinstance(data, dict) and type(data.get("schema")) is int and data["schema"] == 1, "Unknown schema")
    require(data.get("weights") == {"done": 1, "partial": .5, "todo": 0}, "Rubric weights changed")
    require(valid_date(data.get("updated")) and isinstance(data.get("revision"), str) and
            re.fullmatch(r"[a-f0-9]{40}", data["revision"]), "Invalid update date/revision")
    # Keep the committed data suitable for a public repository.
    serialized = json.dumps(data, ensure_ascii=False)
    require(not re.search(r"[A-Za-z]:[\\/]|\\\\|file://|/Users/|/home/", serialized, flags=re.I),
            "Private/local absolute path in progress data")
    require(all(nonempty(data.get(k)) for k in ("scope", "actualHours", "baseline")), "Missing scope")
    pillars = data.get("pillars")
    require(isinstance(pillars, list) and len(pillars) == 6 and
            [p.get("id") for p in pillars] == ["s1", "s2", "s3", "s4", "s5", "s6"],
            "Six stable pillars are required")
    by_id = {}
    for pillar in pillars:
        require(nonempty(pillar.get("title")) and isinstance(pillar.get("gates"), list) and
                0 < len(pillar["gates"]) <= 100, "Invalid pillar")
        for gate in pillar["gates"]:
            ident = gate.get("id")
            require(isinstance(ident, str) and ID.fullmatch(ident) and ident not in by_id, "Invalid or duplicate gate ID")
            status = gate.get("status")
            require(status in ("done", "partial", "todo") and nonempty(gate.get("title")) and
                    nonempty(gate.get("evidence")) and hours(gate.get("hours")), "Invalid gate")
            checked = gate.get("verified")
            require(checked is None or valid_date(checked) and checked <= data["updated"], "Invalid verification date")
            if status == "done":
                require(checked is not None and gate["hours"] == [0, 0],
                        "A closed gate needs dated evidence and zero remaining hours")
            if "subtasks" in gate:
                require(isinstance(gate["subtasks"], list) and all(nonempty(x) for x in gate["subtasks"]), "Invalid subtasks")
            if "scenario" in gate:
                scenario = gate["scenario"]
                require(isinstance(scenario, dict) and all(hours(scenario.get(k)) for k in ("favorable", "difficult")) and
                        min(scenario["favorable"][0], scenario["difficult"][0]) >= gate["hours"][0] and
                        max(scenario["favorable"][1], scenario["difficult"][1]) <= gate["hours"][1],
                        "Scenario hours exceed published gate range")
            by_id[ident] = (pillar["id"], gate)
    history = data.get("history")
    require(isinstance(history, list) and 0 < len(history) <= 500, "Invalid proof history")
    seen = set()
    for entry in history:
        values = entry.get("ids")
        require(isinstance(values, list) and len(values) == len(set(values)) and all(x in by_id for x in values),
                "Unknown or duplicate historical gate")
        current = set(values)
        require(seen <= current, "Cumulative proof history cannot remove gates")
        require(valid_date(entry.get("date")) and entry["date"] <= data["updated"] and
                all(nonempty(entry.get(k)) for k in ("label", "revision", "note")), "Invalid historical record")
        seen = current
    require(all(gate["status"] != "done" or ident in seen for ident, (_, gate) in by_id.items()),
            "Current confirmation missing in cumulative history")
    changes = data.get("changes")
    require(isinstance(changes, list) and 0 < len(changes) <= 500, "Invalid changelog")
    waves = set()
    for entry in changes:
        require(all(nonempty(entry.get(k)) for k in ("wave", "date", "revision", "title", "detail")) and entry["wave"] not in waves,
                "Invalid or duplicate change entry")
        waves.add(entry["wave"])
    return by_id, seen


def validate_transition(old, new):
    old_ids, old_seen = validate(old)
    new_ids, new_seen = validate(new)
    require(old["updated"] <= new["updated"] and old["baseline"] == new["baseline"],
            "Date or baseline regressed")
    require(set(old_ids) <= set(new_ids) and all(old_ids[k][0] == new_ids[k][0] for k in old_ids),
            "Existing gate removed or moved; use a new gate for new scope")
    require(new["history"][:len(old["history"])] == old["history"] and
            new["changes"][:len(old["changes"])] == old["changes"],
            "Existing proof history/changelog changed; append a correction instead")
    require(all(new_ids[k][1]["status"] == "done" for k in new_seen - old_seen),
            "A new cumulative proof gate must be currently confirmed")


def target_path():
    # Normal clone and the controlled, nested development checkout both have
    # one prescribed generated destination. Never accept arbitrary CLI paths.
    base = ROOT.parent if ROOT.parent.name == ".build" and ROOT.name.startswith("dot-perf-") else ROOT / ".build"
    require(base.exists() and base.is_dir() and base.resolve() == base and
            not (getattr(base.lstat(), "st_file_attributes", 0) & 0x400),
            "Generated .build directory missing or redirected")
    dest = base / "USB-Recovery-Roadmap.html"
    require(dest.resolve() == dest and dest.is_file(), "Generate/open the existing roadmap first")
    return dest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--validate", action="store_true", help="validate only the tracked JSON; no local HTML or prior snapshot needed; no writes")
    modes.add_argument("--summary", action="store_true", help="validate the tracked JSON and print all gate IDs, states and remaining hours (UTF-8); no writes")
    modes.add_argument("--check", action="store_true", help="compare tracked JSON with the existing local HTML and check their transition; no writes")
    args = parser.parse_args()
    require(DATA.resolve() == DATA, "Progress JSON is redirected")
    source = regular(DATA, MAX_JSON)
    data = decode(source.decode("utf-8"))
    by_id, _ = validate(data)
    if args.validate or args.summary:
        gates = [gate for _, gate in by_id.values()]
        counts = {status: sum(gate["status"] == status for gate in gates) for status in ("done", "partial", "todo")}
        low, high = (sum(gate["hours"][i] for gate in gates) for i in (0, 1))
        if args.summary:
            # Use a stable encoding for redirection as well as native Windows terminals.
            sys.stdout.reconfigure(encoding="utf-8")
        print(f"PASS: tracked JSON only; {len(gates)} gates: {counts['done']} done, {counts['partial']} partial, "
              f"{counts['todo']} todo; remaining estimate {low}-{high} person-hours. "
              "No previous revision, HTML or evidence artifacts compared.")
        if args.summary:
            print(f"{data['updated']} | {data['revision']}")
            for pillar in data["pillars"]:
                print(f"\n{pillar['id']} | {pillar['title']}")
                for gate in pillar["gates"]:
                    low, high = gate["hours"]
                    print(f"  {gate['id']} | {gate['status']} | {low}-{high} ч | {gate['title']}")
        return
    target = target_path()
    original = regular(target, MAX_HTML)
    text = original.decode("utf-8")
    m = PATTERN.search(text)
    require(text.count(START) == 1 and m is not None and "USB Recovery — дорожная карта" in text and
            'id="gate-grid"' in text and 'id="history-bars"' in text,
            "Target is not the recognized generated roadmap")
    old = decode(m.group(1))
    validate_transition(old, data)
    if old == data:
        print("PASS: structured progress and embedded roadmap match exactly")
        return
    require(not args.check, "Structured progress changed; run update-roadmap-data.py to sync")
    safe_json = json.dumps(data, ensure_ascii=False, indent=2)
    # A legitimate future evidence string may include an HTML tag; never let
    # embedded JSON escape its inert script element.
    safe_json = safe_json.replace("<", r"\u003c").replace(">", r"\u003e").replace("&", r"\u0026")
    updated = (text[:m.start(1)] + safe_json + text[m.end(1):]).encode("utf-8")
    require(len(updated) <= MAX_HTML, "Updated roadmap exceeds size limit")
    fd, scratch = tempfile.mkstemp(prefix=".usb-roadmap-sync-", suffix=".tmp", dir=target.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(updated)
            stream.flush()
            os.fsync(stream.fileno())
        # Preserve any parallel user edit and reject a replaced/reparse target.
        require(hashlib.sha256(regular(target, MAX_HTML)).digest() == hashlib.sha256(original).digest(),
                "Roadmap changed during sync; retry")
        require(target.resolve() == target, "Roadmap destination redirected")
        os.replace(scratch, target)
    finally:
        if os.path.exists(scratch):
            os.unlink(scratch)
    require(decode(PATTERN.search(regular(target, MAX_HTML).decode("utf-8")).group(1)) == data,
            "Post-write roadmap verification failed")
    print("PASS: synced only the inert JSON data block in generated roadmap")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise SystemExit("Roadmap update stopped: " + str(error))
