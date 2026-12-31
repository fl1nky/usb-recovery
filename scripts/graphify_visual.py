"""Build and validate a self-contained overview from the local Graphify graph."""
from __future__ import annotations

import base64
from collections import Counter, defaultdict
import hashlib
from html.parser import HTMLParser
import json
import math
from pathlib import Path
import re

TEMPLATE = Path(__file__).with_name("graphify-map-template.html")
GROUPS = [
    ("pipeline", "Конвейер", "#78A9FF"),
    ("engine", "Движки восстановления", "#57D4CB"),
    ("native", "Rust / C · ядро", "#F8B86D"),
    ("sources", "Диски и хранилища", "#8EC5FF"),
    ("ui", "Интерфейс и просмотр", "#B6A2FA"),
    ("infra", "Инфраструктура", "#90DEA4"),
    ("python", "Python · медиа", "#EFA5CE"),
    ("forensic", "Форензика", "#E5CE83"),
    ("other", "Общие / внешние", "#A2B0C7"),
]


def module(path):
    path = (path or "").replace("\\", "/").lower()
    for prefix, group in [
        ("src/recovery.native/", "native"),
        ("src/recovery/recovery/engines/", "engine"),
        ("src/recovery/recovery/", "pipeline"),
        ("src/recovery/sources/", "sources"),
        ("src/recovery/storage/", "sources"),
        ("src/recovery/ui/", "ui"),
        ("src/recovery/media/", "ui"),
        ("src/recovery/infrastructure/", "infra"),
        ("helpers/recovery_engine/", "python"),
        ("src/recovery/forensics/", "forensic"),
    ]:
        if path.startswith(prefix):
            return group
    return "other"


def compact_graph(graph, revision):
    """Preserve each real graph edge; overview is an exact aggregation."""
    raw_nodes = graph["nodes"]
    raw_edges = graph.get("links", graph.get("edges", []))
    ids = {n["id"]: i for i, n in enumerate(raw_nodes)}
    if len(ids) != len(raw_nodes):
        raise ValueError("Duplicate graph node id")
    degrees = Counter()
    cross = Counter()
    connections = defaultdict(Counter)
    edges = []
    members = defaultdict(list)
    nodes = []
    for i, n in enumerate(raw_nodes):
        c = str(n["community"])
        members[c].append(i)
        nodes.append([str(n.get("label") or n["id"]), str(n.get("source_file") or ""),
                      str(n.get("source_location") or ""), c, str(n.get("file_type") or "")])
    for e in raw_edges:
        u, v = ids[e["source"]], ids[e["target"]]
        a, b = nodes[u][3], nodes[v][3]
        certainty = str(e.get("confidence") or "UNKNOWN")
        edges.append([u, v, str(e.get("relation") or "related"), certainty])
        degrees[u] += 1
        degrees[v] += 1
        if a != b:
            pair = tuple(sorted((a, b)))
            cross[pair] += 1
            connections[a][b] += 1
            connections[b][a] += 1
    clusters = []
    by_group = defaultdict(list)
    for cid, items in members.items():
        local = [i for i in items if nodes[i][1]]
        counts = Counter(module(nodes[i][1]) for i in local or items)
        group = sorted(counts, key=lambda x: (-counts[x], x))[0]
        ranked = sorted(items, key=lambda i: (not bool(nodes[i][1]), -degrees[i], nodes[i][0].casefold(), i))
        label = nodes[ranked[0]][0]
        cluster = {"id": cid, "g": group, "label": label, "n": len(items), "members": ranked,
                   "adj": [[other, count] for other, count in sorted(connections[cid].items(), key=lambda x: (-x[1], x[0]))]}
        clusters.append(cluster)
        by_group[group].append(cluster)
    for node_index, n in enumerate(nodes):
        n.append(degrees[node_index])
    group_rows = []
    for index, (gid, title, color) in enumerate(GROUPS):
        group = sorted(by_group.get(gid, []), key=lambda x: (-x["n"], x["id"]))
        left, top = 14 + (index % 3) * 354, 16 + (index // 3) * 222
        cx, cy = left + 171, top + 121
        # A local deterministic packing, not a force-inferred connection or
        # ranking. Place larger circles first, avoiding overlapping hit areas.
        candidates = sorted(((dx, dy) for dx in range(-147, 148, 7) for dy in range(-70, 71, 7)),
                            key=lambda p: (p[0] * p[0] + 1.15 * p[1] * p[1], p[1], p[0]))
        placed = []
        for c in group:
            r = round(min(15, max(4.2, 3.8 + math.sqrt(c["n"]) * .69)), 2)
            for dx, dy in candidates:
                if abs(dx) + r > 163 or abs(dy) + r > 77:
                    continue
                if all((dx - x) ** 2 + (dy - y) ** 2 >= (r + radius + 3) ** 2
                       for x, y, radius in placed):
                    c["x"], c["y"], c["r"] = cx + dx, cy + dy, r
                    placed.append((dx, dy, r))
                    break
            else:
                raise ValueError("Community packing exceeded the local visual bound; use the full graph instead.")
        group_rows.append({"id": gid, "title": title, "color": color, "x": left, "y": top,
                           "n": len(group), "symbols": sum(c["n"] for c in group)})
    by_strength = [[a, b, count] for (a, b), count in sorted(cross.items(), key=lambda x: (-x[1], x[0]))]
    return {"revision": revision, "nodes": nodes, "edges": edges, "clusters": clusters,
            "cross": by_strength, "cross_edges": sum(cross.values()), "groups": group_rows,
            "confidence": dict(Counter(e[3] for e in edges))}


class OfflineDocument(HTMLParser):
    """Block executable external asset references in the generated file."""
    NETWORK_JS = re.compile(r"\b(?:fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon|importScripts)\s*\(|\bwindow\.open\s*\(|\bimport\s*\(", re.I)
    NETWORK_CSS = re.compile(r"@import\b|url\s*\(", re.I)

    def __init__(self):
        super().__init__(convert_charrefs=False)
        self.scripts = []
        self.css = []
        self.active = None
        self.buffer = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag in {"iframe", "frame", "object", "embed", "base", "form", "link"}:
            raise ValueError(f"Forbidden HTML element: {tag}")
        if tag == "meta" and attrs.get("http-equiv", "").lower() == "refresh":
            raise ValueError("Redirecting meta element")
        for key, value in attrs.items():
            if key.startswith("on"):
                raise ValueError(f"Inline event handler: {key}")
            if key in {"src", "srcset", "action", "formaction", "poster", "ping", "xlink:href"}:
                raise ValueError(f"Forbidden asset attribute: {key}")
            if key == "href" and not (tag == "a" and value in {"USB-Recovery-Roadmap.html", "#"}):
                raise ValueError("Only the optional local roadmap link is permitted")
        if tag in {"script", "style"}:
            self.active = ("data" if tag == "script" and attrs.get("type") in {"application/json", "application/octet-stream"} else tag)
            self.buffer = []

    def handle_data(self, data):
        if self.active:
            self.buffer.append(data)

    def handle_endtag(self, tag):
        if tag in {"script", "style"} and self.active:
            payload = "".join(self.buffer)
            if self.active == "script":
                if self.NETWORK_JS.search(payload):
                    raise ValueError("Potential network/navigation code in inline script")
                self.scripts.append(payload)
            elif self.active == "style":
                if self.NETWORK_CSS.search(payload):
                    raise ValueError("CSS references an external resource")
                self.css.append(payload)
            self.active = None


def restrict_html(html):
    parser = OfflineDocument()
    parser.feed(html)
    parser.close()
    if not parser.scripts:
        raise ValueError("No inline renderer script found.")
    hashes = " ".join("'sha256-" + base64.b64encode(hashlib.sha256(js.encode("utf-8")).digest()).decode() + "'"
                      for js in parser.scripts)
    policy = ("default-src 'none'; connect-src 'none'; base-uri 'none'; form-action 'none'; "
              "object-src 'none'; frame-src 'none'; img-src data:; style-src 'unsafe-inline'; "
              f"script-src {hashes}")
    meta = '<meta http-equiv="Content-Security-Policy" content="' + policy + '">'
    if "<head>" not in html:
        raise ValueError("Cannot place CSP before document scripts.")
    return html.replace("<head>", "<head>\n" + meta, 1)


def render_map(graph, revision):
    payload = json.dumps(compact_graph(graph, revision), ensure_ascii=False, separators=(",", ":"))
    payload = payload.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
    return restrict_html(TEMPLATE.read_text(encoding="utf-8").replace("@@GRAPH_DATA@@", payload))


def restrict_upstream(html):
    if 'data-graphify-renderer="canvas-large"' not in html:
        raise ValueError("Upstream renderer is not the self-contained large Canvas variant.")
    return restrict_html(html)
