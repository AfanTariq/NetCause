"""Partial-order reconstruction.

Edges ("A precedes B") come from three kinds of evidence only:
  file_order             consecutive records in one file, used only when the file's line order is judged reliable
  timestamps             A is earlier than B by more than the clock tolerance
  file_order+timestamps  an ordering-only event X, bounded by timestamped neighbours in its file, compared with others
Pairs with no path between them are 'unknown'. Contradictory evidence forms cycles and is reported as a conflict.
No exact timestamp is ever created for an event that has none.
"""
import html
from bisect import bisect_left, bisect_right
from collections import defaultdict

COLORS = {"apache": "#2563eb", "auth": "#059669", "dns": "#d97706", "vpn": "#7c3aed",
          "suricata": "#475569", "firewall": "#0891b2"}
BASIS_LABEL = {"file_order": "file line order", "timestamps": "timestamps",
               "file_order+timestamps": "file order and timestamps"}
MAX_SCAN = 50


def _scc(n, adj):
    index, low, on = [None] * n, [0] * n, [False] * n
    stack, comps, counter = [], [], 0
    for s in range(n):
        if index[s] is not None:
            continue
        work = [(s, 0)]
        while work:
            v, pi = work.pop()
            if pi == 0:
                index[v] = low[v] = counter
                counter += 1
                stack.append(v)
                on[v] = True
            recursed = False
            nbrs = adj[v]
            for i in range(pi, len(nbrs)):
                w = nbrs[i]
                if index[w] is None:
                    work.append((v, i + 1))
                    work.append((w, 0))
                    recursed = True
                    break
                if on[w]:
                    low[v] = min(low[v], index[w])
            if recursed:
                continue
            if low[v] == index[v]:
                comp = []
                while True:
                    w = stack.pop()
                    on[w] = False
                    comp.append(w)
                    if w == v:
                        break
                comps.append(comp)
            if work:
                parent = work[-1][0]
                low[parent] = min(low[parent], low[v])
    return comps


def build(events, tol=5.0, file_reliable=None, shifts=None, max_events=400, with_relation=False):
    """events: dicts with id, source_type, host, file, line, ts (epoch seconds or None), tz_assumed, untrusted,
    and optionally label. file_reliable: {file_id: bool}, True when missing. shifts: {(source, host): seconds}
    applied as estimated clock correction (offsets are subtracted)."""
    notes = []
    evs = list(events)
    if len(evs) > max_events:
        notes.append(f"Only the first {max_events} of {len(evs)} events were analysed.")
        evs = evs[:max_events]
    file_reliable = file_reliable or {}
    shifts = shifts or {}
    nodes = []
    for e in evs:
        ts = e.get("ts")
        known = ts is not None and not e.get("untrusted")
        shift = shifts.get((e["source_type"], e.get("host")), 0.0)
        nodes.append({"id": e["id"], "source": e["source_type"], "host": e.get("host"),
                      "group": (e["source_type"], e.get("host")), "file": e.get("file"),
                      "line": e.get("line") or 0, "t": (ts - shift) if known else None, "known": known,
                      "shifted": bool(shift) and known, "tz_assumed": bool(e.get("tz_assumed")),
                      "ordering_only": not known, "lo": None, "hi": None, "label": e.get("label") or ""})
    n = len(nodes)
    index = {nd["id"]: i for i, nd in enumerate(nodes)}
    edges = {}

    def rel_of(a, b):
        if a["shifted"] or b["shifted"]:
            return "estimated-clock"
        return "assumption-dependent" if (a["tz_assumed"] or b["tz_assumed"]) else "established"

    def add(a, b, basis, reliability, gap=None):
        if a["id"] != b["id"]:
            edges.setdefault((a["id"], b["id"], basis), {"from": a["id"], "to": b["id"], "basis": basis,
                                                         "reliability": reliability, "gap": gap, "conflict": False})

    by_file = defaultdict(list)
    for nd in nodes:
        by_file[nd["file"]].append(nd)
    for f, lst in by_file.items():
        lst.sort(key=lambda x: x["line"])
        if not file_reliable.get(f, True):
            notes.append(f"File {f}: line order was not used as ordering evidence, because the integrity analysis "
                         "found frequent timestamp regressions in it.")
            continue
        groups = []
        for x in lst:
            if groups and groups[-1][0]["line"] == x["line"]:
                groups[-1].append(x)
            else:
                groups.append([x])
        for g1, g2 in zip(groups, groups[1:]):
            for a in g1:
                for b in g2:
                    add(a, b, "file_order", "established")
        known_lst = [x for x in lst if x["known"]]
        for a, b in zip(known_lst, known_lst[1:]):
            if b["t"] < a["t"] - tol:
                add(b, a, "timestamps", rel_of(a, b), a["t"] - b["t"])
        lo = None
        for x in lst:
            if x["known"]:
                lo = x["t"]
            else:
                x["lo"] = lo
        hi = None
        for x in reversed(lst):
            if x["known"]:
                hi = x["t"]
            else:
                x["hi"] = hi

    glist = defaultdict(list)
    for nd in nodes:
        if nd["known"]:
            glist[nd["group"]].append(nd)
    gtimes = {}
    for g, lst in glist.items():
        lst.sort(key=lambda x: (x["t"], x["id"]))
        gtimes[g] = [x["t"] for x in lst]

    def same_chain(a, b):
        return a["file"] == b["file"] and file_reliable.get(a["file"], True)

    for a in nodes:
        if not a["known"]:
            continue
        for g, lst in glist.items():
            i, steps = bisect_right(gtimes[g], a["t"] + tol), 0
            while i < len(lst) and steps < MAX_SCAN:
                b = lst[i]
                if b["id"] != a["id"] and not same_chain(a, b):
                    add(a, b, "timestamps", rel_of(a, b), b["t"] - a["t"])
                    break
                i += 1
                steps += 1

    for x in nodes:
        if x["known"] or (x["lo"] is None and x["hi"] is None):
            continue
        for g, lst in glist.items():
            if x["hi"] is not None:
                i, steps = bisect_right(gtimes[g], x["hi"] + tol), 0
                while i < len(lst) and steps < MAX_SCAN:
                    if not same_chain(x, lst[i]):
                        add(x, lst[i], "file_order+timestamps", "derived", lst[i]["t"] - x["hi"])
                        break
                    i += 1
                    steps += 1
            if x["lo"] is not None:
                i, steps = bisect_left(gtimes[g], x["lo"] - tol) - 1, 0
                while i >= 0 and steps < MAX_SCAN:
                    if not same_chain(x, lst[i]):
                        add(lst[i], x, "file_order+timestamps", "derived", x["lo"] - lst[i]["t"])
                        break
                    i -= 1
                    steps += 1

    adj = [[] for _ in range(n)]
    for (a_id, b_id, _), _ in edges.items():
        adj[index[a_id]].append(index[b_id])
    comps = _scc(n, adj)
    comp_of = [0] * n
    for ci, comp in enumerate(comps):
        for v in comp:
            comp_of[v] = ci
    nc = len(comps)
    sizes = [len(c) for c in comps]
    cadj = [set() for _ in range(nc)]
    for v in range(n):
        for w in adj[v]:
            if comp_of[v] != comp_of[w]:
                cadj[comp_of[v]].add(comp_of[w])
    indeg = [0] * nc
    for c in range(nc):
        for d in cadj[c]:
            indeg[d] += 1
    order, level = [], [0] * nc
    queue = [c for c in range(nc) if indeg[c] == 0]
    while queue:
        c = queue.pop()
        order.append(c)
        for d in cadj[c]:
            level[d] = max(level[d], level[c] + 1)
            indeg[d] -= 1
            if indeg[d] == 0:
                queue.append(d)
    reach = [0] * nc
    for c in reversed(order):
        r = 1 << c
        for d in cadj[c]:
            r |= reach[d]
        reach[c] = r

    ordered, before = 0, set()
    for c in range(nc):
        r = reach[c] & ~(1 << c)
        while r:
            low = r & -r
            d = low.bit_length() - 1
            ordered += sizes[c] * sizes[d]
            if with_relation:
                for v in comps[c]:
                    for w in comps[d]:
                        before.add((nodes[v]["id"], nodes[w]["id"]))
            r ^= low
    conflict_pairs = sum(s * (s - 1) // 2 for s in sizes)

    unknown, unknown_count = [], 0
    for i in range(n):
        ci = comp_of[i]
        for j in range(i + 1, n):
            cj = comp_of[j]
            if ci == cj or (reach[ci] >> cj) & 1 or (reach[cj] >> ci) & 1:
                continue
            unknown_count += 1
            a, b = nodes[i], nodes[j]
            dist = abs(a["t"] - b["t"]) if a["known"] and b["known"] else float("inf")
            unknown.append((dist, i, j))
    unknown.sort()
    samples = []
    for dist, i, j in unknown[:30]:
        a, b = nodes[i], nodes[j]
        if a["known"] and b["known"]:
            why = (f"Timestamps are {dist:.1f} s apart, within the {tol:g} s clock tolerance." if dist <= tol
                   else "No ordering evidence connects them.")
        else:
            why = "At least one event has no usable timestamp, and file order does not connect them."
        samples.append({"a": a["id"], "b": b["id"], "reason": why})

    conflicts = []
    for ci, comp in enumerate(comps):
        if len(comp) < 2:
            continue
        ids = sorted(nodes[v]["id"] for v in comp)
        idset = set(ids)
        inside = [e for e in edges.values() if e["from"] in idset and e["to"] in idset]
        for e in inside:
            e["conflict"] = True
        parts = [f"#{e['from']} before #{e['to']} ({BASIS_LABEL[e['basis']]}"
                 + (f", {e['gap']:.1f} s" if e["gap"] is not None else "") + ")" for e in inside[:6]]
        conflicts.append({"events": ids, "explanation": "The ordering evidence contradicts itself: " + "; ".join(parts)
                          + ". One of the bases is wrong for these events, for example a clock error or a file that "
                          "is not in true order."})

    lvl = {nodes[v]["id"]: level[comp_of[v]] for v in range(n)}
    return {"nodes": nodes, "edges": list(edges.values()), "conflicts": conflicts, "unknown_pairs": samples,
            "levels": lvl, "notes": notes, "before": before if with_relation else None,
            "stats": {"events": n, "edges": len(edges), "ordered_pairs": ordered, "unknown_pairs": unknown_count,
                      "conflict_pairs": conflict_pairs, "ordering_only": sum(1 for x in nodes if x["ordering_only"]),
                      "conflicting_events": sum(len(c["events"]) for c in conflicts)}}


def render_svg(po, href=None, max_nodes=120):
    nodes = po["nodes"][:max_nodes]
    if not nodes:
        return ""
    shown = {nd["id"] for nd in nodes}
    conflict_ids = {i for c in po["conflicts"] for i in c["events"]}
    lanes = sorted({(nd["source"], nd["host"] or "") for nd in nodes})
    stack, rows, pos = defaultdict(int), defaultdict(int), {}
    ordered = sorted(nodes, key=lambda x: (po["levels"].get(x["id"], 0), x["t"] if x["t"] is not None else 1e18, x["id"]))
    for nd in ordered:
        lane, lv = (nd["source"], nd["host"] or ""), po["levels"].get(nd["id"], 0)
        s = stack[(lane, lv)]
        stack[(lane, lv)] += 1
        rows[lane] = max(rows[lane], s + 1)
        pos[nd["id"]] = (lane, lv, s)
    y0, cur = {}, 8
    for lane in lanes:
        y0[lane] = cur
        cur += rows[lane] * 24 + 16
    maxlv = max(lv for _, lv, _ in pos.values())
    width, height = 170 + (maxlv + 1) * 46 + 20, cur + 6
    xy = {i: (170 + lv * 46, y0[lane] + 16 + s * 24) for i, (lane, lv, s) in pos.items()}
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" role="img" '
           f'aria-label="Partial order of events" style="font:11px Segoe UI,sans-serif;background:#fff">',
           '<defs><marker id="ar" markerWidth="7" markerHeight="7" refX="9" refY="3.5" orient="auto" '
           'markerUnits="userSpaceOnUse"><path d="M0,0 L8,3.5 L0,7 z" fill="#64748b"/></marker></defs>']
    for lane in lanes:
        h = rows[lane] * 24 + 12
        out.append(f'<rect x="0" y="{y0[lane]}" width="{width}" height="{h}" fill="#f8fafc" stroke="#e2e8f0"/>')
        out.append(f'<text x="6" y="{y0[lane] + 14}" fill="#334155" font-weight="600">{html.escape(lane[0])}</text>')
        if lane[1]:
            out.append(f'<text x="6" y="{y0[lane] + 27}" fill="#64748b">{html.escape(lane[1])}</text>')
    style = {"file_order": ("#94a3b8", ""), "timestamps": ("#2563eb", ""), "file_order+timestamps": ("#7c3aed", "4 3")}
    for e in po["edges"]:
        if e["from"] not in shown or e["to"] not in shown:
            continue
        (x1, y1), (x2, y2) = xy[e["from"]], xy[e["to"]]
        color, dash = ("#dc2626", "") if e["conflict"] else style[e["basis"]]
        d = f' stroke-dasharray="{dash}"' if dash else ""
        out.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" stroke-width="1.2"{d} '
                   f'marker-end="url(#ar)" opacity=".8"/>')
    for nd in nodes:
        x, y = xy[nd["id"]]
        color = COLORS.get(nd["source"], "#64748b")
        fill = "#fff" if nd["ordering_only"] else color
        stroke, sw = ("#dc2626", 3) if nd["id"] in conflict_ids else (color, 1.5)
        dash = ' stroke-dasharray="3 2"' if nd["ordering_only"] else ""
        bounds = ""
        if nd["ordering_only"]:
            bounds = " (ordering only, bounded by file neighbours)" if (nd["lo"] is not None or nd["hi"] is not None) \
                else " (ordering only, no bounds)"
        tip = html.escape(f"#{nd['id']} {nd['source']} {nd['label']}{bounds}")
        circle = (f'<circle cx="{x}" cy="{y}" r="6.5" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{dash}>'
                  f'<title>{tip}</title></circle>')
        out.append(f'<a href="{html.escape(href(nd["id"]))}">{circle}</a>' if href else circle)
    out.append("</svg>")
    return "".join(out)