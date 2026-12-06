"""Per-source evidence coverage. Each source is measured on its own events. No common expected period is assumed:
leading and trailing gaps exist only against a selected window or a documented collection period."""
from datetime import datetime, timezone

from core.evidence_views import _gaps

UTC = timezone.utc


def _dt(s):
    d = datetime.fromisoformat(s)
    return d if d.tzinfo else d.replace(tzinfo=UTC)


def _mins(a, b):
    return int((_dt(b) - _dt(a)).total_seconds() // 60)


def fmt(s):
    return s[:16].replace("T", " ") + " UTC" if s else "unknown"


def source_coverage(conn, inv, start=None, end=None, gap_minutes=30, collection_periods=None):
    sc, sp = "", []
    if start:
        sc, sp = sc + " AND timestamp >= ?", sp + [start]
    if end:
        sc, sp = sc + " AND timestamp <= ?", sp + [end]
    spans = {r["s"]: (r["n"], r["a"], r["b"]) for r in conn.execute(
        "SELECT source_type AS s, COUNT(*) AS n, MIN(timestamp) AS a, MAX(timestamp) AS b FROM events "
        "WHERE investigation_id = ?" + sc + " GROUP BY source_type ORDER BY n DESC", [inv] + sp)}
    files = {r["s"]: r["f"] for r in conn.execute(
        "SELECT source_type AS s, COUNT(*) AS f FROM evidence_files WHERE investigation_id = ? GROUP BY source_type", (inv,))}
    periods = collection_periods or {}
    rows = []
    for s in list(spans) + [x for x in files if x not in spans]:
        n, a, b = spans.get(s, (0, None, None))
        basis, ws, we = None, None, None
        if s in periods:
            (ws, we), basis = periods[s], "documented collection period"
        elif start or end:
            ws, we, basis = start, end, "selected window"
        row = {"source": s, "files": files.get(s, 0), "events": n, "first": a, "last": b, "window_start": ws,
               "window_end": we, "basis": basis, "leading_gap_min": None, "trailing_gap_min": None,
               "internal_gap_count": 0, "longest_internal_gap_min": 0, "internal_gaps": []}
        if n == 0:
            row["status"] = "No events in the selected window" if (start or end) else "No events"
        else:
            g = _gaps(conn, inv, s, start, end, gap_minutes)
            row["internal_gap_count"], row["internal_gaps"] = g["total"], g["top"]
            row["longest_internal_gap_min"] = g["top"][0]["minutes"] if g["top"] else 0
            if basis is None:
                row["status"] = "Expected collection period unknown"
            else:
                row["leading_gap_min"] = max(_mins(ws, a), 0) if ws else None
                row["trailing_gap_min"] = max(_mins(b, we), 0) if we else None
                flags = []
                if (row["leading_gap_min"] or 0) >= gap_minutes:
                    flags.append("Leading gap")
                if (row["trailing_gap_min"] or 0) >= gap_minutes:
                    flags.append("Trailing gap")
                row["status"] = " and ".join(flags) if flags else f"Covers the {basis}"
                if ws is None or we is None:
                    row["status"] += " (one boundary unknown)"
        rows.append(row)
    live = sorted((r for r in rows if r["events"]), key=lambda r: _dt(r["first"]))
    clusters = []
    for r in live:
        if clusters and _dt(r["first"]) <= _dt(clusters[-1]["to"]):
            c = clusters[-1]
            c["sources"].append(r["source"])
            if _dt(r["last"]) > _dt(c["to"]):
                c["to"] = r["last"]
        else:
            clusters.append({"from": r["first"], "to": r["last"], "sources": [r["source"]]})
    expl = ["Coverage is measured per source from that source's own first and last stored event.",
            "No single expected collection period is assumed for all sources. Leading and trailing gaps are reported only "
            "against a selected window or a documented collection period. Otherwise the expected period is shown as unknown.",
            "Internal gaps are periods longer than %d minutes with no events between two events of the same source." % gap_minutes]
    if len(clusters) > 1:
        expl.append(f"The sources form {len(clusters)} separate observation periods "
                    + "; ".join(f"{fmt(c['from'])} to {fmt(c['to'])} ({', '.join(c['sources'])})" for c in clusters)
                    + ". Sources in different periods are independent. The time between periods is not treated as missing evidence.")
    return {"window": {"start": start, "end": end, "selected": bool(start or end)}, "sources": rows,
            "clusters": clusters, "explanation": expl, "gap_minutes": gap_minutes}