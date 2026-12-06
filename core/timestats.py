"""One timestamp-statistics service. Every figure names its scope. Stored timestamps are never changed."""
ASSUMPTION = ("Events counted as 'without timezone' come from logs that state no timezone. NetCause stores them as UTC and flags "
              "them. UTC is an assumption, so their order against other sources is uncertain.")


def timestamp_stats(conn, inv, start=None, end=None, event_ids=None, label=None):
    by, total, with_tz, lines = {}, 0, 0, None
    if event_ids is not None:
        ids = list(event_ids)
        for i in range(0, len(ids), 400):
            chunk = ids[i:i + 400]
            for r in conn.execute("SELECT source_type AS s, COUNT(*) AS n, COALESCE(SUM(tz_assumed = 0), 0) AS ok FROM events "
                                  "WHERE investigation_id = ? AND id IN (%s) GROUP BY s" % ",".join("?" * len(chunk)), [inv] + chunk):
                d = by.setdefault(r["s"], {"events": 0, "with_timezone": 0})
                d["events"] += r["n"]
                d["with_timezone"] += r["ok"]
        default = f"{len(ids)} selected events"
    else:
        sql, p = "SELECT source_type AS s, COUNT(*) AS n, COALESCE(SUM(tz_assumed = 0), 0) AS ok FROM events WHERE investigation_id = ?", [inv]
        if start:
            sql, p = sql + " AND timestamp >= ?", p + [start]
        if end:
            sql, p = sql + " AND timestamp <= ?", p + [end]
        for r in conn.execute(sql + " GROUP BY s", p):
            by[r["s"]] = {"events": r["n"], "with_timezone": r["ok"]}
        default = "all stored events" if not (start or end) else "events in the selected window"
        lines = conn.execute("SELECT COALESCE(SUM(lines_unrecognized), 0) FROM evidence_files WHERE investigation_id = ?", (inv,)).fetchone()[0]
    for d in by.values():
        total += d["events"]
        with_tz += d["with_timezone"]
        d["without_timezone"] = d["events"] - d["with_timezone"]
    return {"scope": label or default, "total": total, "with_timezone": with_tz, "without_timezone": total - with_tz,
            "normalized": total, "invalid_or_unparseable": 0, "lines_not_parsed": lines, "by_source": by,
            "assumption": ASSUMPTION,
            "note": "A line whose timestamp cannot be parsed is rejected at import, so no stored event has an invalid timestamp. "
                    "Rejected lines are counted in 'lines not parsed'. The importer does not record which of them had a bad timestamp "
                    "and which were skipped on purpose (noise, unsupported record types)."}