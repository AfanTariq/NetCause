"""Timeline queries: filtering, relationship links and event drill-down."""
import json

EVENT_COLS = ("id, timestamp, tz_assumed, source_type, event_type, source_ip, destination_ip, "
              "username, host, description, source_file, source_line")


def _where(investigation_id, ips=None, usernames=None, sources=None, event_types=None,
           start=None, end=None, text=None, linked_run=None):
    where, params = ["investigation_id = ?"], [investigation_id]

    def in_clause(col, values):
        where.append(f"{col} IN ({','.join('?' * len(values))})")
        params.extend(values)

    if ips:
        marks = ",".join("?" * len(ips))
        where.append(f"(source_ip IN ({marks}) OR destination_ip IN ({marks}))")
        params.extend(ips)
        params.extend(ips)
    if usernames:
        in_clause("username", usernames)
    if sources:
        in_clause("source_type", sources)
    if event_types:
        in_clause("event_type", event_types)
    if start:
        where.append("timestamp >= ?")
        params.append(start)
    if end:
        where.append("timestamp <= ?")
        params.append(end)
    if text:
        where.append("description LIKE ?")
        params.append(f"%{text}%")
    if linked_run:
        where.append("id IN (SELECT event_a_id FROM relationships WHERE run_id = ? "
                     "UNION SELECT event_b_id FROM relationships WHERE run_id = ?)")
        params.extend([linked_run, linked_run])
    return " AND ".join(where), params


def count_events(conn, investigation_id, **filters):
    where, params = _where(investigation_id, **filters)
    return conn.execute(f"SELECT COUNT(*) AS n FROM events WHERE {where}", params).fetchone()["n"]


def query_events(conn, investigation_id, limit=500, offset=0, **filters):
    where, params = _where(investigation_id, **filters)
    sql = f"SELECT {EVENT_COLS} FROM events WHERE {where} ORDER BY timestamp, id LIMIT ? OFFSET ?"
    return [dict(r) for r in conn.execute(sql, params + [limit, offset])]


def attach_links(conn, events, run_id):
    for ev in events:
        ev["links"] = []
    if not run_id or not events:
        return events
    by_id = {e["id"]: e for e in events}
    ids = list(by_id)
    seen = set()
    for i in range(0, len(ids), 400):
        chunk = ids[i:i + 400]
        marks = ",".join("?" * len(chunk))
        rows = conn.execute(
            "SELECT id, event_a_id, event_b_id, category, score, time_diff_seconds, reason "
            f"FROM relationships WHERE run_id = ? AND (event_a_id IN ({marks}) OR event_b_id IN ({marks}))",
            [run_id] + chunk + chunk).fetchall()
        for r in rows:
            if r["id"] in seen:
                continue
            seen.add(r["id"])
            for this_id, other_id, direction in ((r["event_a_id"], r["event_b_id"], "next"),
                                                 (r["event_b_id"], r["event_a_id"], "previous")):
                if this_id in by_id:
                    by_id[this_id]["links"].append({
                        "other_id": other_id, "direction": direction, "category": r["category"],
                        "score": r["score"], "time_diff_seconds": r["time_diff_seconds"],
                        "reason": r["reason"],
                    })
    return events


def build_timeline(conn, investigation_id, run_id=None, limit=500, offset=0, **filters):
    events = query_events(conn, investigation_id, limit=limit, offset=offset, **filters)
    return attach_links(conn, events, run_id)


def get_event(conn, event_id):
    row = conn.execute(
        "SELECT e.*, f.sha256 AS file_sha256, f.filename AS filename "
        "FROM events e JOIN evidence_files f ON f.id = e.evidence_file_id WHERE e.id = ?",
        (event_id,)).fetchone()
    if not row:
        return None
    ev = dict(row)
    ev["extra"] = json.loads(ev.pop("extra_json")) if ev.get("extra_json") else {}
    return ev


def get_event_links(conn, event_id, run_id):
    if not run_id:
        return []
    rows = conn.execute(
        "SELECT r.id, r.event_a_id, r.event_b_id, r.category, r.score, r.time_diff_seconds, r.reason, "
        "ea.timestamp AS a_ts, ea.source_type AS a_src, ea.description AS a_desc, "
        "eb.timestamp AS b_ts, eb.source_type AS b_src, eb.description AS b_desc "
        "FROM relationships r JOIN events ea ON ea.id = r.event_a_id JOIN events eb ON eb.id = r.event_b_id "
        "WHERE r.run_id = ? AND (r.event_a_id = ? OR r.event_b_id = ?) ORDER BY r.score DESC",
        (run_id, event_id, event_id)).fetchall()
    links = []
    for r in rows:
        if r["event_a_id"] == event_id:
            other = (r["event_b_id"], r["b_ts"], r["b_src"], r["b_desc"], "next")
        else:
            other = (r["event_a_id"], r["a_ts"], r["a_src"], r["a_desc"], "previous")
        links.append({"other_id": other[0], "timestamp": other[1], "source_type": other[2],
                      "description": other[3], "direction": other[4], "category": r["category"],
                      "score": r["score"], "time_diff_seconds": r["time_diff_seconds"],
                      "reason": r["reason"]})
    return links


def timezone_note(events):
    assumed = sum(1 for e in events if e.get("tz_assumed"))
    if not assumed:
        return None
    return (f"{assumed} of {len(events)} events come from logs without timezone information, so UTC was "
            "assumed. Ordering against other sources depends on that assumption and on clock accuracy.")