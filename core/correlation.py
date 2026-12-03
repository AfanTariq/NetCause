"""Explainable cross-source correlation of normalized events.

Each relationship records which fields matched, the time gap and a plain-language reason.
Scores rank relationships for investigation. They are NOT probabilities of causality.
"""
import json
from bisect import bisect_right
from collections import defaultdict
from datetime import datetime

# Initial design weights, not scientifically validated.
WEIGHTS = {"source_ip": 20, "username": 25, "vpn_tunnel_ip": 40}
IGNORE_IPS = {"", "127.0.0.1", "0.0.0.0", "::1"}
IGNORE_USERS = {"", "-", "root", "www-data", "daemon", "nobody", "undef"}

CATEGORY_LABELS = {
    "direct_identifier": "Direct identifier match",
    "multi_field": "Multi-field correlation",
    "single_field": "Single-field correlation",
}


def load_scope(conn, investigation_id, start=None, end=None, sources=None, ips=None):
    """Load only the columns correlation needs, ordered by time."""
    sql = ("SELECT id, timestamp, source_type, event_type, source_ip, username, extra_json "
           "FROM events WHERE investigation_id = ?")
    params = [investigation_id]
    if start:
        sql += " AND timestamp >= ?"
        params.append(start)
    if end:
        sql += " AND timestamp <= ?"
        params.append(end)
    if sources:
        sql += " AND source_type IN (%s)" % ",".join("?" * len(sources))
        params.extend(sources)
    if ips:
        marks = ",".join("?" * len(ips))
        sql += f" AND (source_ip IN ({marks}) OR extra_json LIKE '%vpn_ip%')"
        params.extend(ips)
    sql += " ORDER BY timestamp, id"
    events = []
    for r in conn.execute(sql, params):
        events.append({
            "id": r["id"],
            "ts": datetime.fromisoformat(r["timestamp"]).timestamp(),
            "source_type": r["source_type"],
            "event_type": r["event_type"],
            "source_ip": r["source_ip"],
            "username": r["username"],
            "extra_json": r["extra_json"],
        })
    return events


def score_pair(rec):
    matched = rec["matched"]
    dt = rec["b"]["ts"] - rec["a"]["ts"]
    score = sum(WEIGHTS[field] for field in matched)
    if dt <= 300:
        score += 10
    elif dt <= 1800:
        score += 5
    if "vpn_tunnel_ip" in matched:
        category = "direct_identifier"
    elif len(matched) >= 2:
        category = "multi_field"
    elif matched:
        category = "single_field"
    else:
        category = "temporal_association"
    return score, category, dt


def explain(matched, dt):
    if not matched:
        return (f"Linked by timing only: the second event followed the first by {dt:.0f} seconds. "
                "No shared IP, account or session identifier connects them, so they may be unrelated.")
    parts = []
    if "vpn_tunnel_ip" in matched:
        parts.append(f"the VPN log assigned tunnel address {matched['vpn_tunnel_ip']} before the second "
                     "event, which was recorded from that address")
    if "source_ip" in matched:
        parts.append(f"both records involve IP {matched['source_ip']}")
    if "username" in matched:
        parts.append(f"both records involve account '{matched['username']}'")
    return ("Linked because " + "; ".join(parts) + f". Time difference: {dt:.0f} seconds. "
            "This is a correlation. No record here proves that one event caused the other.")
def lane(ev):
    """Pcap events are split by event type so they can be linked to each other. Other sources stay as they are."""
    return f"pcap:{ev['event_type']}" if ev["source_type"] == "pcap" else ev["source_type"]
def correlate(events, window_seconds=300, per_type_cap=1, tunnel_window_seconds=3600, anchor_types=("vpn_connect",), anchor_window=60, anchor_cap=5):
    pairs = {}

    def add(a, b, field, value):
        rec = pairs.setdefault((a["id"], b["id"]), {"a": a, "b": b, "matched": {}})
        rec["matched"][field] = value

    def link_groups(groups, field):
        for value, members in groups.items():
            by_type = defaultdict(list)
            for ev in members:
                by_type[lane(ev)].append(ev)
            if len(by_type) < 2:
                continue
            keys = {t: [(e["ts"], e["id"]) for e in lst] for t, lst in by_type.items()}
            for ev in members:
                k = (ev["ts"], ev["id"])
                for t, lst in by_type.items():
                    if t == lane(ev):
                        continue
                    first = bisect_right(keys[t], k)
                    for cand in lst[first:first + per_type_cap]:
                        if cand["ts"] - ev["ts"] > window_seconds:
                            break
                        add(ev, cand, field, value)

    by_ip, by_user = defaultdict(list), defaultdict(list)
    assignments = defaultdict(list)  # tunnel IP -> VPN assignment events
    for ev in events:
        ip = ev["source_ip"]
        if ip and ip not in IGNORE_IPS:
            by_ip[ip].append(ev)
        user = (ev["username"] or "").lower()
        if user and user not in IGNORE_USERS:
            by_user[user].append(ev)
        if ev["event_type"] == "vpn_address_assigned" and ev["extra_json"]:
            try:
                vip = json.loads(ev["extra_json"]).get("vpn_ip")
            except ValueError:
                vip = None
            if vip:
                assignments[vip].append(ev)

    link_groups(by_ip, "source_ip")
    link_groups(by_user, "username")

    for vip, assigned in assignments.items():
        keys = [(e["ts"], e["id"]) for e in assigned]
        for ev in by_ip.get(vip, []):
            i = bisect_right(keys, (ev["ts"], ev["id"])) - 1
            if i < 0:
                continue
            a = assigned[i]
            if a["id"] != ev["id"] and ev["ts"] - a["ts"] <= tunnel_window_seconds:
                add(a, ev, "vpn_tunnel_ip", vip)
            # Timing-only links from anchor events (VPN logins) to the next events of each other source.
    for i, a in enumerate(events):
        if a["event_type"] not in anchor_types:
            continue
        taken = defaultdict(int)
        for b in events[i + 1:]:
            if b["ts"] - a["ts"] > anchor_window:
                break
            if b["source_type"] == a["source_type"] or taken[b["source_type"]] >= anchor_cap:
                continue
            taken[b["source_type"]] += 1
            pairs.setdefault((a["id"], b["id"]), {"a": a, "b": b, "matched": {}})
    results = []
    for (a_id, b_id), rec in pairs.items():
        score, category, dt = score_pair(rec)
        results.append({
            "a_id": a_id, "b_id": b_id, "category": category, "score": score,
            "time_diff_seconds": dt, "matched": rec["matched"],
            "reason": explain(rec["matched"], dt),
        })
    return results


def run_correlation(conn, investigation_id, window_seconds=300, start=None, end=None,
                    sources=None, per_type_cap=1, max_relationships=200000, ips=None):
    events = load_scope(conn, investigation_id, start, end, sources, ips)
    rels = correlate(events, window_seconds, per_type_cap)
    truncated = len(rels) > max_relationships
    if truncated:
        rels.sort(key=lambda r: (-r["score"], r["a_id"]))
        rels = rels[:max_relationships]

    cur = conn.execute(
        "INSERT INTO correlation_runs (investigation_id, window_seconds, scope_start, scope_end, "
        "events_in_scope, relationships) VALUES (?,?,?,?,?,?)",
        (investigation_id, window_seconds, start, end, len(events), len(rels)),
    )
    run_id = cur.lastrowid
    conn.executemany(
        "INSERT INTO relationships (run_id, investigation_id, event_a_id, event_b_id, category, score, "
        "time_diff_seconds, matched_json, reason) VALUES (?,?,?,?,?,?,?,?,?)",
        [(run_id, investigation_id, r["a_id"], r["b_id"], r["category"], r["score"],
          r["time_diff_seconds"], json.dumps(r["matched"]), r["reason"]) for r in rels],
    )
    conn.commit()
    return {"run_id": run_id, "events_in_scope": len(events),
            "relationships": len(rels), "truncated": truncated}


def fetch_relationships(conn, run_id):
    out = []
    for r in conn.execute("SELECT * FROM relationships WHERE run_id = ? ORDER BY id", (run_id,)):
        d = dict(r)
        d["matched"] = json.loads(d.pop("matched_json"))
        out.append(d)
    return out


def list_runs(conn, investigation_id):
    rows = conn.execute("SELECT * FROM correlation_runs WHERE investigation_id = ? ORDER BY id DESC",
                        (investigation_id,)).fetchall()
    return [dict(r) for r in rows]


def latest_run_id(conn, investigation_id):
    row = conn.execute("SELECT MAX(id) AS m FROM correlation_runs WHERE investigation_id = ?",
                       (investigation_id,)).fetchone()
    return row["m"]