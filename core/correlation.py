"""Explainable cross-source correlation of normalized events.

Scores rank relationships. They are NOT probabilities of causality. Only source addresses are matched, and the
role of each address (DNS client, alert source, HTTP client, ...) is stated. A destination address is never
matched against a source address, because that would mix different roles.
"""
import json
from bisect import bisect_right
from collections import defaultdict
from datetime import datetime

WEIGHTS = {"source_ip": 20, "username": 25, "vpn_tunnel_ip": 40}   # initial design weights, not validated
FIELD_LABEL = {"source_ip": "shared source IP", "username": "shared account", "vpn_tunnel_ip": "VPN tunnel address assigned earlier"}
COMMON_PENALTY = 10
IGNORE_IPS = {"", "127.0.0.1", "0.0.0.0", "::1"}
IGNORE_USERS = {"", "-", "root", "www-data", "daemon", "nobody", "undef"}
ROLE = {"dns": "DNS client address", "apache": "HTTP client address", "suricata": "alert source address",
        "vpn": "VPN client public address", "auth": "login source address", "firewall": "packet source address",
        "pcap": "packet source address"}
CATEGORY_LABELS = {"direct_identifier": "Direct identifier match", "multi_field": "Multi-field correlation",
                   "single_field": "Single-field correlation", "temporal_association": "Temporal association"}


def lane(ev):
    """Pcap events are split by event type so they can link to each other. Other sources stay as they are."""
    return f"pcap:{ev['event_type']}" if ev["source_type"] == "pcap" else ev["source_type"]


def load_scope(conn, investigation_id, start=None, end=None, sources=None, ips=None):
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
    return [{"id": r["id"], "ts": datetime.fromisoformat(r["timestamp"]).timestamp(), "source_type": r["source_type"],
             "event_type": r["event_type"], "source_ip": r["source_ip"], "username": r["username"],
             "extra_json": r["extra_json"]} for r in conn.execute(sql, params)]


def score_parts(rec):
    matched = rec["matched"]
    dt = rec["b"]["ts"] - rec["a"]["ts"]
    parts = [(FIELD_LABEL[f], WEIGHTS[f]) for f in matched]
    if dt <= 300:
        parts.append(("within 5 minutes", 10))
    elif dt <= 1800:
        parts.append(("within 30 minutes", 5))
    for f in sorted(rec.get("common", ())):
        parts.append((f"penalty: {f} is shared by many events in this scope", -COMMON_PENALTY))
    score = max(0, sum(v for _, v in parts))
    if "vpn_tunnel_ip" in matched:
        category = "direct_identifier"
    elif len(matched) >= 2:
        category = "multi_field"
    elif matched:
        category = "single_field"
    else:
        category = "temporal_association"
    return score, category, dt, parts


def score_pair(rec):
    score, category, dt, _ = score_parts(rec)
    return score, category, dt


def _calc(parts):
    out = ""
    for i, (n, v) in enumerate(parts):
        out += (f" - {abs(v)} {n}" if v < 0 else (f"{v} {n}" if i == 0 else f" + {v} {n}"))
    return out or "0"


def explain(matched, dt):
    """Legacy short form."""
    return explain_full({"a": {"source_type": ""}, "b": {"source_type": ""}, "matched": matched, "common": ()}, [], 0, dt)


def explain_full(rec, parts, score, dt):
    a, b, matched = rec["a"], rec["b"], rec["matched"]
    calc = f" Score {score} = {_calc(parts)}." if parts else ""
    if not matched:
        return (f"Linked by timing only: the second event followed the first by {dt:.0f} seconds. No shared IP, account or "
                f"session identifier connects them, so they may be unrelated.{calc} Supports: the events were recorded close "
                "together. Does not establish: the same actor, session or activity, or any cause.")
    bits = []
    if "vpn_tunnel_ip" in matched:
        bits.append(f"the VPN log assigned tunnel address {matched['vpn_tunnel_ip']} before the second event, which was "
                    "recorded from that address")
    if "source_ip" in matched:
        bits.append(f"both records carry IP {matched['source_ip']} as a source address "
                    f"({ROLE.get(a['source_type'], 'source address')} in {a['source_type'] or 'record A'}; "
                    f"{ROLE.get(b['source_type'], 'source address')} in {b['source_type'] or 'record B'})")
    if "username" in matched:
        bits.append(f"both records involve account '{matched['username']}'")
    text = "Linked because " + "; ".join(bits) + f". Time difference: {dt:.0f} seconds.{calc}"
    if rec.get("common"):
        text += " The matched identifier is shared by many events in this scope, so the match is weak and its score is reduced."
    text += (" Supports: the records share an address or account within the window. Does not establish: the same session, user "
             "or activity. This is a correlation. No record here proves that one event caused the other.")
    return text


def correlate(events, window_seconds=300, per_type_cap=1, tunnel_window_seconds=3600, anchor_types=("vpn_connect",),
              anchor_window=60, anchor_cap=5, fan_in_cap=3, common_min_events=50, stats=None):
    """events must be sorted by (time, id). fan_in_cap limits how many single-field links may point at one event from one
    source (the nearest in time are kept). Set it to 0 to disable. Identifiers shared by at least common_min_events events
    are marked common and score lower."""
    pairs = {}

    def rec_for(a, b):
        return pairs.setdefault((a["id"], b["id"]), {"a": a, "b": b, "matched": {}, "common": set()})

    def add(a, b, field, value, common=False):
        r = rec_for(a, b)
        r["matched"][field] = value
        if common:
            r["common"].add(field)

    def link_groups(groups, field):
        for value, members in groups.items():
            by_type = defaultdict(list)
            for ev in members:
                by_type[lane(ev)].append(ev)
            if len(by_type) < 2:
                continue
            common = len(members) >= common_min_events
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
                        add(ev, cand, field, value, common)

    by_ip, by_user, assignments = defaultdict(list), defaultdict(list), defaultdict(list)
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

    for i, a in enumerate(events):          # timing-only links from anchors (VPN logins)
        if a["event_type"] not in anchor_types:
            continue
        taken = defaultdict(int)
        for b in events[i + 1:]:
            if b["ts"] - a["ts"] > anchor_window:
                break
            if b["source_type"] == a["source_type"] or taken[b["source_type"]] >= anchor_cap:
                continue
            taken[b["source_type"]] += 1
            rec_for(a, b)

    suppressed = 0
    if fan_in_cap:
        groups = defaultdict(list)
        for key, rec in pairs.items():
            if len(rec["matched"]) == 1 and "vpn_tunnel_ip" not in rec["matched"]:
                groups[(rec["b"]["id"], lane(rec["a"]), next(iter(rec["matched"])))].append(key)
        for keys in groups.values():
            if len(keys) > fan_in_cap:
                keys.sort(key=lambda k: (pairs[k]["b"]["ts"] - pairs[k]["a"]["ts"], k[0]))
                for k in keys[fan_in_cap:]:
                    del pairs[k]
                    suppressed += 1

    results = []
    for (a_id, b_id), rec in pairs.items():
        score, category, dt, parts = score_parts(rec)
        results.append({"a_id": a_id, "b_id": b_id, "category": category, "score": score, "time_diff_seconds": dt,
                        "matched": rec["matched"], "common": sorted(rec["common"]),
                        "reason": explain_full(rec, parts, score, dt)})
    if stats is not None:
        stats.update(links=len(results), suppressed_fan_in=suppressed,
                     common_identifier_links=sum(1 for r in results if r["common"]))
    return results


def run_correlation(conn, investigation_id, window_seconds=300, start=None, end=None, sources=None, per_type_cap=1,
                    max_relationships=200000, ips=None, fan_in_cap=3, common_min_events=50):
    events = load_scope(conn, investigation_id, start, end, sources, ips)
    stats = {}
    rels = correlate(events, window_seconds, per_type_cap, fan_in_cap=fan_in_cap, common_min_events=common_min_events, stats=stats)
    truncated = len(rels) > max_relationships
    if truncated:
        rels.sort(key=lambda r: (-r["score"], r["a_id"]))
        rels = rels[:max_relationships]
    cur = conn.execute(
        "INSERT INTO correlation_runs (investigation_id, window_seconds, scope_start, scope_end, events_in_scope, relationships) "
        "VALUES (?,?,?,?,?,?)", (investigation_id, window_seconds, start, end, len(events), len(rels)))
    run_id = cur.lastrowid
    conn.executemany(
        "INSERT INTO relationships (run_id, investigation_id, event_a_id, event_b_id, category, score, time_diff_seconds, "
        "matched_json, reason) VALUES (?,?,?,?,?,?,?,?,?)",
        [(run_id, investigation_id, r["a_id"], r["b_id"], r["category"], r["score"], r["time_diff_seconds"],
          json.dumps(r["matched"]), r["reason"]) for r in rels])
    conn.commit()
    return {"run_id": run_id, "events_in_scope": len(events), "relationships": len(rels), "truncated": truncated,
            "suppressed_fan_in": stats.get("suppressed_fan_in", 0), "common_identifier_links": stats.get("common_identifier_links", 0)}


def fetch_relationships(conn, run_id):
    out = []
    for r in conn.execute("SELECT * FROM relationships WHERE run_id = ? ORDER BY id", (run_id,)):
        d = dict(r)
        d["matched"] = json.loads(d.pop("matched_json"))
        out.append(d)
    return out


def list_runs(conn, investigation_id):
    return [dict(r) for r in conn.execute("SELECT * FROM correlation_runs WHERE investigation_id = ? ORDER BY id DESC", (investigation_id,))]


def latest_run_id(conn, investigation_id):
    return conn.execute("SELECT MAX(id) AS m FROM correlation_runs WHERE investigation_id = ?", (investigation_id,)).fetchone()["m"]