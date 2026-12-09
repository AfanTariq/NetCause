"""Explainable cross-source correlation. Scores rank links and are NOT probabilities of causality.

Basis of each link is stated: same flow (shared endpoints, ports and protocol), DNS answer to a later connection,
shared account, shared address, VPN tunnel address, or timing only. A shared host address is never presented as a
shared connection, and a destination address is never matched against a source address.
"""
import json
from bisect import bisect_right
from collections import defaultdict
from datetime import datetime

WEIGHTS = {"source_ip": 20, "username": 25, "vpn_tunnel_ip": 40, "flow_tuple": 40, "dns_answer_ip": 30}  # design weights
FIELD_LABEL = {"source_ip": "shared source IP", "username": "shared account", "vpn_tunnel_ip": "VPN tunnel address assigned earlier",
               "flow_tuple": "same flow (endpoints, ports, protocol)", "dns_answer_ip": "destination named in an earlier DNS answer"}
COMMON_PENALTY = 10
IGNORE_IPS = {"", "127.0.0.1", "0.0.0.0", "::1"}
IGNORE_USERS = {"", "-", "root", "www-data", "daemon", "nobody", "undef"}
ROLE = {"dns": "DNS client address", "apache": "HTTP client address", "suricata": "alert source address",
        "vpn": "VPN client public address", "auth": "login source address", "firewall": "packet source address",
        "pcap": "packet source address"}
CATEGORY_LABELS = {"direct_identifier": "Direct identifier match", "multi_field": "Multi-field correlation",
                   "single_field": "Single-field correlation", "temporal_association": "Temporal association"}
SUPPORTS = {
    "Same flow": ("both records belong to the same conversation: the same two endpoints, ports and protocol",
                  "who operated the host, intent, or that the port pair was not reused by an unrelated process"),
    "DNS answer to connection": ("a DNS answer to this client named the address that the later connection or request used",
                                 "that the lookup caused the connection, or that this client made the connection for the reason shown"),
    "VPN tunnel address": ("the VPN log assigned that tunnel address before the second event was recorded from it",
                           "that the account behind the tunnel performed the activity"),
    "Shared account and address": ("the records share an account and an address", "the same session or activity"),
    "Shared account": ("the records involve the same account name", "the same session, or that one person used it"),
    "Cross-source shared address": ("the records share a source address within the window", "the same session, user or activity"),
    "Same host address only (same capture)": ("one host address appears in both records. No shared port or connection is known",
                                              "that the records belong to the same connection, session or activity"),
    "Timing only": ("the events were recorded close together", "any relationship: they may be unrelated"),
}


def lane(ev):
    return f"pcap:{ev['event_type']}" if ev["source_type"] == "pcap" else ev["source_type"]


def basis_label(matched, a_src="", b_src=""):
    if "vpn_tunnel_ip" in matched:
        return "VPN tunnel address"
    if "flow_tuple" in matched:
        return "Same flow"
    if "dns_answer_ip" in matched:
        return "DNS answer to connection"
    if "username" in matched:
        return "Shared account and address" if "source_ip" in matched else "Shared account"
    if "source_ip" in matched:
        return "Same host address only (same capture)" if (a_src == "pcap" and b_src == "pcap") else "Cross-source shared address"
    return "Timing only"


def load_scope(conn, investigation_id, start=None, end=None, sources=None, ips=None):
    sql = ("SELECT id, timestamp, source_type, event_type, source_ip, destination_ip, username, extra_json "
           "FROM events WHERE investigation_id = ?")
    params = [investigation_id]
    if start:
        sql, params = sql + " AND timestamp >= ?", params + [start]
    if end:
        sql, params = sql + " AND timestamp <= ?", params + [end]
    if sources:
        sql += " AND source_type IN (%s)" % ",".join("?" * len(sources))
        params.extend(sources)
    if ips:
        sql += f" AND (source_ip IN ({','.join('?' * len(ips))}) OR extra_json LIKE '%vpn_ip%')"
        params.extend(ips)
    out = []
    for r in conn.execute(sql + " ORDER BY timestamp, id", params):
        ev = {"id": r["id"], "ts": datetime.fromisoformat(r["timestamp"]).timestamp(), "source_type": r["source_type"],
              "event_type": r["event_type"], "source_ip": r["source_ip"], "dst": r["destination_ip"],
              "username": r["username"], "extra_json": r["extra_json"], "key": None, "answers": None}
        if r["source_type"] == "pcap" and r["extra_json"]:
            try:
                x = json.loads(r["extra_json"])
            except ValueError:
                x = {}
            pr, sp, dp = x.get("proto"), x.get("src_port"), x.get("dst_port")
            if pr in ("TCP", "UDP") and sp is not None and dp is not None and r["source_ip"] and r["destination_ip"]:
                ep = sorted(((r["source_ip"], sp), (r["destination_ip"], dp)))
                ev["key"] = (pr, ep[0], ep[1])
            if r["event_type"] == "dns_response":
                ev["answers"] = x.get("answers")
        out.append(ev)
    return out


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
    elif len(matched) >= 2 or "flow_tuple" in matched or "dns_answer_ip" in matched:
        category = "multi_field"
    elif matched:
        category = "single_field"
    else:
        category = "temporal_association"
    return score, category, dt, parts


def score_pair(rec):
    s, c, d, _ = score_parts(rec)
    return s, c, d


def _calc(parts):
    out = ""
    for i, (n, v) in enumerate(parts):
        out += f" - {abs(v)} {n}" if v < 0 else (f"{v} {n}" if i == 0 else f" + {v} {n}")
    return out or "0"


def explain(matched, dt):
    return explain_full({"a": {"source_type": ""}, "b": {"source_type": ""}, "matched": matched, "common": ()}, [], 0, dt)


def explain_full(rec, parts, score, dt):
    a, b, matched = rec["a"], rec["b"], rec["matched"]
    calc = f" Score {score} = {_calc(parts)}." if parts else ""
    if not matched:
        return (f"Linked by timing only: the second event followed the first by {dt:.0f} seconds. No shared IP, account or "
                f"session identifier connects them, so they may be unrelated.{calc} Supports: the events were recorded close "
                "together. Does not establish: the same actor, session or activity, or any cause.")
    basis = basis_label(matched, a["source_type"], b["source_type"])
    bits = []
    if "vpn_tunnel_ip" in matched:
        bits.append(f"the VPN log assigned tunnel address {matched['vpn_tunnel_ip']} before the second event, which was recorded from that address")
    if "flow_tuple" in matched:
        bits.append(f"both records carry the same endpoints, ports and protocol ({matched['flow_tuple']})")
    if "dns_answer_ip" in matched:
        bits.append(f"a DNS answer to the client named {matched['dns_answer_ip']}, which the second record used as its destination")
    if "source_ip" in matched:
        bits.append(f"both records carry IP {matched['source_ip']} as a source address ({ROLE.get(a['source_type'], 'source address')} in "
                    f"{a['source_type'] or 'record A'}; {ROLE.get(b['source_type'], 'source address')} in {b['source_type'] or 'record B'})")
    if "username" in matched:
        bits.append(f"both records involve account '{matched['username']}'")
    sup, notsup = SUPPORTS[basis]
    text = f"[{basis}] Linked because " + "; ".join(bits) + f". Time difference: {dt:.0f} seconds.{calc}"
    if rec.get("common"):
        text += " The matched identifier is shared by many events in this scope, so the match is weak and its score is reduced."
    return text + f" Supports: {sup}. Does not establish: {notsup}. This is a correlation. No record here proves that one event caused the other."


def correlate(events, window_seconds=300, per_type_cap=1, tunnel_window_seconds=3600, anchor_types=("vpn_connect",),
              anchor_window=60, anchor_cap=5, fan_in_cap=3, common_min_events=50, stats=None,
              pcap_host_window=10, dns_answer_window=60):
    """events sorted by (time, id). Host-address-only links between two record types of the same capture use the shorter
    pcap_host_window. fan_in_cap limits address-only or account-only links into one event (0 disables)."""
    pairs = {}

    def add(a, b, field, value, common=False):
        r = pairs.setdefault((a["id"], b["id"]), {"a": a, "b": b, "matched": {}, "common": set()})
        r["matched"][field] = value
        if common:
            r["common"].add(field)

    def link(members, field, value, common=False):
        by_type = defaultdict(list)
        for ev in members:
            by_type[lane(ev)].append(ev)
        if len(by_type) < 2:
            return
        keys = {t: [(e["ts"], e["id"]) for e in lst] for t, lst in by_type.items()}
        for ev in members:
            la, k = lane(ev), (ev["ts"], ev["id"])
            for t, lst in by_type.items():
                if t == la:
                    continue
                w = min(window_seconds, pcap_host_window) if (field == "source_ip" and t.startswith("pcap:") and la.startswith("pcap:")) else window_seconds
                for cand in lst[bisect_right(keys[t], k):][:per_type_cap]:
                    if cand["ts"] - ev["ts"] > w:
                        break
                    add(ev, cand, field, value, common)

    by_ip, by_user, assignments, by_key = defaultdict(list), defaultdict(list), defaultdict(list), defaultdict(list)
    conn_idx = defaultdict(list)
    for ev in events:
        ip = ev["source_ip"]
        if ip and ip not in IGNORE_IPS:
            by_ip[ip].append(ev)
        user = (ev["username"] or "").lower()
        if user and user not in IGNORE_USERS:
            by_user[user].append(ev)
        if ev.get("key"):
            by_key[ev["key"]].append(ev)
        if ev["source_type"] == "pcap" and ev["event_type"] in ("flow", "http_request") and ev.get("dst"):
            conn_idx[(ev["source_ip"], ev["dst"])].append(ev)
        if ev["event_type"] == "vpn_address_assigned" and ev["extra_json"]:
            try:
                vip = json.loads(ev["extra_json"]).get("vpn_ip")
            except ValueError:
                vip = None
            if vip:
                assignments[vip].append(ev)

    for v, m in by_ip.items():
        link(m, "source_ip", v, len(m) >= common_min_events)
    for v, m in by_user.items():
        link(m, "username", v, len(m) >= common_min_events)
    for key, m in by_key.items():
        link(m, "flow_tuple", f"{key[0]} {key[1][0]}:{key[1][1]} <-> {key[2][0]}:{key[2][1]}")

    for r in events:                                   # DNS answer -> later connection by the same client
        if r["event_type"] != "dns_response" or not r.get("answers") or not r.get("dst"):
            continue
        for ip in set(r["answers"]):
            lst = conn_idx.get((r["dst"], ip), [])
            taken = set()
            for cand in lst[bisect_right([(e["ts"], e["id"]) for e in lst], (r["ts"], r["id"])):][:8]:
                if cand["ts"] - r["ts"] > dns_answer_window:
                    break
                if lane(cand) not in taken:
                    taken.add(lane(cand))
                    add(r, cand, "dns_answer_ip", ip)

    for vip, assigned in assignments.items():
        keys = [(e["ts"], e["id"]) for e in assigned]
        for ev in by_ip.get(vip, []):
            i = bisect_right(keys, (ev["ts"], ev["id"])) - 1
            if i >= 0 and assigned[i]["id"] != ev["id"] and ev["ts"] - assigned[i]["ts"] <= tunnel_window_seconds:
                add(assigned[i], ev, "vpn_tunnel_ip", vip)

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
            pairs.setdefault((a["id"], b["id"]), {"a": a, "b": b, "matched": {}, "common": set()})

    suppressed = 0
    if fan_in_cap:
        groups = defaultdict(list)
        for key, rec in pairs.items():
            if len(rec["matched"]) == 1 and set(rec["matched"]) <= {"source_ip", "username"}:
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
                        "matched": rec["matched"], "common": sorted(rec["common"]), "reason": explain_full(rec, parts, score, dt)})
    if stats is not None:
        stats.update(links=len(results), suppressed_fan_in=suppressed, common_identifier_links=sum(1 for r in results if r["common"]))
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
    cur = conn.execute("INSERT INTO correlation_runs (investigation_id, window_seconds, scope_start, scope_end, events_in_scope, relationships) "
                       "VALUES (?,?,?,?,?,?)", (investigation_id, window_seconds, start, end, len(events), len(rels)))
    run_id = cur.lastrowid
    conn.executemany("INSERT INTO relationships (run_id, investigation_id, event_a_id, event_b_id, category, score, time_diff_seconds, "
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