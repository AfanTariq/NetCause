"""Rule-based assessment of which forensic questions the stored evidence can answer.

Absence of a log never proves an event did not happen. UNSUPPORTED means these logs cannot answer
the question, not that the answer is no.
"""
SUPPORTED, PARTIAL, UNSUPPORTED = "Supported", "Partially supported", "Unsupported"


def _gather(conn, inv, start, end):
    sql = ("SELECT source_type, event_type, COUNT(*) AS n, SUM(tz_assumed) AS tz, "
           "SUM(username IS NOT NULL) AS users FROM events WHERE investigation_id = ?")
    params = [inv]
    if start:
        sql += " AND timestamp >= ?"
        params.append(start)
    if end:
        sql += " AND timestamp <= ?"
        params.append(end)
    sql += " GROUP BY source_type, event_type"
    return conn.execute(sql, params).fetchall()


def assess(conn, investigation_id, run_id=None, start=None, end=None, exclude_sources=(), cats_override=None):
    rows = _gather(conn, investigation_id, start, end)
    by_source, by_type, tz_events, total = {}, {}, 0, 0
    for r in rows:
        if r["source_type"] in exclude_sources:
            continue
        by_source[r["source_type"]] = by_source.get(r["source_type"], 0) + r["n"]
        by_type[(r["source_type"], r["event_type"])] = r["n"]
        tz_events += r["tz"] or 0
        total += r["n"]
    cats = {}
    if run_id:
        for r in conn.execute("SELECT category, COUNT(*) AS n FROM relationships WHERE run_id = ? "
                              "GROUP BY category", (run_id,)):
            cats[r["category"]] = r["n"]
    if cats_override is not None:
        cats = cats_override
    def has(src, etype=None):
        return by_type.get((src, etype), 0) > 0 if etype else by_source.get(src, 0) > 0

    out = []

    def add(question, status, evidence, missing):
        out.append({"question": question, "status": status, "evidence": evidence, "missing": missing})

    add("Was an HTTP request recorded?",
        SUPPORTED if has("apache") else UNSUPPORTED,
        f"{by_source.get('apache', 0)} web server records", "" if has("apache") else "No web server log in scope.")
    add("Was a domain queried, and by which client address?",
        SUPPORTED if has("dns") else UNSUPPORTED,
        f"{by_source.get('dns', 0)} DNS query records",
        "" if has("dns") else "No DNS query log in scope.")
    add("Was a VPN connection recorded?",
        SUPPORTED if has("vpn", "vpn_connect") else UNSUPPORTED,
        f"{by_type.get(('vpn', 'vpn_connect'), 0)} VPN connection records",
        "" if has("vpn", "vpn_connect") else "No VPN connection records in scope.")

    auth_ok = has("auth", "login_success")
    vpn_ok = has("vpn", "vpn_connect")
    add("Can the account involved be identified?",
        SUPPORTED if auth_ok else PARTIAL if vpn_ok else UNSUPPORTED,
        f"{by_type.get(('auth', 'login_success'), 0)} successful logins, "
        f"{by_type.get(('vpn', 'vpn_connect'), 0)} VPN connections",
        "" if auth_ok else "No successful authentication records; VPN user names are the only account evidence."
        if vpn_ok else "No log in scope names an account.")

    sources = [s for s, n in by_source.items() if n]
    if len(sources) < 2:
        status, missing = UNSUPPORTED, "Fewer than two sources, so no cross-source sequence exists."
    elif tz_events:
        status, missing = PARTIAL, (f"{tz_events} events come from logs without timezone data, "
                                    "so their order against other sources depends on an assumption.")
    else:
        status, missing = SUPPORTED, ""
    add("Can the order of events across sources be reconstructed?", status,
        f"{len(sources)} sources in scope: {', '.join(sorted(sources))}", missing)

    if cats.get("direct_identifier"):
        status, ev, missing = SUPPORTED, f"{cats['direct_identifier']} links through a VPN tunnel address", ""
    elif cats:
        status = PARTIAL
        ev = ", ".join(f"{k}: {v}" for k, v in sorted(cats.items()))
        missing = "Links rest on shared IPs or timing, with no direct identifier such as a session ID."
    else:
        status, ev, missing = UNSUPPORTED, "No relationships in the selected run", "Run correlation first."
    add("Can a direct relationship between events in different sources be established?", status, ev, missing)

    both = has("apache") and has("auth", "login_success")
    add("Did an HTTP request result in a successful login?",
        PARTIAL if both else UNSUPPORTED,
        "HTTP and authentication records both present" if both else "Missing web or authentication records",
        "No session identifier is recorded in either log, so the two cannot be tied together directly."
        if both else "Both web and authentication logs are needed.")
    add("Which exact file was downloaded?",
        PARTIAL if has("apache") else UNSUPPORTED,
        "Requested URLs and response sizes" if has("apache") else "None",
        "Web logs show requests and byte counts, not file contents or file-transfer logs.")
    add("Did a network sensor or firewall record related activity?",
        SUPPORTED if (has("suricata") or has("firewall")) else UNSUPPORTED,
        f"{by_source.get('suricata', 0)} IDS alerts, {by_source.get('firewall', 0)} firewall records",
        "" if (has("suricata") or has("firewall")) else "No IDS or firewall records in scope.")
    return out


def summarize(items):
    counts = {SUPPORTED: 0, PARTIAL: 0, UNSUPPORTED: 0}
    for i in items:
        counts[i["status"]] += 1
    return counts