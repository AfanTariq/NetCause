"""Adds category, requirements, the rule applied and sample evidence to each assessed question.
The rule texts mirror core/evidence_sufficiency.py. Update both together."""

META = {
    "Was an HTTP request recorded?": dict(
        category="Source presence", requires="A web server access log in scope.",
        rule="Supported when at least one Apache event is in scope. Otherwise Unsupported.",
        refs=[("apache", None)]),
    "Was a domain queried, and by which client address?": dict(
        category="Source presence", requires="A DNS query log in scope.",
        rule="Supported when at least one DNS query is in scope. Otherwise Unsupported.",
        refs=[("dns", None)]),
    "Was a VPN connection recorded?": dict(
        category="Source presence", requires="A VPN log with connection events.",
        rule="Supported when at least one vpn_connect event is in scope. Otherwise Unsupported.",
        refs=[("vpn", "vpn_connect")]),
    "Can the account involved be identified?": dict(
        category="Attribution", requires="Successful authentication records, or VPN records that name a user.",
        rule="Supported with successful logins. Partially supported with only VPN user names. Otherwise Unsupported.",
        refs=[("auth", "login_success"), ("vpn", "vpn_connect")]),
    "Can the order of events across sources be reconstructed?": dict(
        category="Sequence", requires="Two or more sources with timestamps that share a clock reference.",
        rule="Unsupported with fewer than two sources. Partially supported when any event comes from a log without "
             "timezone data (UTC was assumed). Otherwise Supported.",
        refs=[]),
    "Can a direct relationship between events in different sources be established?": dict(
        category="Relationships", requires="A shared identifier across logs, such as a VPN tunnel address or session ID.",
        rule="Supported when the selected run holds a direct-identifier relationship. Partially supported when it holds "
             "only IP, account or timing links. Unsupported with no relationships.",
        refs=[], rel=True),
    "Did an HTTP request result in a successful login?": dict(
        category="Relationships", requires="Web and authentication records plus a session identifier in both.",
        rule="Never Supported, because neither log records a session identifier. Partially supported when both "
             "sources are present. Otherwise Unsupported.",
        refs=[("apache", None), ("auth", "login_success")]),
    "Which exact file was downloaded?": dict(
        category="Content", requires="A file-transfer log or content capture.",
        rule="Never Supported from web logs, which record URLs and byte counts only. Partially supported when Apache "
             "records are present. Otherwise Unsupported.",
        refs=[("apache", None)]),
    "Did a network sensor or firewall record related activity?": dict(
        category="Source presence", requires="Suricata alerts or firewall packet logs.",
        rule="Supported when at least one Suricata or firewall event is in scope. Otherwise Unsupported.",
        refs=[("suricata", None), ("firewall", None)]),
}


def enrich(conn, inv, items, run_id=None, start=None, end=None):
    for it in items:
        m = META.get(it["question"], {})
        it["category"] = m.get("category", "Other")
        it["requires"] = m.get("requires", "")
        it["rule"] = m.get("rule", "")
        it["refs"], it["rel_refs"] = [], []
        for src, et in m.get("refs", []):
            sql = ("SELECT id, timestamp, source_type, description FROM events "
                   "WHERE investigation_id = ? AND source_type = ?")
            params = [inv, src]
            if et:
                sql += " AND event_type = ?"
                params.append(et)
            if start:
                sql += " AND timestamp >= ?"
                params.append(start)
            if end:
                sql += " AND timestamp <= ?"
                params.append(end)
            sql += " ORDER BY id LIMIT 3"
            it["refs"].extend(dict(r) for r in conn.execute(sql, params))
        if m.get("rel") and run_id:
            it["rel_refs"] = [dict(r) for r in conn.execute(
                "SELECT r.category, r.score, r.event_a_id, r.event_b_id, ea.description AS a, eb.description AS b "
                "FROM relationships r JOIN events ea ON ea.id = r.event_a_id JOIN events eb ON eb.id = r.event_b_id "
                "WHERE r.run_id = ? ORDER BY r.score DESC, r.id LIMIT 3", (run_id,))]
    return items