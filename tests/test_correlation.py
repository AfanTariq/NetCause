from datetime import datetime, timezone

from core.correlation import fetch_relationships, run_correlation


def t(h, m, s):
    return datetime(2026, 10, 12, h, m, s, tzinfo=timezone.utc)


SCENARIO = [
    (t(10, 0, 2), "vpn", "vpn_connect", "10.10.5.20", "john", {}),        # id 1
    (t(10, 2, 10), "dns", "dns_query", "10.10.5.20", None, {}),           # id 2
    (t(10, 3, 5), "apache", "http_request", "10.10.5.20", None, {}),      # id 3
    (t(10, 5, 45), "auth", "login_success", "10.10.5.20", "john", {}),    # id 4
    (t(10, 3, 7), "apache", "http_request", "203.0.113.9", None, {}),     # id 5 (unrelated IP)
]


def by_pair(conn, run_id):
    return {(r["event_a_id"], r["event_b_id"]): r for r in fetch_relationships(conn, run_id)}


def test_ip_correlation_within_window(build_db):
    conn, inv = build_db(SCENARIO)
    res = run_correlation(conn, inv, window_seconds=300)
    rels = by_pair(conn, res["run_id"])
    assert rels[(1, 2)]["category"] == "single_field"
    assert rels[(1, 2)]["score"] == 30            # same IP 20 + within 5 minutes 10
    assert (2, 3) in rels and (3, 4) in rels
    assert (1, 4) not in rels                     # 343 seconds apart, outside a 300 second window
    assert all(5 not in pair for pair in rels)    # unrelated IP stays unlinked
    assert "No record here proves" in rels[(1, 2)]["reason"]


def test_wider_window_adds_username_match(build_db):
    conn, inv = build_db(SCENARIO)
    res = run_correlation(conn, inv, window_seconds=600)
    rel = by_pair(conn, res["run_id"])[(1, 4)]
    assert rel["category"] == "multi_field"
    assert set(rel["matched"]) == {"source_ip", "username"}
    assert rel["score"] == 50                     # 20 + 25 + 5 (within 30 minutes)


def test_vpn_tunnel_ip_is_direct_identifier(build_db):
    conn, inv = build_db([
        (t(10, 0, 0), "vpn", "vpn_address_assigned", "192.168.130.84", "dmorgan", {"vpn_ip": "10.9.0.6"}),
        (t(10, 1, 0), "apache", "http_request", "10.9.0.6", None, {}),
    ])
    res = run_correlation(conn, inv, window_seconds=300)
    rel = by_pair(conn, res["run_id"])[(1, 2)]
    assert rel["category"] == "direct_identifier"
    assert rel["matched"]["vpn_tunnel_ip"] == "10.9.0.6"
    assert rel["score"] == 50                     # 40 + within 5 minutes 10


def test_same_source_events_are_not_linked(build_db):
    conn, inv = build_db([
        (t(10, 0, 0), "apache", "http_request", "10.0.0.1", None, {}),
        (t(10, 0, 5), "apache", "http_request", "10.0.0.1", None, {}),
    ])
    assert run_correlation(conn, inv)["relationships"] == 0