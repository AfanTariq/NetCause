from datetime import datetime, timezone

from core.correlation import run_correlation
from core.timeline import build_timeline, get_event, get_event_links


def t(h, m, s):
    return datetime(2026, 10, 12, h, m, s, tzinfo=timezone.utc)


SPECS = [
    (t(10, 0, 2), "vpn", "vpn_connect", "10.10.5.20", "john", {}),        # 1
    (t(10, 2, 10), "dns", "dns_query", "10.10.5.20", None, {}),           # 2
    (t(10, 3, 5), "apache", "http_request", "10.10.5.20", None, {}),      # 3
    (t(10, 5, 45), "auth", "login_success", "10.10.5.20", "john", {}),    # 4
    (t(10, 3, 7), "apache", "http_request", "203.0.113.9", None, {}),     # 5
]


def test_timeline_is_chronological_and_filtered(build_db):
    conn, inv = build_db(SPECS)
    all_events = build_timeline(conn, inv)
    assert [e["id"] for e in all_events] == [1, 2, 3, 5, 4]       # time order, not insert order
    by_ip = build_timeline(conn, inv, ips=["10.10.5.20"])
    assert [e["id"] for e in by_ip] == [1, 2, 3, 4]
    assert [e["id"] for e in build_timeline(conn, inv, sources=["dns", "apache"], ips=["10.10.5.20"])] == [2, 3]
    assert [e["id"] for e in build_timeline(conn, inv, usernames=["john"])] == [1, 4]


def test_timeline_attaches_links_and_drilldown(build_db):
    conn, inv = build_db(SPECS)
    run_id = run_correlation(conn, inv, window_seconds=300)["run_id"]
    events = {e["id"]: e for e in build_timeline(conn, inv, run_id=run_id)}
    assert any(l["other_id"] == 3 and l["direction"] == "next" for l in events[2]["links"])
    assert any(l["other_id"] == 2 and l["direction"] == "previous" for l in events[3]["links"])
    assert events[5]["links"] == []
    linked_only = build_timeline(conn, inv, linked_run=run_id)
    assert 5 not in [e["id"] for e in linked_only]
    full = get_event(conn, 3)
    assert full["raw_evidence"] == "raw" and full["file_sha256"] == "sha"
    assert get_event_links(conn, 3, run_id)