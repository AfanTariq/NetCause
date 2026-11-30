from datetime import datetime, timezone

from core.correlation import run_correlation
from core.evidence_sufficiency import PARTIAL, SUPPORTED, UNSUPPORTED, assess


def t(m, s):
    return datetime(2026, 10, 12, 10, m, s, tzinfo=timezone.utc)


def status(items, start):
    return next(i["status"] for i in items if i["question"].startswith(start))


def test_missing_sources_are_unsupported(build_db):
    conn, inv = build_db([(t(0, 0), "apache", "http_request", "1.1.1.1", None, {})])
    items = assess(conn, inv)
    assert status(items, "Was an HTTP request") == SUPPORTED
    assert status(items, "Was a domain queried") == UNSUPPORTED
    assert status(items, "Did an HTTP request result") == UNSUPPORTED


def test_ip_links_are_only_partial(build_db):
    conn, inv = build_db([
        (t(0, 0), "vpn", "vpn_connect", "1.1.1.1", "john", {}),
        (t(1, 0), "dns", "dns_query", "1.1.1.1", None, {}),
    ])
    run = run_correlation(conn, inv)["run_id"]
    items = assess(conn, inv, run)
    assert status(items, "Can a direct relationship") == PARTIAL
    assert status(items, "Can the account") == PARTIAL