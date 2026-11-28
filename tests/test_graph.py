from datetime import datetime, timezone

from core.correlation import run_correlation
from core.graph_builder import build_graph


def t(h, m, s):
    return datetime(2026, 10, 12, h, m, s, tzinfo=timezone.utc)


def test_graph_nodes_edges_and_details(build_db):
    conn, inv = build_db([
        (t(10, 0, 2), "vpn", "vpn_connect", "10.10.5.20", "john", {}),
        (t(10, 2, 10), "dns", "dns_query", "10.10.5.20", None, {}),
        (t(10, 3, 5), "apache", "http_request", "10.10.5.20", None, {}),
    ])
    run_id = run_correlation(conn, inv, window_seconds=300)["run_id"]
    graph = build_graph(conn, inv, run_id)
    ids = {n["id"] for n in graph["nodes"]}
    assert {"ip:10.10.5.20", "user:john", "e1", "e2", "e3"} <= ids
    corr = [e for e in graph["edges"] if e["kind"] == "correlation"]
    assert corr and "10.10.5.20" in corr[0]["details"]["reason"]
    e1 = next(n for n in graph["nodes"] if n["id"] == "e1")
    assert e1["details"]["raw_evidence"] == "raw"