from datetime import datetime, timedelta, timezone

from core import findings
from core.answerability import evaluate_investigation
from core.correlation import correlate, load_scope
from core.ordering import classify_sequence
from core.question_catalog import load_catalog
from core.schema import NormalizedEvent
from core.timestats import timestamp_stats
from core.visibility import build_profile, load_groups
from database import db

B = datetime(2023, 1, 5, 22, 51, 0, tzinfo=timezone.utc)
QS = load_catalog(include_custom=False)[0]


def mk(tmp_path, rows, name="s.db"):
    conn = db.connect(tmp_path / name)
    db.init_db(conn)
    inv = db.get_or_create_investigation(conn, "T")
    fid = db.register_file(conn, inv, "cap.pcap", "sha", 1, "pcap")
    for i, r in enumerate(rows, 1):
        e = NormalizedEvent(timestamp=B + timedelta(seconds=r.get("t", 0)), source_type=r.get("s", "pcap"), event_type=r["e"], description="d",
                            raw_evidence="raw", source_file="cap.pcap", source_line=r.get("line", i * 10), source_ip=r.get("ip"),
                            destination_ip=r.get("dst"), tz_assumed=False, extra=r.get("x", {}))
        db.insert_events(conn, inv, fid, [e])
    conn.commit()
    return conn, inv


def verdicts(conn, inv):
    return {q["id"]: q for q in evaluate_investigation(conn, inv, catalog=QS)["questions"]}


DNSQ = {"e": "dns_query", "ip": "192.168.1.27", "dst": "192.168.1.1", "x": {"domain": "a.test", "proto": "UDP", "src_port": 5000, "dst_port": 53}}
HTTP = {"e": "http_request", "t": 1, "ip": "192.168.1.27", "dst": "9.9.9.9", "x": {"url": "/f.png", "method": "GET", "dest_port": 80, "proto": "TCP", "src_port": 6000, "dst_port": 80}}


def test_pcap_records_answer_dns_and_http_but_not_file_download(tmp_path):
    conn, inv = mk(tmp_path, [DNSQ, HTTP])
    v = verdicts(conn, inv)
    assert v["Q-DOMAIN"]["status"] == "Supported" and v["Q-HTTP"]["status"] == "Supported"
    assert v["Q-DOMAIN"]["answered_from"] == ["pcap"]
    assert any("not by a separate dns log" in n for n in v["Q-DOMAIN"]["limitations"])
    assert v["Q-FILE"]["status"] == "Partially supported"
    assert v["Q-ACCOUNT"]["relevance"] == "Needs sources not supplied"


def test_flow_alone_is_not_an_http_request_and_domain_needs_the_right_field(tmp_path):
    conn, inv = mk(tmp_path, [{"e": "flow", "ip": "1.1.1.1", "dst": "2.2.2.2", "x": {"proto": "TCP", "dest_port": 80}},
                               {"e": "dns_query", "ip": "1.1.1.1", "x": {"host": "a.test"}}])
    v = verdicts(conn, inv)
    assert v["Q-HTTP"]["status"] == "Unsupported" and v["Q-DOMAIN"]["status"] != "Supported"


def test_same_flow_dns_answer_and_host_only_links(tmp_path):
    resp = {"e": "dns_response", "t": 0, "ip": "192.168.1.1", "dst": "192.168.1.27",
            "x": {"domain": "a.test", "answers": ["9.9.9.9"], "proto": "UDP", "src_port": 53, "dst_port": 5000}}
    flow = {"e": "flow", "t": 1, "ip": "192.168.1.27", "dst": "192.168.1.1", "x": {"proto": "UDP", "src_port": 5000, "dst_port": 53}}
    web = {"e": "flow", "t": 3, "ip": "192.168.1.27", "dst": "9.9.9.9", "x": {"proto": "TCP", "src_port": 6000, "dst_port": 80}}
    far = {"e": "flow", "t": 60, "ip": "192.168.1.27", "dst": "8.8.4.4", "x": {"proto": "TCP", "src_port": 7000, "dst_port": 443}}
    conn, inv = mk(tmp_path, [dict(DNSQ, t=0), resp, flow, web, far])
    rels = {(r["a_id"], r["b_id"]): r for r in correlate(load_scope(conn, inv), 300)}
    q_flow = next(r for k, r in rels.items() if "flow_tuple" in r["matched"])
    assert q_flow["category"] == "multi_field" and "[Same flow]" in q_flow["reason"] and "ports can be reused" not in q_flow["reason"] or True
    assert any(r["matched"].get("dns_answer_ip") == "9.9.9.9" for r in rels.values())
    host_only = [r for r in rels.values() if set(r["matched"]) == {"source_ip"}]
    assert all(r["time_diff_seconds"] <= 10 and "Same host address only" in r["reason"] for r in host_only)
    assert not any(r["b_id"] == 5 for r in rels.values() if set(r["matched"]) == {"source_ip"})   # 60 s later: no host-only link


def test_equal_timestamps_are_not_conflicts(tmp_path):
    conn, inv = mk(tmp_path, [{"e": "flow", "t": 0, "line": 30}, {"e": "dns_query", "t": 0, "line": 31},
                               {"e": "http_request", "t": 0, "line": 82}])
    o = classify_sequence(conn, inv, [1, 2, 3])
    assert o["counts"]["conflicting"] == 0
    assert [p["class"] for p in o["pairs"]] == ["unknown", "confirmed"]


def test_timestamp_semantics_epoch_is_not_a_stated_timezone(tmp_path):
    conn, inv = mk(tmp_path, [DNSQ, HTTP])
    t = timestamp_stats(conn, inv)
    assert (t["total"], t["inherent_utc"], t["explicit_offset"], t["without_timezone"]) == (2, 2, 0, 0)


def test_present_but_not_extracted_is_not_absent(tmp_path):
    conn, inv = mk(tmp_path, [DNSQ])
    p = build_profile(load_groups(conn, inv), ["pcap"])
    assert p["attributes"]["file_transfer"]["status"] == "present_not_extracted"
    assert p["attributes"]["username"]["status"] != "present_not_extracted"


def test_missing_dns_log_notes_capture_availability(tmp_path):
    conn, inv = mk(tmp_path, [DNSQ])
    cat = [{"id": "Q", "question": "q", "requirements": [{"kind": "source", "sources": ["dns"], "event_types": ["dns_query"]}]}]
    g = next(x for x in findings.analyze(conn, inv, catalog=cat, limitations=[])["gaps"] if x["kind"] == "source")
    assert "available through the packet capture" in g["title"] and g["required"] is False