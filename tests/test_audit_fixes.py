from datetime import datetime, timedelta, timezone

from core import findings
from core.coverage import source_coverage
from core.correlation import correlate, load_scope, run_correlation
from core.ordering import classify_sequence
from core.schema import NormalizedEvent
from core.shared import answerability
from core.timestats import timestamp_stats
from database import db
from reports.report_generator import build_report, build_story, story_text, write_pdf
from tools.remove_evidence import remove_file

BASE = datetime(2026, 10, 12, 10, 0, 0, tzinfo=timezone.utc)
DNS_Q = [{"id": "Q", "question": "q", "requirements": [{"kind": "source", "sources": ["dns"]}, {"kind": "attribute", "sources": ["dns"], "field": "extra.domain"}]}]


def mk(tmp_path, rows, name="a.db", extra_files=()):
    conn = db.connect(tmp_path / name)
    db.init_db(conn)
    inv = db.get_or_create_investigation(conn, "T")
    files = {}
    for i, r in enumerate(rows, 1):
        s = r["s"]
        if s not in files:
            files[s] = db.register_file(conn, inv, f"logs/{s}.log", f"sha-{s}", 1, s)
        e = NormalizedEvent(timestamp=r.get("when", BASE + timedelta(seconds=r.get("t", i))), source_type=s, event_type=r.get("e", "x"),
                            description=r.get("d", "d"), raw_evidence=r.get("raw", "raw"), source_file=f"logs/{s}.log", source_line=i,
                            source_ip=r.get("ip"), username=r.get("user"), tz_assumed=r.get("tz", False), extra=r.get("x", {}))
        db.insert_events(conn, inv, files[s], [e])
    for s in extra_files:
        db.register_file(conn, inv, f"logs/{s}.log", f"sha-{s}", 1, s)
    conn.commit()
    return conn, inv


# ---- coverage
def test_independent_periods_are_not_one_gap(tmp_path):
    conn, inv = mk(tmp_path, [{"s": "dns", "when": datetime(2022, 1, 18, 12, tzinfo=timezone.utc)},
                              {"s": "pcap", "when": datetime(2023, 1, 5, 22, tzinfo=timezone.utc)}])
    cov = source_coverage(conn, inv)
    assert len(cov["clusters"]) == 2
    assert all(c["leading_gap_min"] is None and c["trailing_gap_min"] is None for c in cov["sources"])
    assert all(c["status"].startswith("Expected collection period unknown") for c in cov["sources"])
    assert any("independent" in x for x in cov["explanation"])


def test_window_gaps_internal_gaps_and_empty_source(tmp_path):
    rows = [{"s": "dns", "t": 0}, {"s": "dns", "t": 60}, {"s": "dns", "t": 7200}]
    conn, inv = mk(tmp_path, rows, extra_files=("ftp",))
    cov = source_coverage(conn, inv, "2026-10-12T09:00:00.000+00:00", "2026-10-12T13:00:00.000+00:00")
    d = next(c for c in cov["sources"] if c["source"] == "dns")
    assert d["leading_gap_min"] == 60 and d["trailing_gap_min"] == 60 and d["internal_gap_count"] == 1
    assert d["status"] == "Leading gap and Trailing gap" and d["longest_internal_gap_min"] >= 118
    assert next(c for c in cov["sources"] if c["source"] == "ftp")["status"] == "No events in the selected window"


# ---- timestamps
def test_timestamp_stats_scopes_are_labelled_and_consistent(tmp_path):
    conn, inv = mk(tmp_path, [{"s": "dns", "tz": True}, {"s": "dns", "tz": True}, {"s": "apache", "tz": False}])
    all_ = timestamp_stats(conn, inv)
    assert (all_["total"], all_["with_timezone"], all_["without_timezone"], all_["invalid_or_unparseable"]) == (3, 1, 2, 0)
    sub = timestamp_stats(conn, inv, event_ids=[1, 3], label="2 listed events")
    assert (sub["total"], sub["without_timezone"], sub["scope"]) == (2, 1, "2 listed events")
    assert all_["scope"] != sub["scope"]


# ---- correlation
def test_fan_in_cap_roles_scores_and_common_identifier(tmp_path):
    rows = [{"s": "dns", "e": "dns_query", "ip": "192.168.128.4", "t": i} for i in range(6)] + \
           [{"s": "suricata", "e": "ids_alert", "ip": "192.168.128.4", "t": 100}]
    conn, inv = mk(tmp_path, rows)
    ev, st = load_scope(conn, inv), {}
    rels = correlate(ev, 300, stats=st)
    assert st["suppressed_fan_in"] == 3 and sorted(r["a_id"] for r in rels) == [4, 5, 6]
    assert len({(r["a_id"], r["b_id"]) for r in rels}) == len(rels)
    r = next(x for x in rels if x["a_id"] == 6)
    assert "DNS client address" in r["reason"] and "alert source address" in r["reason"] and "Score 30 = 20 shared source IP + 10 within 5 minutes" in r["reason"]
    assert "Does not establish" in r["reason"] and "No record here proves" in r["reason"]
    c = correlate(ev, 300, fan_in_cap=0, common_min_events=3)[0]
    assert c["score"] == 20 and c["common"] == ["source_ip"] and "shared by many" in c["reason"]


def test_categories_stay_distinct(build_db):
    from tests.test_correlation import SCENARIO
    conn, inv = build_db(SCENARIO)
    cats = {r["category"] for r in correlate(load_scope(conn, inv), 600)}
    assert {"single_field", "multi_field"} <= cats


# ---- ordering
def test_ordering_classes(tmp_path):
    conn, inv = mk(tmp_path, [{"s": "dns", "t": 0, "tz": True}, {"s": "dns", "t": 10, "tz": True}, {"s": "suricata", "t": 100}, {"s": "apache", "t": 102}])
    assert [p["class"] for p in classify_sequence(conn, inv, [1, 2, 3, 4])["pairs"]] == ["confirmed", "assumption", "unknown"]
    conn2, inv2 = mk(tmp_path, [{"s": "dns", "t": 100}, {"s": "dns", "t": 10}], name="b.db")
    assert classify_sequence(conn2, inv2, [1, 2])["pairs"][0]["class"] == "conflicting"


# ---- missing evidence
def test_nine_category_classification(tmp_path):
    cat = DNS_Q + [{"id": "Q2", "question": "q2", "requirements": [{"kind": "identifier", "fields": ["extra.session_id"], "min_sources": 2},
                                                                    {"kind": "source", "sources": ["ftp"]}]}]
    conn, inv = mk(tmp_path, [{"s": "dns", "e": "dns_query", "ip": "1.1.1.1", "t": 0}, {"s": "dns", "e": "dns_query", "ip": "1.1.1.1", "t": 7200}], extra_files=("ftp",))
    a = findings.analyze(conn, inv, limitations=[], catalog=cat, start="2026-10-12T09:00:00.000+00:00", end="2026-10-12T13:00:00.000+00:00")
    got = {(g["kind"], g["category"]) for g in a["gaps"]}
    assert ("attribute", "attribute_unavailable") in got and ("identifier", "parser_unsupported") in got
    assert ("source", "no_events_in_window") in got and ("silence", "internal_gap") in got
    assert sum(1 for g in a["gaps"] if g["kind"] == "coverage" and g["category"] == "unexplained_gap") == 2
    assert not any("505" in g["verified"] for g in a["gaps"]) and len(a["counts"]) == 9


# ---- answerability
def test_met_in_aggregate_still_names_weak_source(tmp_path):
    rows = [{"s": "apache", "ip": "1.1.1.1"} for _ in range(99)] + [{"s": "pcap"}]
    conn, inv = mk(tmp_path, rows)
    q = [{"id": "Q", "question": "q", "requirements": [{"kind": "attribute", "sources": ["apache", "pcap"], "field": "source_ip"}]}]
    from core.answerability import evaluate_investigation
    r = evaluate_investigation(conn, inv, catalog=q)["questions"][0]
    assert r["status"] == "Supported" and any("pcap" in n for n in r["requirements"][0]["notes"])


# ---- report and consistency
def test_report_is_clean_and_consistent(tmp_path):
    rows = [{"s": "dns", "e": "dns_query", "ip": "10.0.0.5", "t": 0, "tz": True, "x": {"domain": "a.test"}},
            {"s": "suricata", "e": "ids_alert", "ip": "10.0.0.5", "t": 30, "x": {"signature": "s"}},
            {"s": "apache", "e": "http_request", "ip": "10.0.0.5", "t": 40, "x": {"url": "/"}}]
    conn, inv = mk(tmp_path, rows)
    run = run_correlation(conn, inv, window_seconds=300)["run_id"]
    rep = build_report(conn, inv, "T", run)
    text = story_text(build_story(rep))
    assert "{'" not in text and "Executive Summary" in text and "Appendix E" in text
    assert rep["events_total"] == 3 == rep["timestamps"]["total"] and sum(rep["events_by_source"].values()) == 3
    assert rep["sufficiency_summary"]["Supported"] == answerability(conn, inv, run)["summary"]["Supported"]
    assert "pcap" not in rep["events_by_source"]
    out = tmp_path / "r.pdf"
    write_pdf(rep, str(out))
    assert out.stat().st_size > 2000


def test_remove_evidence_cascades_and_logs(tmp_path):
    rows = [{"s": "dns", "e": "dns_query", "ip": "10.0.0.5", "t": 0}, {"s": "pcap", "e": "flow", "ip": "10.0.0.5", "t": 5}]
    conn, inv = mk(tmp_path, rows)
    run_correlation(conn, inv)
    dry = remove_file(conn, inv, filename="pcap.log")
    assert dry["events"] == 1 and not dry["applied"] and conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 2
    done = remove_file(conn, inv, filename="pcap.log", apply=True, reason="test")
    assert done["applied"] and conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 1
    assert conn.execute("SELECT COUNT(*) FROM relationships").fetchone()[0] == 0
    assert conn.execute("SELECT events_removed FROM evidence_removals").fetchone()[0] == 1