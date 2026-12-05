from datetime import datetime, timedelta, timezone

import pytest

from core import missing_experiments as mx
from core.correlation import run_correlation
from core.integrity import sha256_file
from core.missing_context import analyze, normalize_limitations
from core.schema import NormalizedEvent
from core.time_experiments import fingerprint
from database import db

BASE = datetime(2026, 10, 12, 10, 0, 0, tzinfo=timezone.utc)


def make(tmp_path, rows, path=None, sha="sha", name="m.db"):
    conn = db.connect(tmp_path / name)
    db.init_db(conn)
    inv = db.get_or_create_investigation(conn, "T")
    files = {}
    for i, r in enumerate(rows, 1):
        s = r["s"]
        if s not in files:
                    files[s] = db.register_file(conn, inv, path or f"logs/{s}.log", sha if path else f"{sha}-{s}", 1, s)
        e = NormalizedEvent(timestamp=BASE + timedelta(seconds=r["t"]), source_type=s, event_type=r.get("e", "x"), description="d",
                            raw_evidence="raw", source_file=f"logs/{s}.log", source_line=i, source_ip=r.get("ip"),
                            username=r.get("user"), tz_assumed=False, extra=r.get("x", {}))
        db.insert_events(conn, inv, files[s], [e])
    conn.commit()
    return conn, inv


def q(reqs, qid="Q-A"):
    return [{"id": qid, "question": "q", "requirements": reqs}]


DNS_Q = q([{"kind": "source", "sources": ["dns"]}, {"kind": "attribute", "sources": ["dns"], "field": "extra.domain"}])
APACHE = {"s": "apache", "t": 0, "e": "http_request", "ip": "10.0.0.5"}
DNS = lambda t, **k: {"s": "dns", "t": t, "e": "dns_query", "ip": "10.0.0.5", "x": {"domain": "a.test"}, **k}


def gaps(a, **kw):
    return [g for g in a["gaps"] if all(g.get(k) == v for k, v in kw.items())]


def test_missing_source_gap_and_impact_on_question(tmp_path):
    conn, inv = make(tmp_path, [APACHE])
    a = analyze(conn, inv, catalog=DNS_Q)
    g = gaps(a, category="source_not_supplied", source="dns")[0]
    assert "No dns events" in g["verified"] and g["questions"][0]["id"] == "Q-A" and g["questions"][0]["status"] == "Unsupported"
    assert any(r["source"] == "dns" and not r["imported"] for r in g["resolvers"])
    assert a["questions"][0]["gaps"][0]["category"] == "source_not_supplied"
    assert next(s for s in a["inventory"] if s["source"] == "dns")["status"] == "not_supplied"
    assert not gaps(a, category="source_not_supplied", source="apache")


def test_missing_attribute_gap_and_relationship_impact(tmp_path):
    conn, inv = make(tmp_path, [APACHE, {"s": "dns", "t": 10, "e": "dns_query", "ip": "10.0.0.5"}])
    run = run_correlation(conn, inv, window_seconds=300)["run_id"]
    a = analyze(conn, inv, run, catalog=DNS_Q)
    g = gaps(a, category="attribute_unavailable", kind="attribute")[0]
    assert g["field"] == "extra.domain" and g["coverage"] == 0.0 and "0 of 1" in g["verified"]
    assert g["relationships"]["count"] == 1 and "dns" in g["relationships"]["text"]
    assert g["questions"][0]["status"] == "Partially supported"
    assert {r["source"] for r in g["resolvers"]} >= {"pcap"}
    assert not gaps(analyze(conn, inv, run, catalog=q([{"kind": "source", "sources": ["dns"]}])), category="attribute_unavailable")


def test_unexplained_gap_is_not_called_deletion(tmp_path):
    conn, inv = make(tmp_path, [DNS(0), DNS(60), DNS(7200), {"s": "apache", "t": 3600, "e": "http_request", "ip": "9.9.9.9"}])
    a = analyze(conn, inv, catalog=DNS_Q, limitations=[])
    g = gaps(a, category="unexplained_gap", kind="silence", source="dns")[0]
    assert g["minutes"] == 119 and "apache" in g["verified"] and "not evidence of deletion" in g["unknown"]
    assert "delet" not in g["verified"].lower()


def test_documented_retention_reclassifies_overlapping_gap(tmp_path):
    conn, inv = make(tmp_path, [DNS(0), DNS(60), DNS(7200)])
    lim, warn = normalize_limitations([{"id": "L1", "kind": "retention", "source": "dns", "description": "7 day retention",
                                        "to": "2026-10-12 11:30", "documented_by": "admin"}])
    assert warn == []
    a = analyze(conn, inv, catalog=DNS_Q, limitations=lim)
    sil = gaps(a, kind="silence", source="dns")
    assert sil and all(g["category"] == "documented_retention" for g in sil)
    doc = gaps(a, kind="limitation")[0]
    assert "cannot verify" in doc["assumed"] and "admin" in doc["verified"]


def test_incomplete_coverage_is_detected(tmp_path):
    conn, inv = make(tmp_path, [{"s": "apache", "t": 0, "e": "http_request", "ip": "1.1.1.1"},
                                {"s": "apache", "t": 7200, "e": "http_request", "ip": "1.1.1.1"}, DNS(0), DNS(60)])
    a = analyze(conn, inv, catalog=DNS_Q, limitations=[])
    g = gaps(a, kind="coverage", source="dns")
    assert g and g[0]["category"] == "unexplained_gap" and g[0]["minutes"] >= 118


def test_hash_discrepancy_is_verified_not_assumed(tmp_path):
    f = tmp_path / "x.log"
    f.write_bytes(b"abc")
    conn, inv = make(tmp_path, [DNS(0)], path=str(f), sha="0" * 64)
    a = analyze(conn, inv, catalog=DNS_Q, verify_hashes=True, limitations=[])
    assert gaps(a, category="integrity_discrepancy", kind="hash") and a["hash_check"]["mismatched"] == 1
    conn2, inv2 = make(tmp_path, [DNS(0)], path=str(f), sha=sha256_file(f), name="b.db")
    b = analyze(conn2, inv2, catalog=DNS_Q, verify_hashes=True, limitations=[])
    assert not gaps(b, kind="hash") and b["hash_check"]["matched"] == 1
    assert analyze(conn, inv, catalog=DNS_Q, limitations=[])["hash_check"]["checked"] == 0


def test_limitation_validation_skips_bad_entries():
    ok, warn = normalize_limitations([{"id": "A", "kind": "collection", "source": "dns", "description": "d"},
                                      {"id": "B", "kind": "nonsense", "source": "dns", "description": "d"},
                                      {"id": "C", "kind": "retention", "source": "dns", "description": "d", "to": "not a time"}])
    assert [x["id"] for x in ok] == ["A"] and len(warn) == 2


ROWS = [APACHE, DNS(10), DNS(20), DNS(3600), DNS(7200)]


def test_remove_source_experiment(tmp_path):
    conn, inv = make(tmp_path, ROWS)
    before, n = fingerprint(conn, inv), conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    r = mx.run_experiment(conn, inv, "remove_source", "dns", catalog=DNS_Q)
    assert r["affected"]["count"] == 4 and r["original_unchanged"] and fingerprint(conn, inv) == before
    assert r["baseline"]["question_status"]["Q-A"] == "Supported" and r["after"]["question_status"]["Q-A"] == "Unsupported"
    assert r["comparison"]["questions_changed"][0]["id"] == "Q-A"
    assert any(g["category"] == "source_not_supplied" for g in r["comparison"]["new_gaps"])
    assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == n
    assert len(mx.list_experiments(conn, inv)) == 1


def test_remove_records_is_reproducible(tmp_path):
    conn, inv = make(tmp_path, ROWS)
    p = {"fraction": 0.5, "seed": 4}
    a = mx.run_experiment(conn, inv, "remove_records", "dns", p, catalog=DNS_Q, save=False)
    b = mx.run_experiment(conn, inv, "remove_records", "dns", p, catalog=DNS_Q, save=False)
    assert a["affected"]["sample_ids"] == b["affected"]["sample_ids"] and a["affected"]["count"] == 2


def test_remove_attribute_and_simulated_limitations(tmp_path):
    conn, inv = make(tmp_path, ROWS)
    r = mx.run_experiment(conn, inv, "remove_attribute", "dns", {"field": "extra.domain"}, catalog=DNS_Q, save=False)
    assert r["after"]["question_status"]["Q-A"] == "Partially supported"
    assert any(g["category"] == "attribute_unavailable" for g in r["comparison"]["new_gaps"])
    t = mx.run_experiment(conn, inv, "retention_limit", "dns", {"hours": 1}, catalog=DNS_Q, save=False)
    assert t["affected"]["count"] == 2 and t["simulated_limitation"]["kind"] == "retention"
    assert any(g["category"] == "documented_retention" for g in t["after"]["gaps"]) and t["original_unchanged"]
    c = mx.run_experiment(conn, inv, "collection_limit", "dns", {"event_types": ["other_type"]}, catalog=DNS_Q, save=False)
    assert c["affected"]["count"] == 4 and c["simulated_limitation"]["kind"] == "collection"


def test_experiment_refuses_to_simulate_missing_source(tmp_path):
    conn, inv = make(tmp_path, ROWS)
    with pytest.raises(ValueError, match="nothing is simulated|Nothing is simulated"):
        mx.run_experiment(conn, inv, "remove_source", "ftp", catalog=DNS_Q, save=False)
    with pytest.raises(ValueError):
        mx.run_experiment(conn, inv, "remove_source", "dns; DROP", catalog=DNS_Q, save=False)