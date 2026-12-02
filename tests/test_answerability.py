import json
from datetime import datetime, timezone

from core.answerability import PARTIAL, SUPPORTED, UNSUPPORTED, classify, evaluate_investigation
from core.correlation import run_correlation
from core.question_catalog import CORE_QUESTIONS, load_catalog, normalize_catalog
from core.schema import NormalizedEvent
from database import db


def t(s):
    return datetime(2026, 10, 12, 10, 0, s, tzinfo=timezone.utc)


def ev(i, src, etype, ip=None, user=None, dst=None, tz=False, extra=None):
    return NormalizedEvent(timestamp=t(i), source_type=src, event_type=etype, description=etype, raw_evidence="raw",
                           source_file="logs/x.log", source_line=i, source_ip=ip, destination_ip=dst, username=user,
                           tz_assumed=tz, extra=extra or {})


def make_db(tmp_path, events, name="a.db"):
    conn = db.connect(tmp_path / name)
    db.init_db(conn)
    inv = db.get_or_create_investigation(conn, "T")
    file_id = db.register_file(conn, inv, "logs/x.log", "sha", 1, "mixed")
    db.insert_events(conn, inv, file_id, events)
    conn.commit()
    return conn, inv


def q(qid, reqs, **kw):
    return {"id": qid, "question": qid, "requirements": reqs, **kw}


def one(conn, inv, question, **kw):
    res = evaluate_investigation(conn, inv, catalog=[question], **kw)
    return res["questions"][0], res


DNS_REQS = [{"kind": "source", "sources": ["dns"], "event_types": ["dns_query"]},
            {"kind": "attribute", "sources": ["dns"], "field": "extra.domain"},
            {"kind": "attribute", "sources": ["dns"], "field": "source_ip"}]


def test_missing_source_is_unsupported(tmp_path):
    conn, inv = make_db(tmp_path, [ev(1, "apache", "http_request", "1.1.1.1")])
    question, _ = one(conn, inv, q("Q", DNS_REQS[:2]))
    assert question["status"] == UNSUPPORTED
    assert question["supporting_event_ids"] == []
    assert any("dns" in m for m in question["missing_evidence"])


def test_supported_links_events_and_files(tmp_path):
    conn, inv = make_db(tmp_path, [ev(1, "dns", "dns_query", "1.1.1.1", extra={"domain": "a.test"}),
                                   ev(2, "dns", "dns_query", "1.1.1.2", extra={"domain": "b.test"})])
    question, _ = one(conn, inv, q("Q", DNS_REQS))
    assert question["status"] == SUPPORTED
    assert question["supporting_event_ids"] and set(question["supporting_event_ids"]) <= {1, 2}
    assert any(f["filename"] == "x.log" for f in question["source_files"])
    assert question["missing_evidence"] == []


def test_missing_attribute_is_partial(tmp_path):
    conn, inv = make_db(tmp_path, [ev(1, "dns", "dns_query", "1.1.1.1"), ev(2, "dns", "dns_query", "1.1.1.2")])
    question, _ = one(conn, inv, q("Q", DNS_REQS))
    assert question["status"] == PARTIAL
    assert "extra.domain" in " ".join(question["missing_evidence"])
    assert any("parser" in lim for lim in question["limitations"])


def test_attribute_below_coverage_threshold_is_partial(tmp_path):
    events = [ev(1, "dns", "dns_query", "1.1.1.1", extra={"domain": "a.test"})] + \
             [ev(i, "dns", "dns_query", "1.1.1.1") for i in (2, 3, 4)]
    conn, inv = make_db(tmp_path, events)
    question, _ = one(conn, inv, q("Q", DNS_REQS))
    attr = next(r for r in question["requirements"] if r.get("field") != "source_ip" and r["kind"] == "attribute"
                and "extra.domain" in r["required"])
    assert attr["state"] == "partial"
    assert question["status"] == PARTIAL


def test_classify_status_rules():
    m = lambda state, mandatory=True: {"state": state, "mandatory": mandatory}
    assert classify([m("met"), m("met")]) == SUPPORTED
    assert classify([m("met"), m("missing", False)]) == SUPPORTED
    assert classify([m("met"), m("partial")]) == PARTIAL
    assert classify([m("partial")]) == PARTIAL
    assert classify([m("missing"), m("met", False)]) == UNSUPPORTED
    assert classify([m("missing"), m("missing")]) == UNSUPPORTED


def test_score_and_index_are_weighted(tmp_path):
    conn, inv = make_db(tmp_path, [ev(1, "dns", "dns_query", "1.1.1.1"), ev(2, "dns", "dns_query", "1.1.1.2")])
    a = q("A", DNS_REQS[:2])                                   # source met, domain missing -> 0.5
    b = q("B", DNS_REQS[:1], weight=3)                         # fully met -> 1.0
    res = evaluate_investigation(conn, inv, catalog=[a, b])
    assert res["questions"][0]["score"] == 0.5 and res["questions"][1]["score"] == 1.0
    assert res["index"] == 87.5                                # (1 x 0.5 + 3 x 1.0) / 4
    assert (res["summary"][SUPPORTED], res["summary"][PARTIAL]) == (1, 1)
    assert (res["coverage"]["met"], res["coverage"]["total"]) == (2, 3)


def test_sequence_and_timezone(tmp_path):
    reqs = [{"kind": "sequence", "min_sources": 2}, {"kind": "temporal"}]
    assumed = [ev(1, "apache", "http_request", "1.1.1.1", tz=True), ev(2, "dns", "dns_query", "1.1.1.1", tz=True)]
    conn, inv = make_db(tmp_path, assumed)
    question, _ = one(conn, inv, q("Q", reqs))
    assert [r["state"] for r in question["requirements"]] == ["met", "partial"]
    assert question["status"] == PARTIAL
    stated = [ev(1, "apache", "http_request", "1.1.1.1"), ev(2, "dns", "dns_query", "1.1.1.1")]
    conn2, inv2 = make_db(tmp_path, stated, name="b.db")
    assert one(conn2, inv2, q("Q", reqs))[0]["status"] == SUPPORTED


def test_relationship_requirement_needs_a_run(build_db):
    conn, inv = build_db([
        (t(0), "vpn", "vpn_address_assigned", "192.168.130.84", "dmorgan", {"vpn_ip": "10.9.0.6"}),
        (t(5), "apache", "http_request", "10.9.0.6", None, {}),
    ])
    run = run_correlation(conn, inv, window_seconds=300)["run_id"]
    spec = q("Q", [{"kind": "relationship", "categories": ["direct_identifier"]}])
    with_run, _ = one(conn, inv, spec, run_id=run)
    assert with_run["status"] == SUPPORTED and with_run["supporting_event_ids"]
    no_run, _ = one(conn, inv, spec)
    assert no_run["status"] == UNSUPPORTED
    assert any("correlation run" in m for m in no_run["missing_evidence"])


def test_shared_identifier_needs_a_shared_value(tmp_path):
    reqs = [{"kind": "identifier", "fields": ["source_ip"], "min_sources": 2}]
    conn, inv = make_db(tmp_path, [ev(1, "apache", "http_request", "9.9.9.9"), ev(2, "dns", "dns_query", "9.9.9.9")])
    assert one(conn, inv, q("Q", reqs))[0]["status"] == SUPPORTED
    conn2, inv2 = make_db(tmp_path, [ev(1, "apache", "http_request", "9.9.9.9"), ev(2, "dns", "dns_query", "8.8.8.8")],
                          name="b.db")
    assert one(conn2, inv2, q("Q", reqs))[0]["status"] == PARTIAL


def test_any_of_gives_less_credit_to_indirect_evidence(tmp_path):
    reqs = [{"kind": "any_of", "options": [
        {"kind": "attribute", "field": "destination_ip", "sources": ["firewall"], "credit": 1.0},
        {"kind": "attribute", "field": "extra.domain", "sources": ["dns"], "credit": 0.5}]}]
    conn, inv = make_db(tmp_path, [ev(1, "dns", "dns_query", "1.1.1.1", extra={"domain": "a.test"})])
    question, _ = one(conn, inv, q("Q", reqs))
    assert question["status"] == PARTIAL and question["requirements"][0]["score"] == 0.5
    assert len(question["requirements"][0]["options"]) == 2
    conn2, inv2 = make_db(tmp_path, [ev(1, "firewall", "fw_block", "1.1.1.1", dst="10.0.0.5")], name="b.db")
    assert one(conn2, inv2, q("Q", reqs))[0]["status"] == SUPPORTED


def test_catalog_validation_skips_bad_questions():
    good = q("GOOD", [{"kind": "source", "sources": ["dns"]}])
    bad_kind = q("BAD1", [{"kind": "nonsense"}])
    bad_field = q("BAD2", [{"kind": "attribute", "field": "extra.x; DROP TABLE events", "sources": ["dns"]}])
    duplicate = q("GOOD", [{"kind": "source", "sources": ["apache"]}])
    no_requirements = {"id": "BAD3", "question": "x", "requirements": []}
    questions, warnings = normalize_catalog([good, bad_kind, bad_field, duplicate, no_requirements])
    assert [x["id"] for x in questions] == ["GOOD"]
    assert len(warnings) == 4


def test_core_catalog_is_valid_and_evaluates(tmp_path):
    questions, warnings, _ = load_catalog(include_custom=False)
    ids = [x["id"] for x in questions]
    assert warnings == [] and len(ids) == len(set(ids))
    for need in ("Q-CONN-INIT", "Q-DEST", "Q-DOMAIN", "Q-ACCOUNT", "Q-SERVICE", "Q-ASSOC", "Q-SEQ", "Q-SUSPECT"):
        assert need in ids
    conn, inv = make_db(tmp_path, [ev(1, "dns", "dns_query", "1.1.1.1", extra={"domain": "a.test", "qtype": "A"})])
    res = evaluate_investigation(conn, inv, catalog=CORE_QUESTIONS)
    assert res["summary"]["total"] == len(CORE_QUESTIONS)
    assert all(x["status"] in (SUPPORTED, PARTIAL, UNSUPPORTED) for x in res["questions"])
    assert next(x for x in res["questions"] if x["id"] == "Q-DOMAIN")["status"] == SUPPORTED
    assert next(x for x in res["questions"] if x["id"] == "Q-SUSPECT")["status"] == UNSUPPORTED


def test_custom_catalog_file_extends_without_engine_changes(tmp_path):
    path = tmp_path / "custom.json"
    path.write_text(json.dumps({"questions": [
        {"id": "CUSTOM-1", "question": "c", "requirements": [
            {"kind": "source", "sources": ["firewall"], "event_types": ["fw_block"]}]},
        {"id": "Q-HTTP", "question": "dup", "requirements": [{"kind": "source", "sources": ["apache"]}]}]}),
        encoding="utf-8")
    questions, warnings, n_custom = load_catalog(custom_path=path)
    assert "CUSTOM-1" in [x["id"] for x in questions] and n_custom == 1
    assert any("Q-HTTP" in w for w in warnings)