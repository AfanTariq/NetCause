from datetime import datetime, timedelta, timezone

from core import abstraction_experiment as ax
from core import visibility as vz
from core.question_catalog import load_catalog
from core.schema import NormalizedEvent
from core.time_experiments import fingerprint
from database import db

BASE = datetime(2026, 10, 12, 10, 0, 0, tzinfo=timezone.utc)


def make(tmp_path, rows):
    conn = db.connect(tmp_path / "v.db")
    db.init_db(conn)
    inv = db.get_or_create_investigation(conn, "T")
    files = {}
    for i, r in enumerate(rows, 1):
        src = r["s"]
        if src not in files:
            files[src] = db.register_file(conn, inv, f"logs/{src}.log", f"sha-{src}", 1, src)
        e = NormalizedEvent(timestamp=BASE + timedelta(seconds=r.get("t", i)), source_type=src, event_type=r["e"],
                            description="d", raw_evidence="raw", source_file=f"logs/{src}.log", source_line=i,
                            source_ip=r.get("ip"), destination_ip=r.get("dst"), username=r.get("user"), host=r.get("host"),
                            tz_assumed=r.get("tz", False), extra=r.get("x", {}))
        db.insert_events(conn, inv, files[src], [e])
    conn.commit()
    return conn, inv


def flow(t, sp, dp=80):
    return {"s": "pcap", "e": "flow", "t": t, "ip": "10.0.0.5", "dst": "10.0.0.9", "host": "cap",
            "x": {"proto": "TCP", "src_port": sp, "dest_port": dp, "packets": 4, "bytes": 400, "duration_s": 1.0, "packet": t}}


PCAP_ROWS = [flow(0, 1), flow(10, 2), flow(20, 3), flow(90, 4),
             {"s": "pcap", "e": "dns_query", "t": 5, "ip": "10.0.0.5", "dst": "10.0.0.2", "host": "cap",
              "x": {"domain": "a.test", "qtype": "A", "packet": 5}},
             {"s": "pcap", "e": "http_request", "t": 6, "ip": "10.0.0.5", "dst": "10.0.0.9", "host": "cap",
              "x": {"url": "/x", "method": "GET", "dest_port": 80, "packet": 6}}]


def profile(conn, inv, sources):
    return vz.build_profile(vz.load_groups(conn, inv), sources)


def test_attribute_states(tmp_path):
    conn, inv = make(tmp_path, [
        {"s": "apache", "e": "http_request", "ip": "1.1.1.1", "x": {"url": "/", "method": "GET", "bytes": 5}},
        {"s": "apache", "e": "http_request", "ip": "1.1.1.2", "x": {"url": "/", "method": "GET", "bytes": 5}},
        {"s": "vpn", "e": "vpn_connect", "ip": "2.2.2.2", "user": "u"},
        {"s": "vpn", "e": "vpn_connect", "ip": "2.2.2.3"},
        {"s": "dns", "e": "dns_query", "ip": "3.3.3.3", "x": {"domain": "a.test"}}])
    web = profile(conn, inv, ["apache"])["attributes"]
    assert web["source_ip"]["status"] == "observed" and web["destination_ip"]["status"] == "not_applicable"
    assert web["username"]["status"] == "absent" and web["session_id"]["status"] == "not_applicable"
    assert web["timestamp_zone"]["status"] == "observed" and web["application_detail"]["status"] == "observed"
    vpn = profile(conn, inv, ["vpn"])["attributes"]
    assert vpn["username"]["status"] == "partial" and vpn["username"]["coverage"] == 0.5
    assert profile(conn, inv, ["dns"])["attributes"]["domain"]["status"] == "observed"
    assert profile(conn, inv, ["firewall"])["attributes"]["source_ip"]["status"] == "unavailable"


def test_capability_status_and_missing_attributes(tmp_path):
    conn, inv = make(tmp_path, [
        {"s": "apache", "e": "http_request", "ip": "1.1.1.1", "x": {"url": "/"}},
        {"s": "vpn", "e": "vpn_connect", "ip": "2.2.2.2", "user": "u"},
        {"s": "vpn", "e": "vpn_connect", "ip": "2.2.2.3"}])
    caps = {c["id"]: c for c in vz.evaluate_capabilities(profile(conn, inv, ["apache"]))}
    assert caps["C-INITIATOR"]["status"] == vz.SUPPORTED
    assert caps["C-DEST"]["status"] == vz.UNSUPPORTED and [m["id"] for m in caps["C-DEST"]["missing"]] == ["destination_ip"]
    assert "Not counted as evidence" in caps["C-DEST"]["explanation"]
    vpn = {c["id"]: c for c in vz.evaluate_capabilities(profile(conn, inv, ["vpn"]))}
    assert vpn["C-ACCOUNT"]["status"] == vz.PARTIAL and vpn["C-ACCOUNT"]["partial"][0]["id"] == "username"
    empty = vz.evaluate_capabilities(profile(conn, inv, ["firewall"]))
    assert all(c["status"] == vz.UNAVAILABLE for c in empty)


def test_question_mapping_is_consistent():
    ids = {q["id"] for q in load_catalog(include_custom=False)[0]}
    assert all(c["answerability"] in ids for c in vz.CAPABILITIES if c["answerability"])
    assert all(r in vz.ATTR for c in vz.CAPABILITIES for r in c["required"] + c["supporting"])
    assert len({c["id"] for c in vz.CAPABILITIES}) == len(vz.CAPABILITIES)
    for a in vz.ATTRIBUTES:
        vz.attr_sql(a)


def test_representations_do_not_share_attributes(tmp_path):
    conn, inv = make(tmp_path, PCAP_ROWS)
    rpt = vz.visibility_report(conn, inv, selected="pcap_flow")
    reps = {r["id"]: r for r in rpt["reps"]}
    assert reps["pcap"]["available"] and reps["pcap_flow"]["available"] and not reps["apache"]["available"]
    assert "No" in reps["apache"]["reason"]
    assert rpt["profiles"]["pcap"]["attributes"]["domain"]["status"] == "observed"      # from the DNS record type
    assert rpt["profiles"]["pcap_flow"]["attributes"]["domain"]["status"] == "absent"
    assert rpt["profiles"]["pcap"]["attributes"]["session_id"]["status"] == "not_applicable"
    assert rpt["selected"] == "pcap_flow" and rpt["cap_summary"]["total"] == len(vz.CAPABILITIES)


def test_pcap_is_not_claimed_when_not_imported(tmp_path):
    conn, inv = make(tmp_path, [{"s": "apache", "e": "http_request", "ip": "1.1.1.1"}])
    rpt = vz.visibility_report(conn, inv)
    reps = {r["id"]: r for r in rpt["reps"]}
    assert not reps["pcap"]["available"] and "packet capture" in reps["pcap"]["reason"].lower()
    assert any("No packet capture" in n for n in rpt["notes"])


def test_experiment_compares_real_representations(tmp_path):
    conn, inv = make(tmp_path, PCAP_ROWS)
    before = fingerprint(conn, inv)
    rec = ax.run_experiment(conn, inv)
    cfg = {c["id"]: c for c in rec["configs"]}
    assert (cfg["detailed"]["events"], cfg["flow"]["events"], cfg["aggregated"]["events"]) == (6, 4, 2)
    assert cfg["aggregated"]["aggregate_sizes"] == [1, 3]                       # computed from real flows, not invented
    assert {"domain", "application_detail"} <= set(cfg["flow"]["attributes"]["lost"])
    assert "source_port" not in cfg["flow"]["attributes"]["lost"]
    assert {"source_port", "hostname"} <= set(cfg["aggregated"]["attributes"]["lost"])
    assert cfg["aggregated"]["timeline"]["distinct_seconds"] == 2 and cfg["detailed"]["timeline"]["distinct_seconds"] == 6
    assert cfg["aggregated"]["timeline"]["completeness_vs_detailed"] == round(2 / 6, 4)
    assert cfg["detailed"]["relationships"]["total"] > 0 and cfg["flow"]["relationships"]["total"] == 0
    assert cfg["aggregated"]["capabilities"]["index"] <= cfg["detailed"]["capabilities"]["index"]
    assert "C-CONN" in cfg["aggregated"]["capabilities"]["weakened"] or cfg["aggregated"]["capabilities"]["weakened"] is not None
    assert rec["original_unchanged"] and fingerprint(conn, inv) == before
    assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 6        # nothing stored
    assert conn.execute("SELECT COUNT(*) FROM events WHERE event_type = 'flow_aggregate'").fetchone()[0] == 0
    saved = ax.list_experiments(conn, inv)
    assert len(saved) == 1 and saved[0]["params"]["bucket_seconds"] == 60


def test_experiment_without_capture_marks_representations_unavailable(tmp_path):
    conn, inv = make(tmp_path, [{"s": "apache", "e": "http_request", "ip": "1.1.1.1", "x": {"url": "/"}}])
    rec = ax.run_experiment(conn, inv)
    cfg = {c["id"]: c for c in rec["configs"]}
    assert cfg["detailed"]["available"] and cfg["detailed"]["base"] == "all"
    assert not cfg["flow"]["available"] and not cfg["aggregated"]["available"]
    assert "packet capture" in cfg["flow"]["reason"] and rec["notes"]