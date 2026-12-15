from datetime import datetime, timezone

import pytest
from flask import Flask, g
from werkzeug.exceptions import NotFound

from core import perf
from core.answerability import evaluate_investigation
from core.correlation import run_correlation
from core.shared import answerability
from ui import answerability_page, missing_page


T = datetime(2022, 1, 18, 12, tzinfo=timezone.utc)
SAMPLE = [(T, "apache", "http_request", "192.0.2.1", None, {"url": "/"}),
          (T, "dns", "dns_query", "192.0.2.1", None, {"domain": "test.example"})]


def test_evidence_reused_but_run_and_scope_are_current(build_db):
    conn, inv = build_db(SAMPLE)
    answerability(conn, inv, None)
    run = run_correlation(conn, inv)["run_id"]
    perf._MEM.clear()
    queries = []
    conn.set_trace_callback(queries.append)
    result = answerability(conn, inv, run)
    conn.set_trace_callback(None)
    assert not any("GROUP BY e.source_type" in q for q in queries)
    expected = evaluate_investigation(conn, inv, run)
    for data in (result, expected):
        data.pop("elapsed_seconds")
    assert result == expected
    assert answerability(conn, inv, run, start="2023-01-01")["scope"]["events_in_scope"] == 0


def test_missing_cache_and_both_exports(build_db, monkeypatch):
    conn, inv = build_db(SAMPLE)
    run = run_correlation(conn, inv)["run_id"]
    app = Flask(__name__)
    # Fail immediately if a page tries to reacquire its own cache lock.
    original = perf._lock
    def checked_lock(key):
        lock = original(key)
        assert not lock.locked()
        return lock
    monkeypatch.setattr(perf, "_lock", checked_lock)
    for query, expected in [("", run), ("?run=", None), ("?run=" + str(run), run)]:
        with app.test_request_context("/" + query):
            g.conn, g.inv_id, g.inv_name = conn, inv, "T"
            suff = answerability_page.export().get_json()
            missing = missing_page.export().get_json()
            assert suff["scope"]["run_id"] == missing["scope"]["run_id"] == expected
            assert suff["summary"] == missing["answerability"]["summary"]
            assert "investigation" not in missing_page._analysis()[0]
    with app.test_request_context("/?run=" + str(run)):
        g.conn, g.inv_id, g.inv_name = conn, inv + 1, "other"
        for page in (answerability_page, missing_page):
            with pytest.raises(NotFound):
                page.export()
