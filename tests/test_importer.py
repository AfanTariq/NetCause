from core.importer import import_evidence_file
from database import db

APACHE = (
    '10.10.5.20 - - [12/Oct/2026:10:03:05 +0000] "GET /admin HTTP/1.1" 200 1534 "-" "Mozilla/5.0"\n'
    "not a log line\n"
)


def make_conn(tmp_path):
    conn = db.connect(tmp_path / "test.db")
    db.init_db(conn)
    return conn, db.get_or_create_investigation(conn, "T")


def test_import_then_duplicate_is_skipped(tmp_path):
    log = tmp_path / "access.log"
    log.write_text(APACHE, encoding="utf-8")
    conn, inv = make_conn(tmp_path)

    first = import_evidence_file(conn, inv, log, year=2026)
    assert first["status"] == "imported"
    assert first["events"] == 1
    assert first["lines_unrecognized"] == 1

    second = import_evidence_file(conn, inv, log, year=2026)
    assert second["status"] == "skipped_duplicate"

    rows = db.fetch_events(conn, inv)
    assert len(rows) == 1
    assert rows[0]["raw_evidence"].startswith("10.10.5.20")  # original line preserved
    assert rows[0]["source_line"] == 1
    conn.close()


def test_unknown_format_is_not_imported(tmp_path):
    log = tmp_path / "mystery.txt"
    log.write_text("hello world\nanother line\n", encoding="utf-8")
    conn, inv = make_conn(tmp_path)
    assert import_evidence_file(conn, inv, log, year=2026)["status"] == "unsupported"
    assert db.list_evidence_files(conn, inv) == []
    conn.close()