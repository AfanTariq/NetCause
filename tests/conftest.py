import pytest

from core.schema import NormalizedEvent
from database import db


@pytest.fixture
def build_db(tmp_path):
    """build_db(specs) -> (conn, investigation_id).
    Each spec is (timestamp, source_type, event_type, source_ip, username, extra).
    Event ids equal the 1-based position in specs."""
    def _build(specs):
        conn = db.connect(tmp_path / "t.db")
        db.init_db(conn)
        inv = db.get_or_create_investigation(conn, "T")
        file_id = db.register_file(conn, inv, "x.log", "sha", 1, "mixed")
        events = [
            NormalizedEvent(timestamp=ts, source_type=src, event_type=etype,
                            description=f"{etype} {ip}", raw_evidence="raw",
                            source_file="x.log", source_line=i, source_ip=ip,
                            username=user, extra=extra or {})
            for i, (ts, src, etype, ip, user, extra) in enumerate(specs, start=1)
        ]
        db.insert_events(conn, inv, file_id, events)
        conn.commit()
        return conn, inv
    return _build