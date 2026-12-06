"""Shared, cached results so every page and the PDF show the same numbers."""
from core.answerability import evaluate_investigation
from core.timestats import timestamp_stats  # noqa: F401  (re-exported)

_CACHE = {}


def _stamp(conn, inv, run_id):
    e = conn.execute("SELECT MAX(id), COUNT(*) FROM events WHERE investigation_id = ?", (inv,)).fetchone()
    r = conn.execute("SELECT COUNT(*) FROM relationships WHERE run_id = ?", (run_id,)).fetchone()[0] if run_id else 0
    return (e[0], e[1], r)


def answerability(conn, inv, run_id=None, start=None, end=None):
    key = (inv, run_id, start, end, _stamp(conn, inv, run_id))
    if key not in _CACHE:
        if len(_CACHE) >= 8:
            _CACHE.pop(next(iter(_CACHE)))
        _CACHE[key] = evaluate_investigation(conn, inv, run_id, start, end)
    return _CACHE[key]