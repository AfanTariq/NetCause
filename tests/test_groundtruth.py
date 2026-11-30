from datetime import datetime, timezone

from core.correlation import correlate, load_scope
from core.groundtruth import evaluate, load_labels, truth_pairs


def t(m, s):
    return datetime(2026, 10, 12, 10, m, s, tzinfo=timezone.utc)


def test_precision_and_recall_from_labels(build_db):
    conn, inv = build_db([
        (t(0, 0), "vpn", "vpn_connect", None, None, {}),          # 1, labelled
        (t(0, 10), "dns", "dns_query", None, None, {}),           # 2, labelled
        (t(0, 20), "apache", "http_request", None, None, {}),     # 3, not labelled
    ])
    conn.execute("INSERT INTO event_labels (event_id, labels) VALUES (1, 'foothold'), (2, 'foothold')")
    conn.commit()
    events = load_scope(conn, inv)
    labels = load_labels(conn, [1, 2, 3])
    truth = truth_pairs(events, labels, 300)
    assert truth == {(1, 2)}
    rels = correlate(events, 300)            # VPN anchor links to the first DNS and first Apache event
    m = evaluate(rels, labels, truth, events)
    assert (m["relationships"], m["tp"], m["fp"]) == (2, 1, 1)
    assert m["precision"] == 0.5 and m["recall"] == 1.0