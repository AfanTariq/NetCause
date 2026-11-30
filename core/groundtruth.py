"""Ground-truth helpers. AIT labels are used only to score the correlation engine, never by it.

The relationship ground truth is derived by us: a pair is label-consistent when both events are
labelled and share at least one label. This is a defined evaluation method, not an official AIT label.
"""
from bisect import bisect_right
from collections import defaultdict


def load_labels(conn, event_ids):
    out = {}
    ids = list(event_ids)
    for i in range(0, len(ids), 500):
        chunk = ids[i:i + 500]
        marks = ",".join("?" * len(chunk))
        for r in conn.execute(f"SELECT event_id, labels FROM event_labels WHERE event_id IN ({marks})", chunk):
            out[r["event_id"]] = set(r["labels"].split(","))
    return out


def share_label(labels, a_id, b_id):
    la, lb = labels.get(a_id), labels.get(b_id)
    return bool(la and lb and (la & lb))


def truth_pairs(events, labels, window_seconds):
    """events must be sorted by (ts, id). For each labelled event, the next labelled event of every
    other source (within the window) that shares a label."""
    by_type = defaultdict(list)
    for ev in events:
        if ev["id"] in labels:
            by_type[ev["source_type"]].append(ev)
    keys = {t: [(e["ts"], e["id"]) for e in lst] for t, lst in by_type.items()}
    pairs = set()
    for t_a, lst_a in by_type.items():
        for a in lst_a:
            for t_b, lst_b in by_type.items():
                if t_b == t_a:
                    continue
                start = bisect_right(keys[t_b], (a["ts"], a["id"]))
                for b in lst_b[start:]:
                    if b["ts"] - a["ts"] > window_seconds:
                        break
                    if labels[a["id"]] & labels[b["id"]]:
                        pairs.add((a["id"], b["id"]))
                        break
    return pairs


def _ratio(num, den):
    return num / den if den else None


def evaluate(rels, labels, truth, events=None):
    found = {(r["a_id"], r["b_id"]) for r in rels}
    tp = sum(1 for r in rels if share_label(labels, r["a_id"], r["b_id"]))
    fp = len(rels) - tp
    hit = len(truth & found)
    precision = _ratio(tp, len(rels))
    recall = _ratio(hit, len(truth))
    f1 = None
    if precision is not None and recall is not None and (precision + recall) > 0:
        f1 = 2 * precision * recall / (precision + recall)
    by_cat = {}
    for r in rels:
        c = by_cat.setdefault(r["category"], {"relationships": 0, "true_positive": 0})
        c["relationships"] += 1
        c["true_positive"] += int(share_label(labels, r["a_id"], r["b_id"]))
    linked = {i for pair in found for i in pair}
    labelled_in_scope = sum(1 for e in events if e["id"] in labels) if events is not None else None
    return {
        "relationships": len(rels), "tp": tp, "fp": fp, "truth_pairs": len(truth),
        "truth_found": hit, "fn": len(truth) - hit,
        "precision": precision, "recall": recall, "f1": f1, "by_category": by_cat,
        "labelled_events_in_scope": labelled_in_scope,
        "labelled_events_linked": len(linked & set(labels)),
    }


def pct(x):
    return "n/a" if x is None else f"{x * 100:.1f}%"