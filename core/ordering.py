"""Ordering classes for a sequence of events, built on the partial-order engine. No timestamp is invented."""
from core import timeintegrity as ti
from core.partial_order import build

TEXT = {"confirmed": "Confirmed ordering", "assumption": "Assumption-dependent ordering",
        "unknown": "Unknown ordering", "conflicting": "Conflicting ordering"}


def classify_sequence(conn, inv, ids, tol=5.0, file_reliable=None):
    evs = ti.po_events(conn, inv, ids=list(ids))
    po = build(evs, tol=tol, file_reliable=file_reliable or {}, max_events=max(len(evs), 1), with_relation=True)
    nodes, before = {n["id"]: n for n in po["nodes"]}, po["before"]
    comp = {i: k for k, c in enumerate(po["conflicts"]) for i in c["events"]}
    seq = sorted(evs, key=lambda e: (e["ts"] is None, e["ts"] or 0, e["file"] or 0, e["line"], e["id"]))
    rows = []
    for a, b in zip(seq, seq[1:]):
        na, nb, key = nodes[a["id"]], nodes[b["id"]], (a["id"], b["id"])
        tie = a["ts"] is not None and a["ts"] == b["ts"]
        if a["id"] in comp and comp[a["id"]] == comp.get(b["id"]):
            cls, why = "conflicting", "The ordering evidence for these events contradicts itself (for example file order against timestamps)."
        elif key in before:
            if na["group"] == nb["group"]:
                cls, why = "confirmed", ("Same source and file: the order follows the file's record order"
                                          + (" (timestamps are equal, so only file order decides)." if tie else " and its timestamps."))
            elif na["tz_assumed"] or nb["tz_assumed"]:
                cls, why = "assumption", "Different sources. At least one log has no timezone, so the order holds only if UTC was the right assumption."
            else:
                cls, why = "confirmed", "Different sources with stated timezones and timestamps further apart than the tolerance."
        elif (b["id"], a["id"]) in before and not tie:
            cls, why = "conflicting", "The evidence places the second event before the first although its timestamp is later."
        elif a["file"] == b["file"] and a["line"] == b["line"]:
            cls, why = "unknown", "Both records were derived from the same packet. The capture records no order between them."
        else:
            cls, why = "unknown", ("Timestamps are equal and nothing else orders them." if tie else
                                   f"No ordering evidence: timestamps are within the {tol:g} s tolerance, or an event has no usable timestamp.")
        rows.append({"a": a["id"], "b": b["id"], "class": cls, "label": TEXT[cls], "reason": why})
    counts = {k: sum(1 for r in rows if r["class"] == k) for k in TEXT}
    return {"pairs": rows, "counts": counts, "stats": po["stats"], "notes": po["notes"], "conflicts": po["conflicts"]}