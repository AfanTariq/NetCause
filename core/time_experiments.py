"""Controlled timestamp experiments on an in-memory working copy.

The investigation's evidence is only read. Offsets and missing timestamps are applied to a copy, the same
analysis is run on baseline and perturbed copies, and a fingerprint of the original evidence is taken before
and after to show it was not modified. Parameters, seed, affected events and results are recorded.
"""
import hashlib
import json
import random
import sqlite3
from datetime import datetime, timedelta

from core.partial_order import build
from core.timeintegrity import (NAME_RE, clean_params, ensure_tables, file_reliability, po_events,
                                run_analysis)
from database.db import SCHEMA_PATH


def fingerprint(conn, inv, start=None, end=None):
    sql, params = ("SELECT id, timestamp, raw_evidence, source_file, source_line FROM events "
                   "WHERE investigation_id = ?"), [inv]
    if start:
        sql += " AND timestamp >= ?"
        params.append(start)
    if end:
        sql += " AND timestamp <= ?"
        params.append(end)
    h, n = hashlib.sha256(), 0
    for r in conn.execute(sql + " ORDER BY id", params):
        h.update(f"{r[0]}|{r[1]}|{r[3]}|{r[4]}|".encode())
        h.update((r[2] or "").encode("utf-8", "replace"))
        n += 1
    return {"events": n, "sha256": h.hexdigest()}


def _copy_table(src, dst, table, where, params):
    cur = src.execute(f"SELECT * FROM {table} WHERE {where}", params)
    cols = [d[0] for d in cur.description]
    sql = f"INSERT INTO {table} ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})"
    while True:
        rows = cur.fetchmany(5000)
        if not rows:
            break
        dst.executemany(sql, [tuple(r) for r in rows])


def make_working_copy(conn, inv, start=None, end=None):
    schema = SCHEMA_PATH.read_text(encoding="utf-8")
    ddl = schema.replace("timestamp TEXT NOT NULL,", "timestamp TEXT,")
    if ddl == schema:
        raise RuntimeError("Could not make the copy's timestamp column nullable. Check database/schema.sql.")
    wc = sqlite3.connect(":memory:")
    wc.row_factory = sqlite3.Row
    wc.executescript(ddl)
    wc.execute("PRAGMA foreign_keys = ON")
    ensure_tables(wc)
    _copy_table(conn, wc, "investigations", "id = ?", [inv])
    _copy_table(conn, wc, "evidence_files", "investigation_id = ?", [inv])
    where, params = "investigation_id = ?", [inv]
    if start:
        where += " AND timestamp >= ?"
        params.append(start)
    if end:
        where += " AND timestamp <= ?"
        params.append(end)
    _copy_table(conn, wc, "events", where, params)
    wc.commit()
    return wc


def _shift(ts, seconds):
    return (datetime.fromisoformat(ts) + timedelta(seconds=seconds)).isoformat(timespec="milliseconds")


def _affected_ids(wc, inv, source, host):
    sql, params = ("SELECT id FROM events WHERE investigation_id = ? AND source_type = ? AND timestamp IS NOT NULL"), [inv, source]
    if host:
        sql += " AND host = ?"
        params.append(host)
    return sql, params


def apply_offset(wc, inv, source, host, seconds):
    sql, params = _affected_ids(wc, inv, source, host)
    rows = wc.execute(sql.replace("SELECT id", "SELECT id, timestamp") + " ORDER BY id", params).fetchall()
    wc.executemany("UPDATE events SET timestamp = ? WHERE id = ?", [(_shift(r["timestamp"], seconds), r["id"]) for r in rows])
    wc.commit()
    return [r["id"] for r in rows]


def apply_missing(wc, inv, source, host, fraction, seed):
    sql, params = _affected_ids(wc, inv, source, host)
    ids = [r["id"] for r in wc.execute(sql + " ORDER BY id", params)]
    k = int(round(fraction * len(ids)))
    chosen = sorted(random.Random(seed).sample(ids, k)) if k else []
    wc.executemany("UPDATE events SET timestamp = NULL WHERE id = ?", [(i,) for i in chosen])
    wc.commit()
    return chosen


def _po(wc, inv, summary, p, limit, ids):
    events = po_events(wc, inv, None, None, limit, ids)
    return build(events, tol=p["cross_tolerance_s"], file_reliable={int(k): v["reliable"] for k, v in summary["files"].items()},
                 max_events=max(limit, len(events)), with_relation=True)


def _offset_recovery(base, after, host, seconds):
    out = []
    for ob in after["offsets"]:
        if host not in (ob["host"], ob["reference_host"]):
            continue
        prior = next((o for o in base["offsets"] if (o["host"], o["reference_host"], o["rule"]) ==
                      (ob["host"], ob["reference_host"], ob["rule"])), None)
        exp = seconds if ob["host"] == host else -seconds
        row = {"host": ob["host"], "reference_host": ob["reference_host"], "expected_change": exp,
               "baseline_status": prior["status"] if prior else None, "after_status": ob["status"],
               "baseline_offset": prior["offset_seconds"] if prior else None, "after_offset": ob["offset_seconds"],
               "recovered_change": None, "error": None}
        if prior and prior["status"] == "accepted" and ob["status"] == "accepted":
            rec = ob["offset_seconds"] - prior["offset_seconds"]
            row["recovered_change"], row["error"] = round(rec, 3), round(abs(rec - exp), 3)
        out.append(row)
    return out


def _trim(s):
    return {"events": s["events"], "counts": s["counts"], "missing_timestamps": s["missing_timestamps"],
            "offsets": [{k: o[k] for k in ("host", "reference_host", "status", "offset_seconds", "pairs", "candidates", "reason")}
                        for o in s["offsets"]],
            "unreliable_files": [v["filename"] for v in s["files"].values() if not v["reliable"]]}


def run_experiment(conn, inv, kind, source, host=None, seconds=0.0, fraction=0.0, seed=1, start=None, end=None,
                   params=None, po_limit=300, save=True, max_events=250000):
    if kind not in ("offset", "missing"):
        raise ValueError("kind must be 'offset' or 'missing'")
    if not NAME_RE.match(source or ""):
        raise ValueError("source must be a simple name such as dns")
    if kind == "missing" and not (0 < fraction <= 1):
        raise ValueError("fraction must be above 0 and at most 1")
    ensure_tables(conn)
    sql, prm = "SELECT COUNT(*) FROM events WHERE investigation_id = ?", [inv]
    if start:
        sql, prm = sql + " AND timestamp >= ?", prm + [start]
    if end:
        sql, prm = sql + " AND timestamp <= ?", prm + [end]
    if conn.execute(sql, prm).fetchone()[0] > max_events:
        raise ValueError(f"More than {max_events} events in scope. Set a start and end time.")
    before = fingerprint(conn, inv, start, end)
    wc = make_working_copy(conn, inv, start, end)
    try:
        p = clean_params(dict(params or {}, verify_sample=0))
        base = run_analysis(wc, inv, None, None, p)
        base_po = _po(wc, inv, base, p, po_limit, None)
        ids_used = [x["id"] for x in base_po["nodes"]]
        affected = apply_offset(wc, inv, source, host, seconds) if kind == "offset" else \
            apply_missing(wc, inv, source, host, fraction, seed)
        after = run_analysis(wc, inv, None, None, p)
        new_po = _po(wc, inv, after, p, po_limit, ids_used)
    finally:
        wc.close()
    after_fp = fingerprint(conn, inv, start, end)

    bb, nb = base_po["before"], new_po["before"]
    retained = len(bb & nb)
    reversed_ = sum(1 for (x, y) in bb if (y, x) in nb)
    kinds = sorted(set(base["counts"]) | set(after["counts"]))
    result = {
        "anomaly_delta": {k: {"baseline": base["counts"].get(k, 0), "after": after["counts"].get(k, 0)} for k in kinds},
        "offset_recovery": _offset_recovery(base, after, host, seconds) if kind == "offset" and host else [],
        "order": {"events_compared": len(ids_used), "baseline_ordered_pairs": len(bb), "after_ordered_pairs": len(nb),
                  "retained": retained, "reversed": reversed_, "lost": len(bb) - retained - reversed_,
                  "new": len(nb) - retained - reversed_, "baseline_unknown_pairs": base_po["stats"]["unknown_pairs"],
                  "after_unknown_pairs": new_po["stats"]["unknown_pairs"],
                  "baseline_conflicts": len(base_po["conflicts"]), "after_conflicts": len(new_po["conflicts"]),
                  "after_ordering_only_events": new_po["stats"]["ordering_only"]},
        "original_unchanged": before == after_fp,
        "after": _trim(after),
    }
    rec = {"kind": kind, "source_type": source, "host": host,
           "params": {"seconds": seconds, "fraction": fraction, "seed": seed, "scope_start": start, "scope_end": end,
                      "analysis": p, "po_limit": po_limit},
           "affected": {"count": len(affected), "sample_ids": affected[:50]},
           "baseline": _trim(base), "result": result, "fingerprint": {"before": before, "after": after_fp}}
    if save:
        conn.execute("INSERT INTO time_experiments (investigation_id, kind, source_type, host, params_json, affected_json, "
                     "baseline_json, result_json, fingerprint_json) VALUES (?,?,?,?,?,?,?,?,?)",
                     (inv, kind, source, host, json.dumps(rec["params"]), json.dumps(rec["affected"]),
                      json.dumps(rec["baseline"]), json.dumps(result), json.dumps(rec["fingerprint"])))
        conn.commit()
    return rec