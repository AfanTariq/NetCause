"""python -m tools.audit_stage2 --investigation FOX-02 --run N [--out docs/FOX-02_corrected.pdf] [--start ... --end ...]"""
import argparse
import json
from collections import Counter

from core.config import DEFAULT_DB_PATH
from core.correlation import basis_label, latest_run_id
from core.ordering import classify_sequence
from core.shared import answerability
from core.timestats import timestamp_stats
from core.timeutil import to_bound
from database import db
from reports.report_generator import build_report, write_pdf

ap = argparse.ArgumentParser()
ap.add_argument("--db", default=str(DEFAULT_DB_PATH)); ap.add_argument("--investigation", required=True)
ap.add_argument("--run", type=int); ap.add_argument("--start"); ap.add_argument("--end"); ap.add_argument("--out")
a = ap.parse_args()
c = db.connect(a.db)
inv = c.execute("SELECT id FROM investigations WHERE name = ?", (a.investigation,)).fetchone()["id"]
run = a.run or latest_run_id(c, inv)
s, e = to_bound(a.start), to_bound(a.end)
print(f"== {a.investigation} (run {run}) ==")
print("events by source:", dict(c.execute("SELECT source_type, COUNT(*) FROM events WHERE investigation_id = ? GROUP BY 1", (inv,)).fetchall()))
t = timestamp_stats(c, inv, s, e)
print(f"timestamps [{t['scope']}]: total {t['total']}, offset stated {t['explicit_offset']}, epoch {t['inherent_utc']}, assumed UTC {t['without_timezone']}")
res = answerability(c, inv, run, s, e)
print(f"answerability: S/P/U {res['summary']['Supported']}/{res['summary']['Partially supported']}/{res['summary']['Unsupported']}, index {res['index']}, "
      f"relevant-only index {res['index_relevant']} ({res['relevant']['questions']} relevant, {res['relevant']['not_supplied']} need sources not supplied)")
for q in res["questions"]:
    print(f"  {q['status']:<20} {q['id']:<13} from {','.join(q['answered_from']) or '-':<8} {q['relevance']}")
rows = c.execute("SELECT r.category, r.matched_json, r.time_diff_seconds, ea.source_type a, eb.source_type b FROM relationships r "
                 "JOIN events ea ON ea.id = r.event_a_id JOIN events eb ON eb.id = r.event_b_id WHERE r.run_id = ?", (run,)).fetchall()
print("relationships:", len(rows), dict(Counter(r["category"] for r in rows)))
print("by basis:", dict(Counter(basis_label(json.loads(r["matched_json"]), r["a"], r["b"]) for r in rows)))
fl = c.execute("SELECT COUNT(*) FROM events WHERE investigation_id = ? AND event_type = 'flow'", (inv,)).fetchone()[0]
if fl:
    print(f"flow records: {fl} (derived by the pcap parser from packets; event_type 'flow', never an independent source)")
ids = [r[0] for r in c.execute("SELECT id FROM events WHERE investigation_id = ? ORDER BY timestamp, source_line LIMIT 40", (inv,))]
o = classify_sequence(c, inv, ids)
print("ordering of the first 40 events:", o["counts"])
for k in o["conflicts"]:
    print("  conflict:", k["events"], k["explanation"][:200])
if a.out:
    write_pdf(build_report(c, inv, a.investigation, run, s, e), a.out)
    print("PDF:", a.out)