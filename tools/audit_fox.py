"""python -m tools.audit_fox --investigation FOX-01 [--run N] [--start ...] [--end ...] [--out docs/FOX-01_corrected.pdf]"""
import argparse
from pathlib import Path

from core.config import DEFAULT_DB_PATH
from core.correlation import latest_run_id
from core.coverage import _mins
from core.timeutil import to_bound
from database import db
from reports.report_generator import build_report, write_pdf

ap = argparse.ArgumentParser()
ap.add_argument("--db", default=str(DEFAULT_DB_PATH))
ap.add_argument("--investigation", required=True)
ap.add_argument("--run", type=int)
ap.add_argument("--start")
ap.add_argument("--end")
ap.add_argument("--verify", action="store_true")
ap.add_argument("--out", default="docs/FOX-01_corrected_report.pdf")
a = ap.parse_args()
c = db.connect(a.db)
inv = c.execute("SELECT id FROM investigations WHERE name = ?", (a.investigation,)).fetchone()["id"]
run = a.run or latest_run_id(c, inv)
r = build_report(c, inv, a.investigation, run, to_bound(a.start), to_bound(a.end), verify_hashes=a.verify)
live = [s for s in r["coverage"]["sources"] if s["events"]]
old_first, old_last = min(s["first"] for s in live), max(s["last"] for s in live)
old_gap = max(_mins(s["last"], old_last) for s in live)
cats, sm, ts, tl = r["relationships_by_category"], r["sufficiency_summary"], r["timestamps"], r["timeline_timestamps"]
rows = [("Event count", "590,639", f"{r['events_total']:,} ({r['scope']['text']})", "pcap removed; scope stated"),
        ("Evidence sources", "6", str(len(r["events_by_source"])), "sources actually present"),
        ("Coverage gap", "~505,492 min", f"per-source table; largest cross-source figure of the OLD method on this data: {old_gap} min", "per-source coverage, no common period"),
        ("Timezone, whole investigation", "158,671 / 590,639", f"{ts['without_timezone']:,} / {ts['total']:,} ({ts['scope']})", "one service, scope named"),
        ("Timezone, timeline sample", "32 / 40", f"{tl['without_timezone']} / {tl['total']} ({tl['scope']})", "same service, different named scope"),
        ("Relationships (run %s)" % run, "120", str(sum(cats.values())), "re-run correlation after the correlation fix"),
        ("Single-field", "115", str(cats.get("single_field", 0)), "fan-in cap, common-identifier penalty"),
        ("Temporal associations", "5", str(cats.get("temporal_association", 0)), "unchanged rule, labelled timing-only"),
        ("Direct identifier", "0", str(cats.get("direct_identifier", 0)), "classification unchanged"),
        ("Answerability S / P / U", "9 / 4 / 0", f"{sm['Supported']} / {sm['Partially supported']} / {sm['Unsupported']}", "one shared engine")]
md = ["| Report element | Original | Corrected | Reason |", "|---|---|---|---|"] + [f"| {' | '.join(x)} |" for x in rows]
print("\n".join(md))
for h in r["hub_events"]:
    print(f"hub event #{h['id']} ({h['source']}): {h['n']} inbound relationships")
Path("docs").mkdir(exist_ok=True)
Path("docs/audit_comparison.md").write_text("\n".join(md), encoding="utf-8")
write_pdf(r, a.out)
print("PDF:", a.out)