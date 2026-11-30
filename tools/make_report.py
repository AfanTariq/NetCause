"""python -m tools.make_report --investigation FOX-01 --start "2022-01-18 11:58" --end "2022-01-18 12:10" """
import argparse
from pathlib import Path

from core.config import DEFAULT_DB_PATH
from core.correlation import latest_run_id
from core.timeutil import to_bound
from database import db
from reports.report_generator import build_report, write_json, write_pdf

ap = argparse.ArgumentParser()
ap.add_argument("--db", default=str(DEFAULT_DB_PATH))
ap.add_argument("--investigation", default="Investigation-001")
ap.add_argument("--run", type=int)
ap.add_argument("--start")
ap.add_argument("--end")
ap.add_argument("--out", default="docs/report")
a = ap.parse_args()

conn = db.connect(a.db)
row = conn.execute("SELECT id FROM investigations WHERE name = ?", (a.investigation,)).fetchone()
run_id = a.run or latest_run_id(conn, row["id"])
report = build_report(conn, row["id"], a.investigation, run_id, to_bound(a.start), to_bound(a.end))
Path(a.out).parent.mkdir(parents=True, exist_ok=True)
write_json(report, a.out + ".json")
print("Wrote", a.out + ".json")
try:
    write_pdf(report, a.out + ".pdf")
    print("Wrote", a.out + ".pdf")
except ImportError as exc:
    print("PDF skipped:", exc)