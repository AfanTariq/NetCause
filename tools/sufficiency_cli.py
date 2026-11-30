"""python -m tools.sufficiency_cli --investigation FOX-01 --start "2022-01-18 11:58" --end "2022-01-18 12:10" """
import argparse

from core.config import DEFAULT_DB_PATH
from core.correlation import latest_run_id
from core.evidence_sufficiency import assess, summarize
from core.timeutil import to_bound
from database import db

ap = argparse.ArgumentParser()
ap.add_argument("--db", default=str(DEFAULT_DB_PATH))
ap.add_argument("--investigation", default="Investigation-001")
ap.add_argument("--run", type=int)
ap.add_argument("--start")
ap.add_argument("--end")
a = ap.parse_args()

conn = db.connect(a.db)
inv = conn.execute("SELECT id FROM investigations WHERE name = ?", (a.investigation,)).fetchone()["id"]
items = assess(conn, inv, a.run or latest_run_id(conn, inv), to_bound(a.start), to_bound(a.end))
for i in items:
    print(f"[{i['status']}] {i['question']}\n    evidence: {i['evidence']}")
    if i["missing"]:
        print(f"    limit:    {i['missing']}")
print(summarize(items))