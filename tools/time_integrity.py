"""Command-line access to the integrity analysis and experiments.

  python -m tools.time_integrity run --investigation FOX-01 --start "2022-01-18 11:58" --end "2022-01-18 12:10"
  python -m tools.time_integrity experiment --investigation FOX-01 --kind offset --source dns --host inet-dns \
      --seconds 120 --start "2022-01-18 11:58" --end "2022-01-18 12:10"
"""
import argparse
import json

from core import timeintegrity as ti
from core.config import DEFAULT_DB_PATH
from core.time_experiments import run_experiment
from core.timeutil import to_bound
from database import db

ap = argparse.ArgumentParser()
ap.add_argument("cmd", choices=["run", "experiment"])
ap.add_argument("--db", default=str(DEFAULT_DB_PATH))
ap.add_argument("--investigation", default="Investigation-001")
ap.add_argument("--start")
ap.add_argument("--end")
ap.add_argument("--kind", default="offset", choices=["offset", "missing"])
ap.add_argument("--source", default="dns")
ap.add_argument("--host")
ap.add_argument("--seconds", type=float, default=120)
ap.add_argument("--fraction", type=float, default=0.3)
ap.add_argument("--seed", type=int, default=1)
ap.add_argument("--untrusted", default="", help="comma-separated sources treated as ordering-only")
a = ap.parse_args()

conn = db.connect(a.db)
row = conn.execute("SELECT id FROM investigations WHERE name = ?", (a.investigation,)).fetchone()
if not row:
    raise SystemExit("Investigation not found")
start, end = to_bound(a.start), to_bound(a.end)
if a.cmd == "run":
    res = ti.run_analysis(conn, row["id"], start, end, {"untrusted_sources": a.untrusted})
    print(f"Integrity run {res['run_id']}: {res['events']} events, anomalies {res['counts']}")
    for o in res["offsets"]:
        print(f"  offset {o['reference_host']} -> {o['host']}: {o['status']} {o['offset_seconds']} ({o['reason']})")
else:
    rec = run_experiment(conn, row["id"], a.kind, a.source, a.host, a.seconds, a.fraction, a.seed, start, end)
    print(json.dumps(rec["result"], indent=2))
conn.close()