"""Print a filtered timeline.

Example:
  python -m tools.timeline_cli --investigation FOX-01 --run 1 --linked --ip 192.168.130.84 --limit 30
"""
import argparse

from core.config import DEFAULT_DB_PATH
from core.correlation import latest_run_id
from core.timeline import build_timeline, count_events, timezone_note
from core.timeutil import to_bound
from database import db


def csv(v):
    return [x.strip() for x in v.split(",") if x.strip()] if v else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=str(DEFAULT_DB_PATH))
    ap.add_argument("--investigation", default="Investigation-001")
    ap.add_argument("--run", type=int)
    ap.add_argument("--linked", action="store_true", help="only events that appear in a relationship")
    ap.add_argument("--ip")
    ap.add_argument("--user")
    ap.add_argument("--source")
    ap.add_argument("--etype")
    ap.add_argument("--start")
    ap.add_argument("--end")
    ap.add_argument("--limit", type=int, default=40)
    args = ap.parse_args()

    conn = db.connect(args.db)
    row = conn.execute("SELECT id FROM investigations WHERE name = ?", (args.investigation,)).fetchone()
    if not row:
        raise SystemExit("Investigation not found")
    inv_id = row["id"]
    run_id = args.run or latest_run_id(conn, inv_id)
    filters = dict(ips=csv(args.ip), usernames=csv(args.user), sources=csv(args.source),
                   event_types=csv(args.etype), start=to_bound(args.start), end=to_bound(args.end),
                   linked_run=run_id if args.linked else None)
    total = count_events(conn, inv_id, **filters)
    events = build_timeline(conn, inv_id, run_id=run_id, limit=args.limit, **filters)
    print(f"{total} matching events, showing {len(events)} (relationship run: {run_id})\n")
    for e in events:
        mark = "*" if e["tz_assumed"] else " "
        print(f"{e['id']:>7} {e['timestamp'][:19]}{mark} {e['source_type']:<7} {str(e['source_ip']):<16} "
              f"{e['description'][:60]:<60} links={len(e['links'])}")
    note = timezone_note(events)
    if note:
        print(f"\n* {note}")
    conn.close()


if __name__ == "__main__":
    main()