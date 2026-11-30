"""Run correlation on a stored investigation.

Example:
  python -m tools.run_correlation --investigation FOX-01 --start "2022-01-15 06:00" --end "2022-01-15 09:00" --window 300
"""
import argparse

from core.config import DEFAULT_DB_PATH
from core.correlation import run_correlation
from core.timeutil import to_bound
from database import db


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=str(DEFAULT_DB_PATH))
    ap.add_argument("--investigation", default="Investigation-001")
    ap.add_argument("--window", type=int, default=300, help="correlation window in seconds")
    ap.add_argument("--start", help="scope start, e.g. '2022-01-15 06:00' (UTC)")
    ap.add_argument("--end", help="scope end (UTC)")
    ap.add_argument("--sources", help="comma-separated, e.g. vpn,dns,apache")
    ap.add_argument("--cap", type=int, default=1, help="links per event per other source")
    ap.add_argument("--max", type=int, default=200000, help="max relationships to keep")
    ap.add_argument("--ips", help="comma-separated IPs to keep, e.g. from docs/attack_ips.txt")
    args = ap.parse_args()

    conn = db.connect(args.db)
    db.init_db(conn)
    row = conn.execute("SELECT id FROM investigations WHERE name = ?", (args.investigation,)).fetchone()
    if not row:
        raise SystemExit(f"No investigation named '{args.investigation}' in {args.db}")
    inv_id = row["id"]

    sources = [s.strip() for s in args.sources.split(",")] if args.sources else None
    ips = [s.strip() for s in args.ips.split(",") if s.strip()] if args.ips else None
    res = run_correlation(conn, inv_id, args.window, to_bound(args.start), to_bound(args.end),
                          sources, args.cap, args.max, ips)
    print(f"Run {res['run_id']}: {res['events_in_scope']} events in scope, "
          f"{res['relationships']} relationships" + (" (truncated)" if res["truncated"] else ""))

    print("\nBy category:")
    for r in conn.execute("SELECT category, COUNT(*) AS n FROM relationships WHERE run_id = ? "
                          "GROUP BY category ORDER BY n DESC", (res["run_id"],)):
        print(f"  {r['category']}: {r['n']}")

    print("\nTop 10 by score:")
    rows = conn.execute(
        "SELECT r.score, r.category, r.time_diff_seconds AS dt, ea.description AS a, eb.description AS b "
        "FROM relationships r JOIN events ea ON ea.id = r.event_a_id JOIN events eb ON eb.id = r.event_b_id "
        "WHERE r.run_id = ? ORDER BY r.score DESC, r.id LIMIT 10", (res["run_id"],)).fetchall()
    for r in rows:
        print(f"  [{r['score']:>3}] {r['category']:<17} {r['dt']:>6.0f}s  {r['a'][:45]}  ->  {r['b'][:45]}")
    conn.close()


if __name__ == "__main__":
    main()