"""Show every relationship of one event with roles, gaps and how common the matched IP is.
python -m tools.inspect_event_links --investigation FOX-01 --event 588111 --run 10"""
import argparse

from core.config import DEFAULT_DB_PATH
from database import db

ap = argparse.ArgumentParser()
ap.add_argument("--db", default=str(DEFAULT_DB_PATH))
ap.add_argument("--investigation", required=True)
ap.add_argument("--event", type=int, required=True)
ap.add_argument("--run", type=int, required=True)
a = ap.parse_args()
c = db.connect(a.db)
e = c.execute("SELECT * FROM events WHERE id = ?", (a.event,)).fetchone()
print(f"#{e['id']} {e['timestamp']} {e['source_type']} src={e['source_ip']} dst={e['destination_ip']} user={e['username']}\n  {e['description']}")
run = c.execute("SELECT * FROM correlation_runs WHERE id = ?", (a.run,)).fetchone()
rows = c.execute("SELECT r.category, r.score, r.time_diff_seconds AS dt, r.matched_json, o.id, o.timestamp, o.source_type, o.source_ip, o.destination_ip, o.description "
                 "FROM relationships r JOIN events o ON o.id = CASE WHEN r.event_a_id = ? THEN r.event_b_id ELSE r.event_a_id END "
                 "WHERE r.run_id = ? AND (r.event_a_id = ? OR r.event_b_id = ?) ORDER BY o.timestamp", (a.event, a.run, a.event, a.event)).fetchall()
print(f"\n{len(rows)} relationships in run {a.run} (scope {run['scope_start']} to {run['scope_end']}, window {run['window_seconds']} s):")
for r in rows:
    print(f"  {r['category']:<20} score {r['score']:<3} gap {r['dt']:>5.0f}s  #{r['id']} {r['source_type']:<8} src={r['source_ip']} dst={r['destination_ip']}  {r['description'][:50]}  matched={r['matched_json']}")
ip = e["source_ip"]
if ip and run["scope_start"]:
    tot = c.execute("SELECT COUNT(*) FROM events WHERE investigation_id = (SELECT investigation_id FROM correlation_runs WHERE id = ?) AND timestamp BETWEEN ? AND ?", (a.run, run["scope_start"], run["scope_end"])).fetchone()[0]
    mine = c.execute("SELECT source_type, COUNT(*) FROM events WHERE source_ip = ? AND timestamp BETWEEN ? AND ? GROUP BY source_type", (ip, run["scope_start"], run["scope_end"])).fetchall()
    n = sum(m[1] for m in mine)
    print(f"\nIP {ip} is the source address of {n} of {tot} events in the run scope ({n / max(tot, 1):.0%}): {dict((m[0], m[1]) for m in mine)}")