"""Write the relationship graph to an HTML file you can open in a browser.

Example:
  python -m tools.export_graph --investigation FOX-01 --min-score 30 --max 150 --out docs/graph.html
"""
import argparse
from pathlib import Path

from core.config import DEFAULT_DB_PATH
from core.correlation import latest_run_id
from core.graph_builder import build_graph
from database import db
from ui.graph_view import render_graph_html


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=str(DEFAULT_DB_PATH))
    ap.add_argument("--investigation", default="Investigation-001")
    ap.add_argument("--run", type=int)
    ap.add_argument("--min-score", type=int, default=0)
    ap.add_argument("--max", type=int, default=150)
    ap.add_argument("--ip")
    ap.add_argument("--out", default="docs/graph.html")
    args = ap.parse_args()

    conn = db.connect(args.db)
    row = conn.execute("SELECT id FROM investigations WHERE name = ?", (args.investigation,)).fetchone()
    if not row:
        raise SystemExit("Investigation not found")
    run_id = args.run or latest_run_id(conn, row["id"])
    if not run_id:
        raise SystemExit("No correlation run yet. Run tools.run_correlation first.")
    graph = build_graph(conn, row["id"], run_id, args.min_score, None, args.ip, args.max)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render_graph_html(graph, f"NetCause graph, run {run_id}"), encoding="utf-8")
    print(f"{graph['stats']['events']} events, {graph['stats']['relationships']} relationships -> {out}")
    conn.close()


if __name__ == "__main__":
    main()