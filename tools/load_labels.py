"""Match AIT label files to stored events and save them in the event_labels table.

Example: python -m tools.load_labels --investigation FOX-01
"""
import argparse
import json
from pathlib import Path

from core.config import DEFAULT_DB_PATH
from database import db
from tools.attack_scope import gather_key


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=str(DEFAULT_DB_PATH))
    ap.add_argument("--investigation", default="Investigation-001")
    ap.add_argument("--labels", default="data/fox/labels")
    args = ap.parse_args()

    conn = db.connect(args.db)
    db.init_db(conn)
    row = conn.execute("SELECT id FROM investigations WHERE name = ?", (args.investigation,)).fetchone()
    if not row:
        raise SystemExit("Investigation not found")
    inv = row["id"]

    file_ids = {}
    for f in conn.execute("SELECT id, path FROM evidence_files WHERE investigation_id = ?", (inv,)):
        key = gather_key(f["path"])
        if key:
            file_ids[key] = f["id"]

    root = Path(args.labels)
    total = 0
    for lf in sorted(root.rglob("*")):
        if not lf.is_file():
            continue
        file_id = file_ids.get(lf.relative_to(root).as_posix())
        if file_id is None:
            continue
        lines = {}
        with open(lf, encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                try:
                    rec = json.loads(raw)
                except ValueError:
                    continue
                labels = rec.get("labels")
                if labels:
                    lines[rec["line"]] = ",".join(sorted(labels))
        rows = []
        for e in conn.execute("SELECT id, source_line FROM events WHERE evidence_file_id = ?", (file_id,)):
            text = lines.get(e["source_line"])
            if text:
                rows.append((e["id"], text))
        conn.executemany("INSERT OR REPLACE INTO event_labels (event_id, labels) VALUES (?,?)", rows)
        conn.commit()
        total += len(rows)
        print(f"{lf.relative_to(root).as_posix()}: {len(rows)} labelled events")
    print(f"\nTotal labelled events stored: {total}")
    conn.close()


if __name__ == "__main__":
    main()