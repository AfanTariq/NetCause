"""List labelled attack events, excluding the dirb/wpscan/dnsteal floods, in time order.

Example: python -m tools.attack_steps --investigation FOX-01
"""
import argparse
import json
from pathlib import Path

from core.config import DEFAULT_DB_PATH
from database import db
from tools.attack_scope import gather_key

FLOODS = {"dirb", "wpscan", "dnsteal", "dnsteal-received"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=str(DEFAULT_DB_PATH))
    ap.add_argument("--investigation", default="Investigation-001")
    ap.add_argument("--labels", default="data/fox/labels")
    ap.add_argument("--limit", type=int, default=80)
    args = ap.parse_args()

    conn = db.connect(args.db)
    inv = conn.execute("SELECT id FROM investigations WHERE name = ?", (args.investigation,)).fetchone()["id"]
    file_ids = {}
    for f in conn.execute("SELECT id, path FROM evidence_files WHERE investigation_id = ?", (inv,)):
        key = gather_key(f["path"])
        if key:
            file_ids[key] = f["id"]

    root = Path(args.labels)
    rows = []
    for lf in root.rglob("*"):
        if not lf.is_file():
            continue
        file_id = file_ids.get(lf.relative_to(root).as_posix())
        if file_id is None:
            continue
        wanted = {}
        with open(lf, encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                try:
                    rec = json.loads(raw)
                except ValueError:
                    continue
                labels = set(rec.get("labels", []))
                if labels and not (labels & FLOODS):
                    wanted[rec["line"]] = sorted(labels)
        nums = list(wanted)
        for i in range(0, len(nums), 500):
            chunk = nums[i:i + 500]
            marks = ",".join("?" * len(chunk))
            for e in conn.execute(
                    "SELECT id, timestamp, source_type, source_ip, username, description, source_line "
                    f"FROM events WHERE evidence_file_id = ? AND source_line IN ({marks})", [file_id] + chunk):
                rows.append((e["timestamp"], e["id"], e["source_type"], e["source_ip"], e["username"],
                             e["description"][:60], ",".join(wanted[e["source_line"]])))
    rows.sort()
    print(f"{len(rows)} labelled events outside the dirb/wpscan/dnsteal floods\n")
    out = []
    for r in rows[:args.limit]:
        line = f"{r[0][:19]} #{r[1]} {r[2]:<6} {str(r[3]):<16} {str(r[4]):<8} {r[5]:<60} [{r[6]}]"
        print(line)
        out.append(line)
    Path("docs/attack_steps.txt").write_text("\n".join(out), encoding="utf-8")
    conn.close()


if __name__ == "__main__":
    main()