"""List the IPs behind attack-labelled events.

Reads data/fox/labels/<host>/logs/... files ({"line": N, "labels": [...]}) and matches each
labelled line to the stored event with the same file and line number.

Example:
  python -m tools.attack_scope --investigation FOX-01
"""
import argparse
import json
from collections import Counter
from pathlib import Path

from core.config import DEFAULT_DB_PATH
from database import db


def gather_key(path_text):
    """'...\\gather\\host\\logs\\x.log' -> 'host/logs/x.log'"""
    parts = Path(path_text).as_posix().split("/")
    return "/".join(parts[parts.index("gather") + 1:]) if "gather" in parts else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=str(DEFAULT_DB_PATH))
    ap.add_argument("--investigation", default="Investigation-001")
    ap.add_argument("--labels", default="data/fox/labels")
    ap.add_argument("--top", type=int, default=15)
    args = ap.parse_args()

    conn = db.connect(args.db)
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
    ips, per_source, per_label = Counter(), Counter(), Counter()
    matched = 0
    for label_file in root.rglob("*"):
        if not label_file.is_file():
            continue
        key = label_file.relative_to(root).as_posix()
        file_id = file_ids.get(key)
        if file_id is None:
            continue
        lines = {}
        with open(label_file, encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                try:
                    rec = json.loads(raw)
                except ValueError:
                    continue
                lines[rec["line"]] = rec.get("labels", [])
        nums = list(lines)
        for i in range(0, len(nums), 500):
            chunk = nums[i:i + 500]
            marks = ",".join("?" * len(chunk))
            for e in conn.execute(
                    "SELECT source_line, source_type, source_ip FROM events "
                    f"WHERE evidence_file_id = ? AND source_line IN ({marks})", [file_id] + chunk):
                matched += 1
                per_source[e["source_type"]] += 1
                if e["source_ip"]:
                    ips[e["source_ip"]] += 1
                for lab in lines[e["source_line"]]:
                    per_label[lab] += 1

    print(f"Labelled events matched to stored events: {matched}")
    print("\nBy source:", dict(per_source))
    print("\nBy label:", dict(per_label.most_common(12)))
    print(f"\nTop IPs in labelled events:")
    for ip, n in ips.most_common(args.top):
        print(f"  {ip:<18} {n}")
    Path("docs").mkdir(exist_ok=True)
    Path("docs/attack_ips.txt").write_text(",".join(ip for ip, _ in ips.most_common(args.top)), encoding="utf-8")
    print("\nSaved docs/attack_ips.txt (comma-separated, ready for --ips)")
    conn.close()


if __name__ == "__main__":
    main()