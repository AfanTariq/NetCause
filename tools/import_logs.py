"""Import log files or folders into the NetCause database.

Examples:
  python -m tools.import_logs sample_data --investigation Demo --db netcause_demo.db --year 2026
  python -m tools.import_logs "data/fox/gather/vpn/logs/openvpn.log" --investigation FOX-01 --year 2022
"""
import argparse
from collections import Counter
from pathlib import Path

from core.config import DEFAULT_DB_PATH, DEFAULT_SYSLOG_YEAR
from core.importer import import_evidence_file
from database import db
from parsers import PARSERS

SKIP_SUFFIXES = {".zip", ".pcap", ".pcapng", ".yml", ".yaml"}


def collect_files(paths):
    files = []
    for raw in paths:
        p = Path(raw)
        if p.is_dir():
            files.extend(sorted(f for f in p.rglob("*") if f.is_file() and f.suffix.lower() not in SKIP_SUFFIXES))
        elif p.is_file():
            files.append(p)
        else:
            print(f"[warning] not found: {p}")
    return files


def main():
    ap = argparse.ArgumentParser(description="Import log files into NetCause")
    ap.add_argument("paths", nargs="+", help="files or folders")
    ap.add_argument("--investigation", default="Investigation-001")
    ap.add_argument("--db", default=str(DEFAULT_DB_PATH))
    ap.add_argument("--source", choices=sorted(PARSERS), help="force a source type instead of auto-detecting")
    ap.add_argument("--year", type=int, default=DEFAULT_SYSLOG_YEAR, help="year for syslog-style timestamps")
    ap.add_argument("--verbose", action="store_true", help="also show unsupported files and unrecognized lines")
    args = ap.parse_args()

    files = collect_files(args.paths)
    if not files:
        raise SystemExit("No files found.")

    conn = db.connect(args.db)
    db.init_db(conn)
    inv_id = db.get_or_create_investigation(conn, args.investigation)

    counts = Counter()
    for f in files:
        r = import_evidence_file(conn, inv_id, f, source_type=args.source, year=args.year)
        counts[r["status"]] += 1
        if r["status"] == "imported":
            print(f"[imported] {f} -> {r['source_type']}: {r['events']} events from {r['lines']} lines "
                  f"({r['lines_unrecognized']} unrecognized)")
            if args.verbose:
                for sample in r["unrecognized_samples"]:
                    print(f"      unrecognized: {sample}")
        elif r["status"] in ("skipped_duplicate", "error") or args.verbose:
            print(f"[{r['status']}] {f} {r.get('error', '')}")

    print("\nFile results:", dict(counts))
    print("Events by source:")
    for row in db.count_events_by_source(conn, inv_id):
        print(f"  {row['source_type']}: {row['n']}")
    conn.close()


if __name__ == "__main__":
    main()