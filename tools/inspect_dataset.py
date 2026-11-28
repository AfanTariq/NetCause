"""Day 1 tool: inventory of the extracted AIT dataset.

Usage:  python -m tools.inspect_dataset data/fox
"""
import argparse
import gzip
from collections import Counter
from itertools import islice
from pathlib import Path

# Heuristic categories by path keywords. First match wins, so "labels" is checked first.
CATEGORIES = {
    "labels": ["label"],
    "apache": ["apache", "access.log", "access_log"],
    "auth": ["auth"],
    "dns": ["dns", "named", "dnsmasq"],
    "vpn": ["vpn"],
    "firewall": ["firewall", "iptables", "ufw"],
    "suricata": ["suricata", "eve.json"],
    "audit": ["audit"],
}
METADATA_NAMES = {"attacks.log", "servers.yml", "dataset.yml"}


def human_size(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def read_head(path, count=2):
    opener = gzip.open if path.suffix == ".gz" else open
    try:
        with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
            return [line.rstrip()[:180] for line in islice(fh, count)]
    except Exception as exc:  # unreadable or binary file
        return [f"<unreadable: {exc}>"]


def categorize(rel_path):
    low = rel_path.lower()
    for category, words in CATEGORIES.items():
        if any(word in low for word in words):
            return category
    return "other"


def main():
    ap = argparse.ArgumentParser(description="Inventory an extracted dataset folder")
    ap.add_argument("root", help="folder where the dataset was extracted")
    ap.add_argument("--examples", type=int, default=6, help="example files per category")
    args = ap.parse_args()

    root = Path(args.root)
    if not root.is_dir():
        raise SystemExit(f"Folder not found: {root}")

    files = sorted(p for p in root.rglob("*") if p.is_file())
    out = []

    def emit(text=""):
        print(text)
        out.append(text)

    emit(f"# Dataset inventory: {root}")
    emit(f"Files: {len(files)}   Total size: {human_size(sum(p.stat().st_size for p in files))}")

    emit()
    emit("## Most common extensions")
    for ext, n in Counter(p.suffix.lower() or "(none)" for p in files).most_common(10):
        emit(f"- {ext}: {n}")

    emit()
    emit("## Metadata files found")
    found = [p for p in files if p.name in METADATA_NAMES]
    for p in found:
        emit(f"- {p.relative_to(root).as_posix()}")
    if not found:
        emit("- none found")

    groups = {}
    for p in files:
        groups.setdefault(categorize(p.relative_to(root).as_posix()), []).append(p)

    for category in CATEGORIES:
        members = groups.get(category, [])
        emit()
        if not members:
            emit(f"## {category}: none found")
            continue
        total = sum(p.stat().st_size for p in members)
        emit(f"## {category}: {len(members)} files, {human_size(total)}")
        non_empty = [p for p in members if p.stat().st_size > 0]
        for p in sorted(non_empty, key=lambda x: x.stat().st_size, reverse=True)[: args.examples]:
            emit(f"- {p.relative_to(root).as_posix()} ({human_size(p.stat().st_size)})")
            for line in read_head(p):
                emit(f"      {line}")

    emit()
    emit(f"## other: {len(groups.get('other', []))} files (not categorized)")

    docs = Path("docs")
    docs.mkdir(exist_ok=True)
    (docs / "dataset_inventory.md").write_text("\n".join(out), encoding="utf-8")
    (docs / "dataset_files.txt").write_text(
        "\n".join(p.relative_to(root).as_posix() for p in files), encoding="utf-8"
    )
    print("\nSaved docs/dataset_inventory.md and docs/dataset_files.txt")


if __name__ == "__main__":
    main()