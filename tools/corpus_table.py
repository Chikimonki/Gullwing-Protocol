#!/usr/bin/env python3
"""
corpus_table.py — aggregate Gullwing evidence JSONs into a corpus table.

Usage:
    python3 corpus_table.py <reports_dir> [--all] [--out PATH]

Default: only files where at least one reader matched (reader_count > 0).
With --all: every JSON, including files no reader recognised.

Reads every *.evidence.json in the directory, extracts the fields that
matter for the paper, writes a CSV, and prints a summary.
"""

import argparse
import csv
import glob
import json
import os
import sys
from collections import Counter


FIELDS = [
    "file", "path", "size",
    "is_elf", "is_pe",
    "readers", "reader_count", "polyglot",
    "overlap_bytes", "conflicts",
    "risk_tier", "risk_score",
    "novelty_tier", "ml_class",
    "signals_count",
]


def load_evidence(reports_dir):
    pattern = os.path.join(reports_dir, "*.evidence.json")
    for path in sorted(glob.glob(pattern)):
        try:
            with open(path, "r", encoding="utf-8") as f:
                yield path, json.load(f)
        except Exception as e:
            print(f"skip {os.path.basename(path)}: {e}", file=sys.stderr)


def extract_row(path, e):
    rd     = e.get("readings")    or {}
    conv   = e.get("convergence") or {}
    struct = e.get("structure")   or {}
    ml     = e.get("ml")          or {}
    ident  = e.get("identity")    or {}

    filename = os.path.basename(path)
    if filename.endswith(".evidence.json"):
        filename = filename[:-len(".evidence.json")]

    return {
        "file":           filename,
        "path":           ident.get("path", ""),
        "size":           ident.get("size", 0),
        "is_elf":         struct.get("is_elf", False),
        "is_pe":          struct.get("is_pe", False),
        "readers":        ";".join(rd.get("readers") or []),
        "reader_count":   rd.get("reader_count", 0),
        "polyglot":       rd.get("polyglot", False),
        "overlap_bytes":  rd.get("overlap_bytes", 0),
        "conflicts":      rd.get("conflict_count", 0),
        "risk_tier":      conv.get("risk_tier", "?"),
        "risk_score":     conv.get("risk_score", 0),
        "novelty_tier":   conv.get("novelty_tier", "?"),
        "ml_class":       ml.get("class", "?"),
        "signals_count":  len(conv.get("signals") or []),
    }


def write_csv(rows, out_path):
    with open(out_path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        for r in rows:
            w.writerow(r)


def print_summary(rows, label):
    total = len(rows)
    if total == 0:
        print(f"\n[{label}] no rows")
        return

    polyglots = sum(1 for r in rows if r["polyglot"])
    overlaps  = sum(1 for r in rows if r["overlap_bytes"] > 0)
    no_reader = sum(1 for r in rows if r["reader_count"] == 0)

    tier_counts  = Counter(r["risk_tier"] for r in rows)
    reader_sets  = Counter(r["readers"] for r in rows if r["reader_count"] > 0)

    print(f"\n[{label}]")
    print(f"  total files:        {total}")
    print(f"  reader-recognised:  {total - no_reader}")
    print(f"  polyglot (2+):      {polyglots}")
    print(f"  byte overlap (>0):  {overlaps}")
    print(f"  no reader matched:  {no_reader}")
    print()
    print("  risk tier distribution:")
    for tier, n in tier_counts.most_common():
        print(f"    {tier:12s} {n}")
    if reader_sets:
        print()
        print("  reader sets (reader_count > 0):")
        for rs, n in reader_sets.most_common():
            print(f"    {n:6d}  {rs}")


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("reports_dir",
                    help="directory containing *.evidence.json")
    ap.add_argument("--all", action="store_true",
                    help="include files with no reader matched")
    ap.add_argument("--out", default=None,
                    help="output CSV (default: <reports_dir>/corpus.csv)")
    args = ap.parse_args()

    if not os.path.isdir(args.reports_dir):
        print(f"not a directory: {args.reports_dir}", file=sys.stderr)
        return 1

    rows = []
    for path, e in load_evidence(args.reports_dir):
        r = extract_row(path, e)
        if not args.all and r["reader_count"] == 0:
            continue
        rows.append(r)

    out_path = args.out or os.path.join(args.reports_dir, "corpus.csv")
    write_csv(rows, out_path)

    label = "all files" if args.all else "reader-recognised only"
    print_summary(rows, label)
    print(f"\n  CSV written: {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
