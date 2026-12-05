#!/usr/bin/env python3
"""Import NIST NSRL RDS hash sets into the dfp known-file (KFF) format.

The dfp hash-set format is one `sha256 status name` line per hash, where
status is known_clean or known_bad (the format `disk.kff` reads via
params.hash_set_file or DFP_KFF_HASHES).

Sources supported:
  * NSRL RDS 3.x `nsrl.sqlite` (the "Modern" RDS release): the File table
    carries sha256 + product info; NIST distributes these files as
    benign (known_clean) reference material.
  * A `NSRLFile.txt` (RDS "Minimal"/"Individual" older CSV release): the
    SHA-256 column (named in the header) is used.
  * An optional extra list of known-bad SHA-256 hashes (one per line),
    e.g. a vendor IOCs list — merged as known_bad.

Example:
    python tools/import_nsrl.py --sqlite nsrl.sqlite --out kff_nsrl.txt
    python tools/import_nsrl.py --csv NSRLFile.txt --bad iocs_sha256.txt \
        --out kff_combined.txt
"""

from __future__ import annotations

import argparse
import sqlite3
import sys
from pathlib import Path


def iter_sqlite(sqlite_path: Path):
    """Yield (sha256, name) from an NSRL RDS 3.x sqlite File table."""
    con = sqlite3.connect(f"file:{sqlite_path}?mode=ro", uri=True)
    try:
        cur = con.execute("SELECT sha256, filename FROM File WHERE sha256 IS NOT NULL")
        while True:
            rows = cur.fetchmany(10_000)
            if not rows:
                return
            yield from rows
    finally:
        con.close()


def iter_csv(csv_path: Path):
    """Yield (sha256, name) from an NSRLFile.txt (header-based CSV)."""
    import csv

    with csv_path.open(newline="", encoding="utf-8", errors="replace") as fh:
        reader = csv.DictReader(fh)
        cols = set(reader.fieldnames or [])
        hash_col = next(
            (c for c in ("SHA-256", "sha256", "SHA256", "SHA256Hash") if c in cols),
            None,
        )
        name_col = next(
            (c for c in ("FileName", "fileName", "filename") if c in cols),
            None,
        )
        if not hash_col:
            raise SystemExit(f"no SHA-256 column in {csv_path}: {sorted(cols)}")
        for row in reader:
            digest = (row.get(hash_col) or "").strip().lower()
            if len(digest) == 64:
                yield digest, (row.get(name_col) or "").strip()


def read_bad_list(path: Path) -> set[str]:
    return {
        line.strip().lower()
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
        if len(line.strip()) == 64
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--sqlite", type=Path, help="NSRL RDS 3.x nsrl.sqlite")
    src.add_argument("--csv", type=Path, help="NSRLFile.txt (older RDS release)")
    ap.add_argument("--bad", type=Path, help="extra known-bad sha256 list (one per line)")
    ap.add_argument("--out", type=Path, required=True, help="dfp hash-set output path")
    args = ap.parse_args(argv)

    bad = read_bad_list(args.bad) if args.bad else set()
    seen: set[str] = set()
    lines: list[str] = []
    clean = 0
    if args.sqlite:
        source = iter_sqlite(args.sqlite)
    else:
        source = iter_csv(args.csv)
    for digest, name in source:
        digest = digest.strip().lower()
        if len(digest) != 64 or digest in seen:
            continue
        seen.add(digest)
        if digest in bad:
            lines.append(f"{digest} known_bad {name}")
            bad.discard(digest)
        else:
            lines.append(f"{digest} known_clean {name}")
            clean += 1
    for digest in sorted(bad):
        lines.append(f"{digest} known_bad ioc-list")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text("\n".join(lines) + "\n", encoding="ascii")
    print(
        f"wrote {args.out}: {len(lines)} hashes "
        f"({clean} known_clean, {len(lines) - clean} known_bad)",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
