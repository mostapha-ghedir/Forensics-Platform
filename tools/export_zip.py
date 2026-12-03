#!/usr/bin/env python3
"""Make a clean zip of the repo to send to a chat assistant or colleague.

Includes the git history. EXCLUDES: .venv, case folders (derived data from your evidence), memory
images and dumps, caches, phase0 reports, previous exports.
Nothing from your evidence leaves the PC.
"""

from __future__ import annotations

import subprocess
import sys
import zipfile
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXCLUDE_DIRS = {
    ".venv",
    "venv",
    "cases",
    "exports",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".import_linter_cache",
    "node_modules",
    ".mypy_cache",
}
EXCLUDE_SUFFIX = {".raw", ".mem", ".dmp", ".vmem", ".e01", ".aff4", ".pyc", ".parquet", ".duckdb"}
EXCLUDE_NAMES = {"phase0_report.json"}
MAX_MB = 50


def skip(path: Path) -> bool:
    parts = set(path.relative_to(ROOT).parts)
    if parts & EXCLUDE_DIRS or any(p.endswith(".egg-info") for p in parts):
        return True
    return (
        path.suffix.lower() in EXCLUDE_SUFFIX
        or path.name in EXCLUDE_NAMES
        or (path.name.startswith("dfp-export-") and path.suffix == ".zip")
    )


def main() -> int:
    try:
        dirty = subprocess.run(
            ["git", "status", "--porcelain"], cwd=ROOT, capture_output=True, text=True, check=False
        ).stdout.strip()
    except OSError:
        dirty = ""
    if dirty:
        print(
            "note: you have uncommitted changes; they ARE included, but commit first so the "
            "history shows what changed.\n"
            + "\n".join("  " + line for line in dirty.splitlines()[:12])
        )
    out_dir = ROOT / "exports"
    out_dir.mkdir(exist_ok=True)
    out = out_dir / f"dfp-export-{datetime.now():%Y%m%d-%H%M}.zip"
    count, skipped = 0, 0
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for p in sorted(ROOT.rglob("*")):
            if not p.is_file():
                continue
            if skip(p):
                skipped += 1
                continue
            zf.write(p, Path("dfp") / p.relative_to(ROOT))
            count += 1
    mb = out.stat().st_size / 1_048_576
    print(f"wrote {out}\n  {count} files, {mb:.1f} MB")
    print(f"  skipped {skipped} (evidence, cases, caches, venv)")
    if mb > MAX_MB:
        print(
            f"WARNING: larger than {MAX_MB} MB: something big slipped in; check before sending",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
