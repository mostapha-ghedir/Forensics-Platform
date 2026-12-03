#!/usr/bin/env python3
"""Agent-memory protocol check.

Fails (exit 1) if code/tests/tools/eval/pyproject changed but docs/agent/STATE.md did not.
Usage:
  python tools/check_memory_updated.py --staged          # pre-commit
  python tools/check_memory_updated.py --base origin/main  # CI (compares BASE...HEAD)
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

WATCHED = ("src/", "tests/", "tools/", "eval/", "pyproject.toml")
STATE = "docs/agent/STATE.md"


def changed_files(staged: bool, base: str) -> list[str]:
    cmd = (
        ["git", "diff", "--name-only", "--cached"]
        if staged
        else ["git", "diff", "--name-only", f"{base}...HEAD"]
    )
    out = subprocess.run(cmd, check=True, capture_output=True, text=True).stdout
    return [line for line in out.splitlines() if line]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--staged", action="store_true")
    ap.add_argument("--base", default="origin/main")
    args = ap.parse_args()
    # Agent memory (docs/agent/STATE.md) is kept local and is not shipped in the
    # repository. On a fresh clone (e.g. CI) it is absent, so the protocol is a
    # no-op there; it only guards local working trees that carry the memory files.
    if not Path(STATE).exists():
        print(f"agent memory check: SKIPPED ({STATE} not present; local-only)")
        return 0
    files = changed_files(args.staged, args.base)
    touched = [f for f in files if f.startswith(WATCHED)]
    if touched and STATE not in files:
        print(f"ERROR: {len(touched)} watched file(s) changed but {STATE} was not updated.")
        print("Update STATE.md (what changed / what is next) per AGENTS.md section 1.")
        for f in touched[:10]:
            print(f"  - {f}")
        return 1
    print("agent memory check: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
