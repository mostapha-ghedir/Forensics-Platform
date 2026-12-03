#!/usr/bin/env python3
"""Phase 0: run the Volatility 3 plugins we depend on against a REAL Windows memory image.

Purpose: replace 'UNVERIFIED' in docs/agent/LEARNINGS.md with facts. It records, per plugin: exit
status, wall time, row count, the column names actually returned, and a few sample rows (so value
conventions such as hex formatting, 'N/A' and timezone suffixes can be checked).

Usage:  python tools/phase0_real_image.py PATH_TO_IMAGE [--out phase0_report.json]
Needs:  pip install volatility3  (first run downloads Windows symbol tables: internet required).
Share phase0_report.json with the maintainers/agents; it contains process names and addresses
from your image, so review it before sharing outside the team.
"""

from __future__ import annotations

import argparse
import json
import platform
import sys
import tempfile
import time
from pathlib import Path

from dfp.memory.extractors.vol3_runner import Vol3Error, run_plugin, vol_command

EXPECTED = {
    "windows.pslist.PsList": {"PID", "PPID", "ImageFileName", "CreateTime"},
    "windows.cmdline.CmdLine": {"PID", "Args"},
    "windows.netscan.NetScan": {"Proto", "LocalAddr", "ForeignAddr", "State", "PID"},
    "windows.handles.Handles": {"PID", "Type", "GrantedAccess", "Name"},
    "windows.vadinfo.VadInfo": {
        "PID",
        "Start VPN",
        "End VPN",
        "Protection",
        "PrivateMemory",
        "File",
    },
    "windows.malfind.Malfind": {"PID", "Start VPN", "Protection"},
    "windows.psxview.PsXView": {"PID"},
}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("image")
    ap.add_argument("--out", default="phase0_report.json")
    ap.add_argument("--timeout", type=float, default=3600)
    ap.add_argument("--only", nargs="*", help="plugin names to run (default: all)")
    args = ap.parse_args()
    image = Path(args.image)
    if not image.is_file():
        print(f"not a file: {image}", file=sys.stderr)
        return 2
    report = {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "vol_command": vol_command(),
        "image_size": image.stat().st_size,
        "plugins": {},
    }
    with tempfile.TemporaryDirectory() as tmp:
        for plugin, expected in EXPECTED.items():
            if args.only and plugin not in args.only:
                continue
            t0 = time.monotonic()
            entry: dict = {}
            try:
                rows = run_plugin(str(image), plugin, out_dir=Path(tmp), timeout=args.timeout)
                cols = sorted({k for r in rows for k in r})
                entry = {
                    "ok": True,
                    "rows": len(rows),
                    "columns": cols,
                    "missing_expected_columns": sorted(expected - set(cols)),
                    "samples": rows[:3],
                }
            except Vol3Error as exc:
                entry = {"ok": False, "error": str(exc)}
            entry["seconds"] = round(time.monotonic() - t0, 1)
            report["plugins"][plugin] = entry
            flag = "OK  " if entry["ok"] and not entry.get("missing_expected_columns") else "CHECK"
            print(
                f"{flag} {plugin:<28} {entry['seconds']:>8}s rows={entry.get('rows', '-')}"
                f" {entry.get('error', '')[:100]}"
            )
    Path(args.out).write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    print(f"report written: {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
