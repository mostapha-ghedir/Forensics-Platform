#!/usr/bin/env python3
"""Disk-pack extraction metrics for one case directory.

Measures EXTRACTION behavior only (row counts, coverage, data quality,
recovery honesty, parser warnings, extraction wall time from the custody
log). It deliberately does not score detection quality: that requires
independently labelled real evidence images (the 10-image calibration
invariant), and this tool never treats the pack's own findings as truth.

Usage:
  python tools/eval_disk_metrics.py <case_dir> [--json out.json]
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

import duckdb
import pyarrow.parquet as pq


def _custody_window(custody_log: Path) -> tuple[str, str] | None:
    if not custody_log.is_file():
        return None
    first = last = None
    for line in custody_log.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        ts = entry.get("ts")
        if ts:
            first = first or ts
            last = ts
    return (first, last) if first else None


def _parquet_stats(path: Path) -> dict:
    table = pq.read_table(path)
    rows = table.num_rows
    cols = table.column_names
    null_counts = {
        c: table.column(c).null_count
        for c in cols
        if c
        not in (
            "entity_id",
            "evidence_key",
            "extractor_id",
            "extractor_version",
            "run_id",
        )
    }
    filled = {c: n for c, n in null_counts.items() if n is not None and n > 0}
    note_cols = [c for c in ("note", "detail") if c in cols]
    warning_rows = 0
    if rows and note_cols:
        col = table.column(note_cols[0]).to_pylist()
        warning_rows = sum(
            1 for v in col if v and ("engine_warnings" in str(v) or "warning" in str(v).lower())
        )
    return {
        "rows": rows,
        "columns": len(cols),
        "columns_with_nulls": len(filled),
        "null_ratio_worst": (round(max(filled.values()) / rows, 3) if filled and rows else 0.0),
        "rows_carrying_warnings": warning_rows,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("case_dir")
    ap.add_argument("--json", default=None)
    args = ap.parse_args()
    case = Path(args.case_dir)
    db = case / "analysis.duckdb"
    if not db.is_file():
        print(f"no case database at {db}", file=sys.stderr)
        return 1
    con = duckdb.connect(str(db), read_only=True)
    index = con.execute(
        "SELECT artifact_type, extractor_id, extractor_version, row_count, path "
        "FROM artifact_index ORDER BY artifact_type, extractor_id"
    ).fetchall()
    metrics: dict = {"case": str(case)}
    window = _custody_window(case / "custody.log")
    if window:
        metrics["extraction_window"] = {"start": window[0], "end": window[1]}
    per_extractor: dict[str, dict] = {}
    artifact_rows: Counter[str] = Counter()
    for artifact_type, extractor_id, version, row_count, path in index:
        entry = per_extractor.setdefault(
            extractor_id,
            {"artifacts": {}, "version": version, "rows_total": 0},
        )
        entry["artifacts"][artifact_type] = row_count
        entry["rows_total"] += row_count
        artifact_rows[artifact_type] += row_count
        p = case / path if path else None
        if p and Path(p).is_file() and row_count:
            stats = _parquet_stats(Path(p))
            for key in ("columns_with_nulls", "null_ratio_worst", "rows_carrying_warnings"):
                entry.setdefault(key, 0)
                if key == "null_ratio_worst":
                    entry[key] = max(entry[key], stats[key])
                else:
                    entry[key] += stats[key]
    metrics["per_extractor"] = per_extractor
    metrics["artifact_rows"] = dict(artifact_rows)

    # honesty metrics: recovery statuses and hash completeness
    honesty: dict[str, dict] = {}
    for atype, field in (("carve_hit", "recovery_status"), ("file_data_hash", "hash_complete")):
        try:
            vals = con.execute(f'SELECT "{field}", count(*) FROM "{atype}" GROUP BY 1').fetchall()
        except duckdb.Error:
            continue
        if vals:
            honesty[atype] = {str(v or "null"): n for v, n in vals}
    metrics["honesty"] = honesty

    # coverage: which canonical disk artifacts exist for this evidence
    disk_types = {
        "file_record",
        "event_record",
        "usn_record",
        "registry_value",
        "prefetch_entry",
        "amcache_entry",
        "shellbag_entry",
        "browser_history",
        "srum_entry",
        "bam_entry",
        "task_entry",
        "recycle_item",
        "vss_snapshot",
        "command_history",
        "device_mount",
        "mru_entry",
        "sam_account",
        "wmi_subscription",
        "bits_job",
        "search_entry",
        "sync_trace",
        "fw_event",
        "wer_report",
        "reparse_point",
        "ntfs_object_id",
    }
    present = set(artifact_rows)
    metrics["coverage"] = {
        "present": sorted(present & disk_types),
        "absent": sorted(disk_types - present),
    }
    con.close()

    if args.json:
        Path(args.json).write_text(json.dumps(metrics, indent=2, default=str), encoding="utf-8")
        print(f"metrics written to {args.json}")
    print(f"extractors producing artifacts: {len(per_extractor)}")
    for xid, e in sorted(per_extractor.items()):
        arts = ", ".join(f"{a}={n}" for a, n in sorted(e["artifacts"].items()))
        print(f"  {xid}@{e['version']}: {arts}")
    if honesty:
        print("recovery/hash honesty:")
        for atype, dist in honesty.items():
            print(f"  {atype}: {dist}")
    print(
        f"disk artifact coverage: {len(present & disk_types)}/{len(disk_types)} "
        "canonical types present"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
