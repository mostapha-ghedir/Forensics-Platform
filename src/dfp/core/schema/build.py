"""Helpers to build canonical Arrow tables from plain dict rows (used by extractors, tests)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pyarrow as pa

from dfp.core.schema.entities import (
    ARTIFACT_SCHEMAS,
    process_entity_id,
    row_entity_id,
)


def parse_time(value: Any) -> datetime | None:
    if value is None or isinstance(value, datetime):
        return value
    text = str(value).replace("Z", "+00:00")
    dt = datetime.fromisoformat(text)
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def build_table(
    artifact_type: str,
    rows: list[dict[str, Any]],
    *,
    evidence_key: str,
    extractor_id: str,
    extractor_version: str,
    run_id: str,
    process_ids: dict[int, str] | None = None,
) -> pa.Table:
    """Fill provenance and derived ids, then cast to the canonical schema.

    `process_ids` maps pid -> process entity_id so non-process rows can reference their owner.
    """
    schema = ARTIFACT_SCHEMAS[artifact_type]()
    out: list[dict[str, Any]] = []
    for i, raw in enumerate(rows):
        row = dict(raw)
        for tf in (
            "create_time",
            "timestamp",
            "last_modified",
            "last_run_time",
            "load_time",
            "mtime",
            "crtime",
            "atime",
            "last_write",
            "time",
            "deleted_time",
            "si_crtime",
            "si_mtime",
            "fn_crtime",
            "fn_mtime",
            "target_crtime",
            "target_mtime",
            "target_atime",
            "creation_time",
            "visit_time",
            "last_visit_time",
            "compile_time",
            "link_time",
            "mod_time",
            # disk pack v0.12.0 (ADR-0043): timestamp columns of the new disk
            # artifact types — names added, none renamed, so old rows are unchanged
            "command_time",
            "event_time",
            "created_time",
            "modified_time",
            "crawl_time",
            "first_seen",
            "last_seen",
            "entry_time",
            "last_login",
            "password_last_set",
            "last_failed_login",
            "module_timestamp",
            "last_activity",
        ):
            if tf in row:
                row[tf] = parse_time(row[tf])
        if artifact_type == "process" and not row.get("entity_id"):
            ct = row.get("create_time")
            row["entity_id"] = process_entity_id(
                evidence_key, row.get("eprocess_addr"), row["pid"], ct.isoformat() if ct else None
            )
        elif not row.get("entity_id"):
            row["entity_id"] = row_entity_id(artifact_type, evidence_key, i, sorted(row.items()))
        if artifact_type != "process" and process_ids and row.get("owner_pid") is not None:
            row.setdefault("owner_entity_id", process_ids.get(row["owner_pid"]))
        row.update(
            evidence_key=evidence_key,
            extractor_id=extractor_id,
            extractor_version=extractor_version,
            run_id=run_id,
            source_ref=row.get("source_ref"),
        )
        out.append({f.name: row.get(f.name) for f in schema})
    return pa.Table.from_pylist(out, schema=schema)
