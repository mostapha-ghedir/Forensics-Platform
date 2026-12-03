"""DuckDB catalog. The control process is the ONLY writer (ADR-0004); everyone else opens
it read-only."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import duckdb
import pyarrow as pa

from dfp.core.case.custody import utc_now_iso
from dfp.core.store.artifacts import ArtifactKey

_DDL = """
CREATE TABLE IF NOT EXISTS artifact_index (
    evidence_key VARCHAR, artifact_type VARCHAR, extractor_id VARCHAR,
    extractor_version VARCHAR, params_hash VARCHAR, schema_version VARCHAR,
    path VARCHAR, row_count BIGINT, registered_at VARCHAR,
    PRIMARY KEY (evidence_key, artifact_type, extractor_id, extractor_version,
                 params_hash, schema_version)
)
"""


_TABLES_DDL = [
    """CREATE TABLE IF NOT EXISTS nodes (
        evidence_key VARCHAR, entity_id VARCHAR, kind VARCHAR, label VARCHAR, props VARCHAR)""",
    """CREATE TABLE IF NOT EXISTS edges (
        evidence_key VARCHAR, src VARCHAR, dst VARCHAR, kind VARCHAR, source_ref VARCHAR)""",
    """CREATE TABLE IF NOT EXISTS signals (
        evidence_key VARCHAR, run_id VARCHAR, signal_id VARCHAR, signal_version VARCHAR,
        entity_id VARCHAR, summary VARCHAR, detail VARCHAR, weight DOUBLE, grp VARCHAR,
        baseline_matches VARCHAR, baseline_explanations VARCHAR)""",
    """CREATE TABLE IF NOT EXISTS findings (
        evidence_key VARCHAR, finding_id VARCHAR, hypothesis_id VARCHAR,
        hypothesis_version VARCHAR, title VARCHAR, score DOUBLE, severity VARCHAR,
        entities VARCHAR, chain VARCHAR, missing VARCHAR, benign VARCHAR, attack VARCHAR,
        verification VARCHAR, note VARCHAR, baseline_matches VARCHAR,
        baseline_explanations VARCHAR)""",
    """CREATE TABLE IF NOT EXISTS incidents (
        evidence_key VARCHAR, incident_id VARCHAR, title VARCHAR, score DOUBLE, severity VARCHAR,
        entities VARCHAR, finding_ids VARCHAR, stages VARCHAR, start_time VARCHAR, end_time VARCHAR,
        timeline VARCHAR, summary VARCHAR, labels VARCHAR, note VARCHAR)""",
]

# Column lists are fixed here, never derived from data (SQL is built only from these constants).
_COLUMNS: dict[str, tuple[str, ...]] = {
    "nodes": ("evidence_key", "entity_id", "kind", "label", "props"),
    "edges": ("evidence_key", "src", "dst", "kind", "source_ref"),
    "signals": (
        "evidence_key",
        "run_id",
        "signal_id",
        "signal_version",
        "entity_id",
        "summary",
        "detail",
        "weight",
        "grp",
        "baseline_matches",
        "baseline_explanations",
    ),
    "findings": (
        "evidence_key",
        "finding_id",
        "hypothesis_id",
        "hypothesis_version",
        "title",
        "score",
        "severity",
        "entities",
        "chain",
        "missing",
        "benign",
        "attack",
        "verification",
        "note",
        "baseline_matches",
        "baseline_explanations",
    ),
    "incidents": (
        "evidence_key",
        "incident_id",
        "title",
        "score",
        "severity",
        "entities",
        "finding_ids",
        "stages",
        "start_time",
        "end_time",
        "timeline",
        "summary",
        "labels",
        "note",
    ),
}


class Catalog:
    def __init__(self, db_path: Path, *, read_only: bool = False) -> None:
        self.read_only = read_only
        self.con = duckdb.connect(str(db_path), read_only=read_only)
        if not read_only:
            self.con.execute(_DDL)
            for ddl in _TABLES_DDL:
                self.con.execute(ddl)

    def close(self) -> None:
        self.con.close()

    def __enter__(self) -> Catalog:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def register(self, key: ArtifactKey, path: Path, row_count: int) -> None:
        if self.read_only:
            raise PermissionError("catalog opened read-only")
        self.con.execute(
            "INSERT OR REPLACE INTO artifact_index VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                key.evidence_key,
                key.artifact_type,
                key.extractor_id,
                key.extractor_version,
                key.params_hash,
                key.schema_version,
                str(path),
                row_count,
                utc_now_iso(),
            ],
        )

    def is_registered(self, key: ArtifactKey) -> bool:
        row = self.con.execute(
            "SELECT 1 FROM artifact_index WHERE evidence_key=? AND artifact_type=? "
            "AND extractor_id=? AND extractor_version=? AND params_hash=? AND schema_version=?",
            [
                key.evidence_key,
                key.artifact_type,
                key.extractor_id,
                key.extractor_version,
                key.params_hash,
                key.schema_version,
            ],
        ).fetchone()
        return row is not None

    def query(self, sql: str, params: list[Any] | None = None) -> pa.Table:
        """Run a read query. ALWAYS pass values via params, never by string formatting:
        text extracted from evidence is untrusted."""
        return self.con.sql(sql, params=params or None).to_arrow_table()

    def replace_rows(self, table: str, evidence_key: str, rows: list[dict[str, Any]]) -> None:
        """Replace all rows of `table` for one evidence (derived tables are rebuildable)."""
        if self.read_only:
            raise PermissionError("catalog opened read-only")
        cols = _COLUMNS[table]  # KeyError for unknown tables: no dynamic table names
        self.con.execute(f"DELETE FROM {table} WHERE evidence_key = ?", [evidence_key])
        if rows:
            marks = ", ".join("?" for _ in cols)
            self.con.executemany(
                f"INSERT INTO {table} ({', '.join(cols)}) VALUES ({marks})",
                [[r.get(c) for c in cols] for r in rows],
            )

    def artifact_paths(self, evidence_key: str) -> dict[str, list[str]]:
        rows = self.con.execute(
            "SELECT artifact_type, path FROM artifact_index WHERE evidence_key = ? "
            "ORDER BY artifact_type, extractor_id",
            [evidence_key],
        ).fetchall()
        out: dict[str, list[str]] = {}
        for artifact_type, path in rows:
            out.setdefault(artifact_type, []).append(path)
        return out
