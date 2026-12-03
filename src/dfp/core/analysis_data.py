"""Load a case's artifacts into Arrow tables (deduplicated by entity_id) for analysis layers."""

from __future__ import annotations

import duckdb
import pyarrow as pa
import pyarrow.parquet as pq

from dfp.core.schema import ARTIFACT_SCHEMAS
from dfp.core.store import Catalog


def _dedupe(table: pa.Table) -> pa.Table:
    if table.num_rows == 0:
        return table
    con = duckdb.connect()
    con.register("t", table)
    return con.sql("SELECT DISTINCT ON (entity_id) * FROM t ORDER BY entity_id").to_arrow_table()


def empty_tables() -> dict[str, pa.Table]:
    return {name: factory().empty_table() for name, factory in ARTIFACT_SCHEMAS.items()}


def load_artifacts(catalog: Catalog, evidence_key: str) -> dict[str, pa.Table]:
    """Every canonical artifact type is present (possibly empty) so SQL can always reference it."""
    tables = empty_tables()
    for artifact_type, paths in catalog.artifact_paths(evidence_key).items():
        if artifact_type not in tables:
            continue
        parts = [pq.read_table(p) for p in paths]
        tables[artifact_type] = _dedupe(pa.concat_tables(parts, promote_options="default"))
    return tables
