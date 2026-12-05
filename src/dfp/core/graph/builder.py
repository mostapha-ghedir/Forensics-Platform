"""Entity/relation graph, derived from artifacts (rebuildable; never the source of truth).

Nodes: processes, remote endpoints, files (disk side). Edges: parent_of,
connected_to, handle_to, executed_from, read, wrote. A process's parent is the
latest process with that PID created at or before the child, which guards
against PID reuse.

The memory+disk fusion edges (ADR-0036, disk-pack plan F.0/F.4):
  * executed_from: a process's image matches a file on disk (normalization
    drops drive letters and \\Device\\HarddiskVolumeN prefixes);
  * read / wrote: a process holds a file handle whose granted access admits
    FILE_READ_DATA (0x1) or FILE_WRITE_DATA (0x2)/GENERIC_WRITE — direction
    says what the open handle allowed, not what was actually done.
"""

from __future__ import annotations

from dataclasses import dataclass

import duckdb
import pyarrow as pa

from dfp.core.schema import ARTIFACT_SCHEMAS
from dfp.core.store import Catalog

_NODES = """
SELECT entity_id, 'process' AS kind, name AS label,
       json_object('pid', pid, 'image_path', image_path) AS props
FROM process
UNION ALL
SELECT DISTINCT 'ep:' || remote_addr || ':' || CAST(remote_port AS VARCHAR), 'endpoint',
       remote_addr || ':' || CAST(remote_port AS VARCHAR), NULL
FROM connection WHERE remote_addr IS NOT NULL AND remote_port IS NOT NULL
UNION ALL
SELECT DISTINCT entity_id, 'file', path,
       json_object('size', size, 'is_deleted', is_deleted) AS props
FROM file_record WHERE path IS NOT NULL
"""

_EDGES = """
SELECT par.entity_id AS src, p.entity_id AS dst, 'parent_of' AS kind, p.source_ref AS source_ref
FROM process p JOIN process par
  ON par.pid = p.ppid AND par.entity_id <> p.entity_id
 AND (par.create_time IS NULL OR p.create_time IS NULL OR par.create_time <= p.create_time)
QUALIFY row_number() OVER (PARTITION BY p.entity_id ORDER BY par.create_time DESC NULLS LAST) = 1
UNION ALL
SELECT owner_entity_id, 'ep:' || remote_addr || ':' || CAST(remote_port AS VARCHAR),
       'connected_to', source_ref
FROM connection
WHERE owner_entity_id IS NOT NULL AND remote_addr IS NOT NULL AND remote_port IS NOT NULL
UNION ALL
SELECT h.owner_entity_id, t.entity_id, 'handle_to', h.source_ref
FROM handle h JOIN process t ON t.pid = h.target_pid
WHERE h.owner_entity_id IS NOT NULL AND h.handle_type = 'Process'
UNION ALL
SELECT p.entity_id AS src, f.entity_id AS dst, 'executed_from' AS kind,
       'exec:' || p.entity_id AS source_ref
FROM process p JOIN file_record f
  ON lower(f.path) = lower(
        CASE WHEN p.image_path LIKE '_:%' THEN substring(p.image_path, 3)
             ELSE p.image_path END)
WHERE p.image_path IS NOT NULL AND p.image_path <> ''
UNION ALL
SELECT h.owner_entity_id AS src, f.entity_id AS dst, 'read' AS kind, h.source_ref
FROM handle h JOIN file_record f
  ON f.path IS NOT NULL
 AND contains(lower(h.target_name), lower(f.path))
WHERE h.owner_entity_id IS NOT NULL AND h.handle_type = 'File'
  AND h.granted_access IS NOT NULL AND h.granted_access & 1 <> 0
UNION ALL
SELECT h.owner_entity_id AS src, f.entity_id AS dst, 'wrote' AS kind, h.source_ref
FROM handle h JOIN file_record f
  ON f.path IS NOT NULL
 AND contains(lower(h.target_name), lower(f.path))
WHERE h.owner_entity_id IS NOT NULL AND h.handle_type = 'File'
  AND h.granted_access IS NOT NULL
  AND (h.granted_access & 2 <> 0 OR h.granted_access & 1073741824 <> 0)
"""


@dataclass(frozen=True)
class GraphTables:
    nodes: pa.Table
    edges: pa.Table


def build_graph_tables(tables: dict[str, pa.Table]) -> GraphTables:
    """Build the graph from whatever artifact tables are present; missing
    kinds contribute nothing (the caller's dict usually carries every
    canonical empty table already)."""
    con = duckdb.connect()
    for name in ("process", "connection", "handle", "file_record"):
        table = tables.get(name)
        if table is None:
            table = pa.Table.from_pylist([], schema=ARTIFACT_SCHEMAS[name]())
        con.register(name, table)
    return GraphTables(
        nodes=con.sql(_NODES).to_arrow_table(), edges=con.sql(_EDGES).to_arrow_table()
    )


def store_graph(catalog: Catalog, evidence_key: str, graph: GraphTables) -> None:
    catalog.replace_rows(
        "nodes",
        evidence_key,
        [{"evidence_key": evidence_key, **r} for r in graph.nodes.to_pylist()],
    )
    catalog.replace_rows(
        "edges",
        evidence_key,
        [{"evidence_key": evidence_key, **r} for r in graph.edges.to_pylist()],
    )


def process_tree(tables: dict[str, pa.Table], graph: GraphTables) -> list[dict]:
    """Process tree as nested dicts (a *view* over the graph)."""
    proc_tbl = tables["process"]
    if "create_time" in proc_tbl.column_names and pa.types.is_timestamp(
        proc_tbl.schema.field("create_time").type
    ):
        # Drop tz before to_pylist(): avoids Arrow tz->string formatting issues on Windows
        # and avoids requiring pytz/zoneinfo for tz-aware scalar conversion.
        naive = proc_tbl.column("create_time").cast(pa.timestamp("us"))
        proc_tbl = proc_tbl.set_column(
            proc_tbl.schema.get_field_index("create_time"), "create_time", naive
        )
    procs = {r["entity_id"]: r for r in proc_tbl.to_pylist()}
    children: dict[str, list[str]] = {}
    has_parent: set[str] = set()
    for e in graph.edges.to_pylist():
        if e["kind"] == "parent_of":
            children.setdefault(e["src"], []).append(e["dst"])
            has_parent.add(e["dst"])

    def node(eid: str) -> dict:
        p = procs[eid]
        return {
            "entity_id": eid,
            "pid": p["pid"],
            "name": p["name"],
            "image_path": p["image_path"],
            "children": [
                node(c) for c in sorted(children.get(eid, []), key=lambda c: procs[c]["pid"])
            ],
        }

    roots = sorted((e for e in procs if e not in has_parent), key=lambda e: procs[e]["pid"])
    return [node(r) for r in roots]
