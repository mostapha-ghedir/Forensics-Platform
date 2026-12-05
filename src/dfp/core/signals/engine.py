"""Run declarative (SQL) signals in a locked-down in-memory DuckDB.

Signals only ever see in-memory copies of the case tables. External access is disabled and the
configuration locked BEFORE any community SQL runs, so a signal cannot read files, write files,
attach databases or touch the network (invariant 7: evidence-derived and contributed content is
untrusted).
"""

from __future__ import annotations

import logging
import re
from collections import deque
from dataclasses import dataclass, replace
from typing import Any

import duckdb
import pyarrow as pa

from dfp.core.attack import tactic_of
from dfp.core.baselines import get_baseline_registry
from dfp.core.graph import GraphTables
from dfp.core.plugins.registry import PluginEntry

_ALLOWED_START = re.compile(r"^\s*(with|select)\b", re.IGNORECASE)

log = logging.getLogger(__name__)


class SignalError(Exception):
    pass


@dataclass(frozen=True)
class SignalHit:
    signal_id: str
    signal_version: str
    entity_id: str
    summary: str
    detail: str
    weight: float
    group: str
    confidence: float = 0.5  # UNCALIBRATED; 0.5 = no information (ADR-0028)
    # Baseline matches (populated by enrich_with_baselines)
    baseline_matches: tuple[str, ...] = ()
    baseline_explanations: tuple[str, ...] = ()
    level: int = 1  # 1 = read artifacts; >1 = derived from other signals (meta-signal)


def _strip_comments(sql: str) -> str:
    return re.sub(r"--[^\n]*", "", sql)


def locked_connection(tables: dict[str, pa.Table], graph: GraphTables) -> duckdb.DuckDBPyConnection:
    con = duckdb.connect()
    everything = {**tables, "nodes": graph.nodes, "edges": graph.edges}
    for name, table in everything.items():
        con.register("_src", table)
        con.execute(f'CREATE TABLE "{name}" AS SELECT * FROM _src')
        con.unregister("_src")
    con.execute("SET enable_external_access=false")
    con.execute("SET lock_configuration=true")
    return con


def run_signal(con: duckdb.DuckDBPyConnection, entry: PluginEntry) -> list[SignalHit]:
    m = entry.manifest
    sql_path = entry.directory / "signal.sql"
    if not sql_path.is_file() or m.signal is None:
        raise SignalError(f"{m.id}: missing signal.sql or signal spec")
    sql = sql_path.read_text(encoding="utf-8")
    if not _ALLOWED_START.match(_strip_comments(sql)):
        raise SignalError(f"{m.id}: signal SQL must be a single SELECT/WITH statement")
    try:
        result = con.sql(sql).to_arrow_table()
    except duckdb.Error as exc:
        raise SignalError(f"{m.id}: {exc}") from exc
    missing = {"entity_id", "summary"} - set(result.column_names)
    if missing:
        raise SignalError(f"{m.id}: result lacks columns {sorted(missing)}")
    hits = []
    for row in result.to_pylist():
        hits.append(
            SignalHit(
                signal_id=m.id,
                signal_version=m.version,
                entity_id=row["entity_id"],
                summary=str(row["summary"]),
                detail=str(row.get("detail") or ""),
                weight=m.signal.weight,
                group=m.signal.group,
                confidence=m.signal.confidence,
                level=m.signal.level,
            )
        )
    return hits


def _artifact_for_signal(entry: PluginEntry) -> str | None:
    """Artifact type for baseline enrichment, from the manifest (ADR-0028).

    Replaces the hard-coded dict in this module: `dfp.core` must not know which pack owns
    which signal id, so the signal declares its own artifact.
    """
    if entry.manifest.signal is None:
        return None
    return entry.manifest.signal.baseline_artifact


def enrich_with_baselines(
    hits: list[SignalHit], tables: dict[str, pa.Table], entries: list[PluginEntry] | None = None
) -> list[SignalHit]:
    """Enrich signal hits with matching baseline rules (benign explanations).

    The artifact type comes from each signal's manifest (`baseline_artifact`, ADR-0028), so
    `dfp.core` never has to know which pack owns which signal id.
    """
    registry = get_baseline_registry()
    enriched: list[SignalHit] = []
    # Group each artifact's rows by owning entity ONCE (was: the whole table converted to Python
    # objects once per signal hit, i.e. O(hits x rows)).
    grouped: dict[str, dict[Any, list[dict[str, Any]]]] = {}

    # Build signal_id -> artifact lookup from the entries that produced these hits
    artifact_by_signal: dict[str, str | None] = {}
    if entries is not None:
        for e in entries:
            artifact_by_signal[e.manifest.id] = _artifact_for_signal(e)

    def rows_of(artifact: str, entity_id: str) -> list[dict[str, Any]]:
        if artifact not in grouped:
            # process rows are grouped by their own entity_id; memory-pack
            # artifacts by their owning process; disk artifacts (no owner
            # columns) by their own entity_id.
            has_owner = artifact != "process" and any(
                f.name == "owner_entity_id" for f in tables[artifact].schema
            )
            key = "owner_entity_id" if has_owner else "entity_id"
            index: dict[Any, list[dict[str, Any]]] = {}
            for r in tables[artifact].to_pylist():
                index.setdefault(r.get(key), []).append(r)
            grouped[artifact] = index
        rows = grouped[artifact].get(entity_id, [])

        # Enrich memory_region with process name for baseline rules
        # using process_name_contains
        if artifact == "memory_region" and "process" in tables:
            process_map = {}
            for r in tables["process"].to_pylist():
                process_map[r["entity_id"]] = r.get("name", "")
            for row in rows:
                owner_eid = row.get("owner_entity_id")
                if owner_eid and owner_eid in process_map:
                    row["process_name"] = process_map[owner_eid]
        return rows

    for hit in hits:
        artifact = artifact_by_signal.get(hit.signal_id)
        if not artifact or artifact not in tables:
            enriched.append(hit)
            continue

        entity_rows = rows_of(artifact, hit.entity_id)

        if not entity_rows:
            enriched.append(hit)
            continue

        # Get baseline matches for these rows
        matches = registry.find_matches(artifact, entity_rows)
        if not matches:
            enriched.append(hit)
            continue

        # Collect all matching rules
        matched_rules: list[str] = []
        explanations: list[str] = []
        for rule_list in matches.values():
            for rule in rule_list:
                if rule.id not in matched_rules:  # one row per RWX region must not repeat the text
                    matched_rules.append(rule.id)
                    explanations.append(rule.benign_explanation)

        if matched_rules:
            log.debug(f"Baseline matched for {hit.signal_id} ({hit.entity_id}): {matched_rules}")
            enriched.append(
                replace(
                    hit,
                    baseline_matches=tuple(matched_rules),
                    baseline_explanations=tuple(explanations),
                )
            )
        else:
            enriched.append(hit)

    return enriched


MAX_LINEAGE_DEPTH = 10
_HITS_SCHEMA = pa.schema(
    [
        ("signal_id", pa.string()),
        ("entity_id", pa.string()),
        ("summary", pa.string()),
        ("weight", pa.float64()),
        ("grp", pa.string()),
        ("confidence", pa.float64()),
        ("level", pa.int64()),
        (
            "benign",
            pa.int64(),
        ),  # >0: a baseline rule explains this hit away; meta-signals ignore it
    ]
)
_TACTICS_SCHEMA = pa.schema([("signal_id", pa.string()), ("tactic", pa.string())])
_LINEAGE_SCHEMA = pa.schema(
    [("ancestor", pa.string()), ("descendant", pa.string()), ("depth", pa.int64())]
)


def lineage_rows(graph: GraphTables) -> list[dict[str, Any]]:
    """Transitive closure of parent_of: every (ancestor, descendant, depth) up to a depth cap."""
    children: dict[str, list[str]] = {}
    for e in graph.edges.to_pylist():
        if e["kind"] == "parent_of":
            children.setdefault(e["src"], []).append(e["dst"])
    rows: list[dict[str, Any]] = []
    for root in children:
        seen, queue = {root}, deque([(root, 0)])
        while queue:
            node, depth = queue.popleft()
            if depth >= MAX_LINEAGE_DEPTH:
                continue
            for child in children.get(node, ()):
                if child not in seen:
                    seen.add(child)
                    rows.append({"ancestor": root, "descendant": child, "depth": depth + 1})
                    queue.append((child, depth + 1))
    return rows


def _replace_table(con: duckdb.DuckDBPyConnection, name: str, table: pa.Table) -> None:
    con.register("_meta_src", table)
    con.execute(f'CREATE OR REPLACE TABLE "{name}" AS SELECT * FROM _meta_src')
    con.unregister("_meta_src")


def register_meta_tables(
    con: duckdb.DuckDBPyConnection,
    hits: list[SignalHit],
    graph: GraphTables,
    entries: list[PluginEntry],
    tactic_overrides: dict[str, list[str]] | None = None,
) -> None:
    """Tables a level>=2 signal may read, besides the artifact tables:

    signal_hits(signal_id, entity_id, summary, weight, grp, confidence, level, benign)
    signal_tactics(signal_id, tactic)       -- from each signal's ATT&CK references
    lineage(ancestor, descendant, depth)    -- process tree closure
    """
    _replace_table(
        con,
        "signal_hits",
        pa.Table.from_pylist(
            [
                {
                    "signal_id": h.signal_id,
                    "entity_id": h.entity_id,
                    "summary": h.summary,
                    "weight": float(h.weight),
                    "grp": h.group,
                    "confidence": float(h.confidence),
                    "level": h.level,
                    "benign": len(h.baseline_matches),
                }
                for h in hits
            ],
            schema=_HITS_SCHEMA,
        ),
    )
    pairs: set[tuple[str, str]] = set()
    for e in entries:
        for a in e.manifest.attack:
            pairs.add((e.manifest.id, tactic_of(a.technique)))
    for sid, tactics in (tactic_overrides or {}).items():
        pairs.update((sid, t) for t in tactics)
    pairs = {(s, t) for s, t in pairs if t != "other"}
    _replace_table(
        con,
        "signal_tactics",
        pa.Table.from_pylist(
            [{"signal_id": s, "tactic": t} for s, t in sorted(pairs)], schema=_TACTICS_SCHEMA
        ),
    )
    _replace_table(
        con, "lineage", pa.Table.from_pylist(lineage_rows(graph), schema=_LINEAGE_SCHEMA)
    )


def run_signals(
    tables: dict[str, pa.Table],
    graph: GraphTables,
    entries: list[PluginEntry],
    *,
    prior_hits: list[SignalHit] | None = None,
    tactic_overrides: dict[str, list[str]] | None = None,
    tactic_entries: list[PluginEntry] | None = None,
) -> list[SignalHit]:
    """Run signals level by level: level 1 reads artifacts, level N reads what levels < N found.

    `prior_hits` / `tactic_overrides` / `tactic_entries` exist so a meta-signal can be tested
    with hand-written lower-level hits (see dfp.core.signals.testing)."""
    con = locked_connection(tables, graph)
    try:
        by_level: dict[int, list[PluginEntry]] = {}
        for e in entries:
            by_level.setdefault(e.manifest.signal.level if e.manifest.signal else 1, []).append(e)
        known = list(prior_hits or [])
        out: list[SignalHit] = []
        for level in sorted(by_level):
            if level > 1:
                register_meta_tables(con, known, graph, tactic_entries or entries, tactic_overrides)
            batch = [hit for e in by_level[level] for hit in run_signal(con, e)]
            if level == 1:
                batch = enrich_with_baselines(batch, tables, by_level[level])
            out.extend(batch)
            known.extend(batch)
        return out
    finally:
        con.close()
