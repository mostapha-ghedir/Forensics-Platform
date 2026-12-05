"""One merged, time-ordered list of every timestamp the image really contains.

A memory image is a snapshot, so it has few clocks: process start, UserAssist last run, Shimcache
last modified, kernel-module timestamps. Each lives in a different artifact table; this reads them
straight from Parquet (like dfp.api.tables) and merges them, so an investigator can scroll one
timeline and see what happened around a suspicious moment. Bounded: capped page size, time limit.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from dfp.api import tables as raw

# artifact -> (time column, event kind, label column, detail column or None)
# event kind None = take it from the row's own column (disk timeline_event).
SOURCES: dict[str, tuple[str, str, str, str | None]] = {
    "process": ("create_time", "process_start", "name", "image_path"),
    "userassist": ("last_run_time", "program_run", "app_name", None),
    "shimcache": ("last_modified", "file_seen", "path", None),
    "kernel_module": ("timestamp", "module_timestamp", "module_name", "path"),
    "timeline_event": ("time", None, "summary", "detail"),
}
MAX_LIMIT = 1000


def _union(src: dict[str, raw._Source]) -> tuple[str, list[Any]]:
    parts: list[str] = []
    params: list[Any] = []
    for kind, s in src.items():
        tcol, ev, lcol, dcol = SOURCES[kind]
        q = raw._quote
        pid = (
            f"CAST({q('pid')} AS BIGINT)"
            if "pid" in s.cols
            else (f"CAST({q('owner_pid')} AS BIGINT)" if "owner_pid" in s.cols else "NULL")
        )
        if kind == "process":
            ent = q("entity_id") if "entity_id" in s.cols else "NULL"
        elif kind == "timeline_event":
            # ref_entity_id points at the originating artifact row, so flagged
            # entities (signal hits) light up on the timeline
            ent = q("ref_entity_id") if "ref_entity_id" in s.cols else "NULL"
        else:
            ent = q("owner_entity_id") if "owner_entity_id" in s.cols else "NULL"
        kind_expr = f"CAST({q('event_kind')} AS VARCHAR)" if ev is None else f"'{ev}'"
        detail_expr = f"CAST({q(dcol)} AS VARCHAR)" if dcol and dcol in s.cols else "NULL"
        parts.append(
            f"SELECT {q(tcol)} AS t, {kind_expr} AS kind, CAST({q(lcol)} AS VARCHAR) AS label, "
            f"{detail_expr} AS detail, "
            f"{pid} AS pid, CAST({ent} AS VARCHAR) AS entity_id "
            f"FROM read_parquet(?, union_by_name=true) WHERE {q(tcol)} IS NOT NULL"
        )
        params.append(s.paths)
    return " UNION ALL ".join(parts), params


def timeline(
    catalog_path: Path,
    artifacts_dir: Path,
    key: str,
    *,
    start: str = "",
    end: str = "",
    q: str = "",
    kinds: list[str] | None = None,
    entities: list[str] | None = None,
    flagged: set[str] | None = None,
    limit: int = 300,
    offset: int = 0,
) -> dict:
    reg = raw._registered(catalog_path, artifacts_dir, key)
    src: dict[str, raw._Source] = {}
    for kind in SOURCES:
        if kind not in reg:
            continue
        s = raw._Source(catalog_path, artifacts_dir, key, kind)
        if SOURCES[kind][0] in s.cols and SOURCES[kind][2] in s.cols:
            src[kind] = s
    if not src:
        return {"events": [], "total": 0, "range": None, "buckets": [], "sources": [], "kinds": []}
    union, uparams = _union(src)
    where, wparams = [], []
    if start:
        where.append("t >= CAST(? AS TIMESTAMP WITH TIME ZONE)")
        wparams.append(start)
    if end:
        where.append("t <= CAST(? AS TIMESTAMP WITH TIME ZONE)")
        wparams.append(end)
    if q.strip():
        where.append("(label ILIKE ? ESCAPE '\\' OR detail ILIKE ? ESCAPE '\\')")
        wparams += [raw._like(q.strip())] * 2
    if kinds:
        where.append("kind IN (" + ",".join("?" for _ in kinds[:8]) + ")")
        wparams += kinds[:8]
    if entities is not None:
        where.append("entity_id = ANY(?)")
        wparams.append(entities[:2000])
    w = (" WHERE " + " AND ".join(where)) if where else ""
    base = f"WITH u AS ({union}) SELECT * FROM u{w}"
    limit = max(1, min(limit, MAX_LIMIT))
    _, rows = raw._run(
        f"{base} ORDER BY t, kind, label LIMIT {limit} OFFSET {max(0, offset)}",
        [*uparams, *wparams],
    )
    _, meta = raw._run(
        f"WITH b AS ({base})"
        " SELECT count(*), CAST(min(t) AS VARCHAR), CAST(max(t) AS VARCHAR) FROM b",
        [*uparams, *wparams],
    )
    total, tmin, tmax = int(meta[0][0]), meta[0][1], meta[0][2]
    _, kind_rows = raw._run(
        f"WITH u AS ({union}) SELECT DISTINCT kind FROM u WHERE kind IS NOT NULL ORDER BY 1",
        uparams,
    )
    all_kinds = [str(r[0]) for r in kind_rows if r[0]]
    buckets: list[int] = []
    if total and tmin != tmax:  # 48-bucket density strip for the overview of the timeline
        _, h = raw._run(
            f"WITH b AS ({base}) "
            "SELECT greatest(0, least(47, CAST(floor("
            "(epoch(t) - epoch(CAST(? AS TIMESTAMP WITH TIME ZONE))) "
            "/ greatest(1e-9, (epoch(CAST(? AS TIMESTAMP WITH TIME ZONE)) "
            "- epoch(CAST(? AS TIMESTAMP WITH TIME ZONE))) / 48.0)) AS INTEGER))) AS k, "
            "count(*) FROM b GROUP BY 1",
            [*uparams, *wparams, tmin, tmax, tmin],
        )
        buckets = [0] * 48
        for k, n in h:
            buckets[int(k)] = int(n)
    fl = flagged or set()
    return {
        "events": [
            {
                "t": t if isinstance(t, str) else str(t),
                "kind": k,
                "label": lab,
                "detail": d,
                "pid": p,
                "entity_id": e,
                "flagged": bool(e and e in fl),
            }
            for t, k, lab, d, p, e in rows
        ],
        "total": total,
        "range": {"min": tmin, "max": tmax} if total else None,
        "buckets": buckets,
        "sources": sorted(src),
        "kinds": all_kinds,
    }
