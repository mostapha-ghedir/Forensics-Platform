"""Raw artifact tables, served straight from the immutable Parquet files.

Extractors write Parquet; the DuckDB catalog only holds an index (`artifact_index`). A memory
image can yield millions of rows, so nothing here ever loads a table into memory: each request is
ONE bounded DuckDB query over `read_parquet(...)`, which pushes down column projection, filters,
sort+limit and paging, so only the row groups it needs are read.

Safety rules (evidence-derived text is untrusted):
  * column names are never taken from input: they are validated against the Parquet schema and
    then quoted; values are always bound parameters;
  * only files registered in `artifact_index` for that evidence, inside the case's artifacts
    directory, can be read;
  * every query has a wall-clock limit and a memory limit, and page size is capped.
"""

from __future__ import annotations

import json
import re
import threading
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any

import duckdb
import pyarrow as pa
import pyarrow.parquet as pq

from dfp.core.store import Catalog

MAX_LIMIT = 500
CELL_MAX = 600  # long text is cut in lists; the row-detail call returns it whole
COUNT_CAP = 100_000  # "at least this many" when a filter forces a scan
QUERY_TIMEOUT = 20.0
MAX_FILTERS = 8
INTERNAL = ("evidence_key", "extractor_version", "run_id")  # provenance noise for lists
_HEX_NAME = re.compile(r"(addr|address|vpn|offset|routine)$")
_OPS = {"contains", "eq", "ne", "gt", "lt", "empty", "notempty"}
_SRC = "read_parquet(?, union_by_name=true, filename=true, file_row_number=true)"


class TableError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


def _quote(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _kind(name: str, typ: pa.DataType) -> str:
    if pa.types.is_boolean(typ):
        return "bool"
    if pa.types.is_timestamp(typ):
        return "time"
    if pa.types.is_unsigned_integer(typ) and typ.bit_width == 64:
        return "hex" if _HEX_NAME.search(name) else "big"
    if pa.types.is_integer(typ):
        return "int"
    if pa.types.is_floating(typ):
        return "float"
    return "text"


# ───────────────────────────── discovery ─────────────────────────────


def _registered(catalog_path: Path, artifacts_dir: Path, key: str) -> OrderedDict[str, list[dict]]:
    """artifact_type -> registered files that really exist under the case's artifacts dir."""
    root = artifacts_dir.resolve()
    with Catalog(catalog_path, read_only=True) as cat:
        rows = cat.query(
            "SELECT artifact_type, extractor_id, extractor_version, path, row_count "
            "FROM artifact_index WHERE evidence_key = ? ORDER BY artifact_type, extractor_id",
            [key],
        ).to_pylist()
    out: OrderedDict[str, list[dict]] = OrderedDict()
    for r in rows:
        p = Path(r["path"]).resolve()
        if not p.is_file() or root not in p.parents:
            continue
        out.setdefault(r["artifact_type"], []).append({**r, "path": str(p), "name": p.name})
    return out


def _columns(files: list[dict]) -> list[dict]:
    seen: OrderedDict[str, dict] = OrderedDict()
    for f in files:
        for field in pq.read_schema(f["path"]):  # footer only: cheap
            seen.setdefault(
                field.name,
                {
                    "name": field.name,
                    "type": str(field.type),
                    "kind": _kind(field.name, field.type),
                    "internal": field.name in INTERNAL,
                },
            )
    return list(seen.values())


def list_tables(catalog_path: Path, artifacts_dir: Path, key: str) -> list[dict]:
    out = []
    for kind, files in _registered(catalog_path, artifacts_dir, key).items():
        out.append(
            {
                "artifact_type": kind,
                "rows": sum(int(f["row_count"] or 0) for f in files),
                "files": [
                    {
                        "extractor_id": f["extractor_id"],
                        "extractor_version": f["extractor_version"],
                        "rows": int(f["row_count"] or 0),
                        "name": f["name"],
                    }
                    for f in files
                ],
                "columns": _columns(files),
            }
        )
    out.sort(key=lambda t: -t["rows"])
    return out


def artifact_types(catalog_path: Path, artifacts_dir: Path, key: str) -> list[dict]:
    """Back-compat shape used by the overview: [{artifact_type, n}]."""
    return [{"artifact_type": t["artifact_type"], "n": t["rows"]} for t in list_tables(catalog_path,
        artifacts_dir, key)]


# ───────────────────────────── querying ─────────────────────────────


class _Source:
    """One artifact type: its files and validated column metadata."""

    def __init__(self, catalog_path: Path, artifacts_dir: Path, key: str, kind: str) -> None:
        reg = _registered(catalog_path, artifacts_dir, key)
        if kind not in reg:
            raise TableError(404, f"no artifact table '{kind}' for this evidence")
        self.files = reg[kind]
        self.paths = [f["path"] for f in self.files]
        self.cols = {c["name"]: c for c in _columns(self.files)}

    def col(self, name: str) -> dict:
        if name not in self.cols:
            raise TableError(400, f"unknown column '{name}'")
        return self.cols[name]

    # expression that returns the value in a JSON-safe, display-ready form
    def display(self, name: str, *, truncate: bool = True) -> str:
        c, q = self.col(name), _quote(name)
        k = c["kind"]
        if k == "text":
            return f"left({q}, {CELL_MAX})" if truncate else q
        if k == "hex":  # 64-bit addresses exceed JS's 2^53: send as hex text
            return f"CASE WHEN {q} IS NULL THEN NULL ELSE '0x' || lower(printf('%x', {q})) END"
        if k in ("big", "time"):
            return f"CAST({q} AS VARCHAR)"
        return q

    # expression usable for substring matching
    def text_of(self, name: str) -> str:
        c, q = self.col(name), _quote(name)
        if c["kind"] == "text":
            return q
        if c["kind"] == "hex":
            return f"('0x' || lower(printf('%x', {q})))"
        return f"CAST({q} AS VARCHAR)"


def _like(v: str) -> str:
    return "%" + v.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def _num(kind: str, v: str) -> int | float:
    try:
        if kind == "float":
            return float(v)
        return int(v, 16) if v.lower().startswith("0x") else int(v)
    except ValueError as exc:
        raise TableError(400, f"'{v}' is not a number") from exc


def _where(src: _Source, q: str, filters: list[dict]) -> tuple[str, list[Any]]:
    parts: list[str] = []
    params: list[Any] = []
    q = (q or "").strip()
    if q:
        ors: list[str] = []
        for name, c in src.cols.items():
            if c["internal"]:
                continue
            if c["kind"] == "text":
                ors.append(f"{_quote(name)} ILIKE ? ESCAPE '\\'")
                params.append(_like(q))
        if re.fullmatch(r"\d{1,18}", q):  # a bare number is most likely a PID / port / TID
            for name, c in src.cols.items():
                if c["kind"] == "int" and re.search(r"(pid|tid|port)$", name):
                    ors.append(f"{_quote(name)} = ?")
                    params.append(int(q))
        if re.fullmatch(r"0x[0-9a-fA-F]{1,16}", q):
            for name, c in src.cols.items():
                if c["kind"] == "hex":
                    ors.append(f"{src.text_of(name)} ILIKE ?")
                    params.append(_like(q.lower()))
        parts.append("(" + " OR ".join(ors) + ")" if ors else "FALSE")
    for f in filters[:MAX_FILTERS]:
        name, op, val = f.get("c", ""), f.get("op", "contains"), str(f.get("v", ""))
        if op not in _OPS:
            raise TableError(400, f"bad operator '{op}'")
        c = src.col(name)
        qn = _quote(name)
        if op == "empty":
            parts.append(f"({qn} IS NULL" + (f" OR {qn} = ''" if c["kind"] == "text" else "") + ")")
        elif op == "notempty":
            text_part = f" AND {qn} <> ''" if c["kind"] == "text" else ""
            parts.append(f"({qn} IS NOT NULL{text_part})")
        elif op == "contains":
            parts.append(f"{src.text_of(name)} ILIKE ? ESCAPE '\\'")
            params.append(_like(val))
        else:
            sql_op = {"eq": "=", "ne": "<>", "gt": ">", "lt": "<"}[op]
            k = c["kind"]
            if k in ("int", "hex", "big", "float"):
                if k == "big" and not val.lower().startswith("0x"):
                    parts.append(f"{qn} {sql_op} CAST(? AS UBIGINT)")
                    params.append(str(_num("int", val)))
                else:
                    parts.append(f"{qn} {sql_op} ?")
                    params.append(_num(k, val))
            elif k == "bool":
                if val.lower() not in ("true", "false", "1", "0", "yes", "no"):
                    raise TableError(400, f"'{val}' is not true/false")
                parts.append(f"{qn} {sql_op} ?")
                params.append(val.lower() in ("true", "1", "yes"))
            elif k == "time":
                parts.append(f"{qn} {sql_op} CAST(? AS TIMESTAMP WITH TIME ZONE)")
                params.append(val)
            else:
                parts.append(f"{qn} {sql_op} ?")
                params.append(val)
    return (" WHERE " + " AND ".join(parts)) if parts else "", params


def _run(sql: str, params: list[Any]) -> tuple[list[str], list[tuple]]:
    con = duckdb.connect(":memory:")
    timer = threading.Timer(QUERY_TIMEOUT, con.interrupt)
    try:
        con.execute("SET memory_limit='768MB'; SET threads=2; SET enable_progress_bar=false")
        timer.start()
        cur = con.execute(sql, params)
        cols = [d[0] for d in cur.description]
        return cols, cur.fetchall()
    except duckdb.InterruptException as exc:
        raise TableError(408, "the query took too long: add a filter to narrow it") from exc
    except duckdb.Error as exc:
        raise TableError(400, f"query rejected: {str(exc).splitlines()[0][:200]}") from exc
    finally:
        timer.cancel()
        con.close()


def parse_filters(raw: str) -> list[dict]:
    if not raw:
        return []
    try:
        data = json.loads(raw)
    except ValueError as exc:
        raise TableError(400, "filters must be JSON") from exc
    if not isinstance(data, list) or not all(isinstance(x, dict) for x in data):
        raise TableError(400, "filters must be a list of objects")
    return data[:MAX_FILTERS]


def rows(
    catalog_path: Path,
    artifacts_dir: Path,
    key: str,
    kind: str,
    *,
    limit: int = 100,
    offset: int = 0,
    q: str = "",
    sort: str = "",
    direction: str = "asc",
    filters: list[dict] | None = None,
    cols: list[str] | None = None,
) -> dict:
    t0 = time.perf_counter()
    src = _Source(catalog_path, artifacts_dir, key, kind)
    limit = max(1, min(int(limit), MAX_LIMIT))
    offset = max(0, int(offset))
    names = [
        c
        for c in (cols or src.cols)
        if c in src.cols and not (cols is None and src.cols[c]["internal"])
    ]
    if not names:
        names = [c for c in src.cols if not src.cols[c]["internal"]]
    where, wparams = _where(src, q, filters or [])
    select = ", ".join(f"{src.display(n)} AS {_quote(n)}" for n in names)
    select += ", regexp_extract(filename, '[^/\\\\]+$') AS _f, file_row_number AS _n"
    order = "ORDER BY filename, file_row_number"
    if sort:
        src.col(sort)
        direction_sql = "DESC" if direction == "desc" else "ASC"
        order = (
            f"ORDER BY {_quote(sort)} {direction_sql} NULLS LAST,"
            " filename, file_row_number"
        )
    sql = f"SELECT {select} FROM {_SRC}{where} {order} LIMIT {limit} OFFSET {offset}"
    heads, data = _run(sql, [src.paths, *wparams])
    out_rows = [dict(zip(heads, r, strict=True)) for r in data]

    if not where:  # parquet metadata answers this instantly
        _, c = _run(f"SELECT count(*) FROM {_SRC}", [src.paths])
        total, capped = int(c[0][0]), False
    else:
        _, c = _run(f"SELECT count(*) FROM (SELECT 1 FROM {_SRC}{where} LIMIT {COUNT_CAP + 1})",
            [src.paths, *wparams])
        total = int(c[0][0])
        capped = total > COUNT_CAP
        total = min(total, COUNT_CAP)
    return {
        "kind": kind,
        "columns": names,
        "rows": out_rows,
        "total": total,
        "total_capped": capped,
        "offset": offset,
        "limit": limit,
        "ms": round((time.perf_counter() - t0) * 1000),
    }


def facet(
    catalog_path: Path,
    artifacts_dir: Path,
    key: str,
    kind: str,
    column: str,
    *,
    q: str = "",
    filters: list[dict] | None = None,
    top: int = 25,
) -> dict:
    """Most common values of one column (for one-click filtering)."""
    src = _Source(catalog_path, artifacts_dir, key, kind)
    src.col(column)
    where, wparams = _where(src, q, filters or [])
    sql = (
        f"SELECT {src.display(column)} AS v, count(*) AS n FROM {_SRC}{where} "
        f"GROUP BY 1 ORDER BY n DESC, v NULLS LAST LIMIT {max(1, min(top, 50))}"
    )
    _, data = _run(sql, [src.paths, *wparams])
    return {"column": column, "values": [{"v": v, "n": int(n)} for v, n in data]}


def row(catalog_path: Path, artifacts_dir: Path, key: str, kind: str, file: str, n: int) -> dict:
    """One row, complete (no truncation)."""
    src = _Source(catalog_path, artifacts_dir, key, kind)
    match = [f for f in src.files if f["name"] == file]
    if not match:
        raise TableError(404, "unknown file")
    names = list(src.cols)
    select = ", ".join(f"{src.display(c, truncate=False)} AS {_quote(c)}" for c in names)
    sql = f"SELECT {select} FROM read_parquet(?, file_row_number=true) WHERE file_row_number = ?"
    heads, data = _run(sql, [[match[0]["path"]], int(n)])
    if not data:
        raise TableError(404, "no such row")
    return {"kind": kind, "row": dict(zip(heads, data[0], strict=True)), "file": file}
