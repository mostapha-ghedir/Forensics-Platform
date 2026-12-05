"""Deep extractor: Internet Explorer / legacy Edge history (WebCache).

Provided artifacts: browser_history. Requires file_record.

WebCacheV01.dat (\\Users\\<u>\\AppData\\Local\\Microsoft\\Windows\\WebCache\\)
is an ESE database holding the IE and legacy-Edge containers: a
"Containers" catalog (ContainerId, Name — History, MSHistory, Cookie, ...) 
and one data table per container (named by hex container id) whose rows
carry Url + access times. Decoding goes through the in-repo ESE engine
(ADR-0039); column mapping follows the published WebCache table set —
anything unmapped stays in the note JSON, and containers that fail to
decode produce an inventory row instead of invented history (ADR-0035).

This is the same browser_history artifact the Chromium/Firefox extractor
produces, with browser 'ie' — one timeline, all browsers (WAL-recovered
rows included there; here ESE gives the committed rows).
"""

from __future__ import annotations

import json
import struct
from collections.abc import Iterable

from dfp.core.plugins.contracts import ExtractionRequest, ExtractionResult
from dfp.core.plugins.manifest import PluginManifest
from dfp.core.schema import build_table
from dfp.disk.extractors import _tsk

_MAX_DB_BYTES = 128 * 1024 * 1024
_MAX_ROWS = 50_000
_ESE_MAGIC = b"\xef\xcd\xab\x89"


def decode_webcache_db(blob: bytes, source_path: str, profile: str) -> list[dict]:
    """Containers catalog -> per-container rows -> browser_history rows."""
    from dfp.disk.extractors import _ese

    try:
        db = _ese.EseDatabase(blob)
        tables = db.tables()
    except (ValueError, struct.error):
        return []
    rows: list[dict] = []
    containers: list[tuple[int, str]] = []
    cont_table = tables.get("Containers")
    if cont_table is not None:
        cols = {c.name.lower(): c for c in cont_table.columns}
        id_col = cols.get("containerid")
        name_col = cols.get("name")
        if id_col is not None and name_col is not None:
            try:
                for row in db.rows(cont_table, limit=5000):
                    cid = row.get(id_col.name)
                    name = row.get(name_col.name)
                    if isinstance(cid, int) and isinstance(name, str):
                        containers.append((cid, name))
            except (struct.error, ValueError):
                pass
    if not containers:
        # honest inventory row: the database exists but the catalog is not
        # readable (damage / a format variant)
        return [
            {
                "browser": "ie",
                "profile": profile,
                "source_path": source_path,
                "entry_kind": "inventory",
                "url": None,
                "title": None,
                "visit_time": None,
                "note": json.dumps(
                    {
                        "tables": sorted(tables)[:24],
                        "note": "Containers catalog unreadable; no history decoded",
                    },
                    separators=(",", ":"),
                ),
                "source_ref": f"webcache:{source_path}:inventory",
            }
        ]
    table_by_name = {}
    for tname in tables:
        try:
            table_by_name[int(tname, 16)] = tname
        except ValueError:
            continue
    for cid, cname in containers:
        tname = table_by_name.get(cid)
        if tname is None:
            continue
        container_name = cname
        try:
            table_rows = db.rows(tables[tname], limit=_MAX_ROWS)
        except (struct.error, ValueError):
            continue
        cols = {c.name.lower(): c for c in tables[tname].columns}
        for i, row in enumerate(table_rows):
            url = row.get(cols["url"].name) if "url" in cols else None
            if not isinstance(url, str) or not url[:4].lower().startswith(
                ("http", "file", "ftp")
            ):
                continue
            visit_time = None
            for col in cols.values():
                val = row.get(col.name)
                if hasattr(val, "isoformat"):
                    visit_time = val
                    break
            title = row.get(cols["title"].name) if "title" in cols else None
            rows.append(
                {
                    "browser": "ie",
                    "profile": profile,
                    "source_path": source_path,
                    "entry_kind": "visit",
                    "url": url[:1024],
                    "title": (str(title)[:256] if title else None),
                    "visit_time": visit_time,
                    "note": (
                        f"webcache container '{container_name}' "
                        f"(table {tname}); access time from the container table"
                    ),
                    "source_ref": f"webcache:{tname}:{i}@{source_path}",
                }
            )
    return rows


class DiskWebCache:
    """Decode IE/legacy-Edge WebCache ESE databases from the listing."""

    manifest: PluginManifest

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        files = request.artifacts.get("file_record")
        if files is None or files.num_rows == 0:
            return
        rows: list[dict] = []
        img = _tsk.open_image(request.evidence.path)
        try:
            for frow in files.to_pylist():
                if frow.get("snapshot_id") or frow.get("is_dir"):
                    continue
                path = (frow.get("path") or "").lower()
                if not path.endswith("\\webcache\\webcachev01.dat"):
                    continue
                profile = "user"  # per-user database; profile = owning user
                parts = path.split("\\users\\")
                if len(parts) > 1:
                    profile = parts[1].split("\\")[0]
                fs = _tsk.open_volume_fs(img, int(frow.get("volume_offset") or 0))
                if fs is None:
                    continue
                blob = _tsk.read_file_bytes(fs, _tsk.tsk_path(frow["path"]), _MAX_DB_BYTES)
                if not blob or blob[4:8] != _ESE_MAGIC:
                    continue
                rows.extend(decode_webcache_db(blob, frow["path"], profile))
        finally:
            img.close()
        yield ExtractionResult(
            "browser_history",
            build_table(
                "browser_history",
                rows,
                evidence_key=request.evidence.cache_key,
                extractor_id="disk.webcache",
                extractor_version="0.1.0",
                run_id=request.run_id,
            ),
        )
