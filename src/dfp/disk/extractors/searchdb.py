"""Deep extractor: the Windows Search index (Windows.edb).

Provided artifacts: search_entry. Requires file_record (to locate the file).

Windows.edb (\\ProgramData\\Microsoft\\Search\\Data\\Applications\\Windows\\)
is an ESE database indexing crawled locations. Its SystemIndex tables record
the crawled URLs (file:///C:/... plus Outlook/MAPI namespaces) with per-item
work ids — including items later deleted, which makes the index deletion
evidence: a file that appears in the index but not on the filesystem was
indexed before it was removed.

Decoding uses the in-repo ESE engine (ADR-0039). The table set varies by
Windows version, so the extractor reads every table whose columns carry
URL-ish text plus work-id-ish integers, decodes a bounded number of rows and
maps them honestly: only values that really are text become url/path, only
FILETIME columns become crawl_time, and every other column is preserved in
the note JSON. Tables with no URL/path text produce no rows (never invented).
"""

from __future__ import annotations

import json
import re
import struct
from collections.abc import Iterable
from datetime import UTC, datetime

from dfp.core.plugins.contracts import ExtractionRequest, ExtractionResult
from dfp.core.plugins.manifest import PluginManifest
from dfp.core.schema import build_table
from dfp.disk.extractors import _tsk

_MAX_EDB_BYTES = 256 * 1024 * 1024
_MAX_ROWS_PER_TABLE = 50_000
_MAX_ROWS = 20_000

_URL_RE = re.compile(r"^(?:[a-z][a-z0-9+.-]*:///?)", re.I)
_PATHISH_RE = re.compile(r"[A-Za-z]:\\|\\\\|/", re.I)
_ESE_MAGIC = b"\xef\xcd\xab\x89"


def _filetime(value: int) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromtimestamp(value / 10_000_000 - 11644473600, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return None


def decode_search_db(blob: bytes, source_path: str) -> list[dict]:
    """SystemIndex rows -> search_entry rows (URL/path + work id + times)."""
    from dfp.disk.extractors import _ese

    try:
        db = _ese.EseDatabase(blob)
        tables = db.tables()
    except (ValueError, struct.error):
        return []
    rows: list[dict] = []
    for name, table in tables.items():
        lowered = name.lower()
        if not (lowered.startswith("systemindex") or "gthr" in lowered or "prop" in lowered):
            continue  # the search-schema tables only; MSys is catalog internals
        try:
            table_rows = db.rows(table, limit=_MAX_ROWS_PER_TABLE)
        except (struct.error, ValueError):
            continue
        for i, row in enumerate(table_rows):
            if len(rows) >= _MAX_ROWS:
                return rows
            url = None
            for _key, val in row.items():
                if not isinstance(val, str) or len(val) < 4:
                    continue
                if _URL_RE.match(val) or "://" in val:
                    url = val[:1024]
                    break
            if url is None:
                continue
            path = None
            if url.lower().startswith("file:///"):
                raw = url[8:]
                if raw.startswith("localhost/") or raw.startswith("localhost%20/"):
                    raw = raw.split("/", 1)[1]
                raw = raw.replace("%20", " ").replace("%3a", ":").replace("%3A", ":")
                path = raw if _PATHISH_RE.search(raw) else None
            work_id = None
            for key, val in row.items():
                if (
                    isinstance(val, int)
                    and not isinstance(val, bool)
                    and (key.lower() in ("workid", "workid64", "docid", "id"))
                ):
                    work_id = val
                    break
            crawl_time = None
            for _key, val in row.items():
                if isinstance(val, datetime):
                    crawl_time = val
                    break
            note = {
                "table": name,
                "columns": {
                    k: (v.isoformat() if hasattr(v, "isoformat") else v)
                    for k, v in row.items()
                    if v is not None and k not in ("Url",)
                },
            }
            if db.warnings:
                note["engine_warnings"] = db.warnings[:8]
            rows.append(
                {
                    "source_path": source_path,
                    "table_name": name,
                    "url": url,
                    "path": path,
                    "work_id": work_id,
                    "crawl_time": crawl_time,
                    "note": json.dumps(note, default=str, separators=(",", ":")),
                    "source_ref": f"search:{name}:{i}@{source_path}",
                }
            )
    return rows


class DiskSearchDb:
    """Decode the Windows Search ESE database found in the file listing."""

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
                if not path.endswith("windows.edb"):
                    continue
                fs = _tsk.open_volume_fs(img, int(frow.get("volume_offset") or 0))
                if fs is None:
                    continue
                blob = _tsk.read_file_bytes(fs, _tsk.tsk_path(frow["path"]), _MAX_EDB_BYTES)
                if not blob or blob[4:8] != _ESE_MAGIC:
                    continue
                rows.extend(decode_search_db(blob, frow["path"]))
        finally:
            img.close()
        yield ExtractionResult(
            "search_entry",
            build_table(
                "search_entry",
                rows,
                evidence_key=request.evidence.cache_key,
                extractor_id="disk.searchdb",
                extractor_version="0.1.0",
                run_id=request.run_id,
            ),
        )
