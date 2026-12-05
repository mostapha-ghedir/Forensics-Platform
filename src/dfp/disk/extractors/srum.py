"""Deep extractor: SRUM (System Resource Usage Monitor) — real ESE decoding.

Provided artifacts: srum_entry. Requires file_record.

SRUDB.dat under \\Windows\\System32\\sru is an Extensible Storage Engine
(ESE) database holding per-app resource usage (network, energy, disk) for
the last ~30 days. ADR-0039: the in-repo _ese engine now decodes the ESE
b-trees — database header, the MSysObjects catalog (FDP page 4), column
definitions and leaf-page records — so the extractor emits ACTUAL usage rows
(AppResourceUseInfo / NetworkDataUsage / EnergyUsage / DiskUsage), with the
raw column values preserved in the note JSON (no guessed semantics: every
field comes from the table's real column names). When a database cannot be
decoded (damaged pages, unsupported structure) the extractor keeps the
honest header-level inventory rows (ADR-0035) and says so in the note.
"""

from __future__ import annotations

import json
import re
import struct
from collections.abc import Iterable

from dfp.core.plugins.contracts import ExtractionRequest, ExtractionResult
from dfp.core.plugins.manifest import PluginManifest
from dfp.core.schema import build_table
from dfp.disk.extractors import _tsk

_ESE_MAGIC = b"\xef\xcd\xab\x89"  # database header signature, offset 4 of page 0
_MAX_DB_BYTES = 64 * 1024 * 1024
_TABLE_NAME = re.compile(
    r"^(SruDb[A-Za-z0-9_]*|"
    r"\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\})$"
)


def parse_ese_header(page0: bytes) -> dict | None:
    """Page 0 of an ESE database (ESEDB format spec): checksum, signature,
    file format version/revision, page size. Header copy sits in page 1."""
    if len(page0) < 668 or page0[4:8] != _ESE_MAGIC:
        return None
    version = int.from_bytes(page0[8:12], "little")
    file_type = int.from_bytes(page0[12:16], "little")
    revision = int.from_bytes(page0[232:236], "little")
    page_size = int.from_bytes(page0[236:240], "little")
    if page_size not in (2048, 4096, 8192, 16384, 32768):
        return None
    return {
        "version": version,
        "file_type": file_type,  # 0 = database, 1 = streaming file
        "revision": revision,
        "page_size": page_size,
    }


def scan_table_names(blob: bytes) -> list[str]:
    """UTF-16LE string scan of the database pages for SRUM table names
    (inventory-level: the catalog b-tree itself is not decoded)."""
    seen: set[str] = set()
    for _off, value in _tsk.utf16_split(blob, min_chars=8):
        value = value.strip("\x00")
        if _TABLE_NAME.match(value):
            seen.add(value)
    return sorted(seen)


_USAGE_TABLE_HINTS = {
    "appresourceuseinfo": "application resource usage",
    "networkdatausage": "network data usage",
    "energyusage": "energy usage",
    "diskusage": "disk usage",
    "volumesectorusage": "volume sector usage",
}


class DiskSrum:
    """Decode SRUM usage rows from the ESE b-trees (ADR-0039); honest
    inventory-level fallback when a database cannot be decoded."""

    @staticmethod
    def _decode_rows(blob: bytes, source_path: str) -> list[dict]:
        """Actual usage rows via the _ese engine. Field semantics come only
        from the real column names in the catalog (AppId / UserId /
        TimeStamp / BytesSent ...) — every other column is preserved as JSON
        in the note, never guessed into the typed columns."""
        from dfp.disk.extractors import _ese

        try:
            db = _ese.EseDatabase(blob)
            tables = db.tables()
        except (ValueError, struct.error):
            return []
        rows: list[dict] = []
        base = {
            "source_path": source_path,
            "page_size": db.page_size,
            "page_count": len(blob) // db.page_size,
            "format_revision": db.revision,
        }
        for name, table in tables.items():
            lowered = name.lower()
            hint = next((v for k, v in _USAGE_TABLE_HINTS.items() if k in lowered), None)
            if hint is None and not (name.startswith("{") or lowered.startswith("srudb")):
                continue  # only ESE tables + the SRUM GUID tables
            try:
                table_rows = db.rows(table, limit=100_000)
            except (struct.error, ValueError):
                db.warnings.append(f"table {name} failed to decode")
                continue
            for i, row in enumerate(table_rows):
                note = {
                    "table_kind": hint,
                    "columns": {
                        k: (v.isoformat() if hasattr(v, "isoformat") else v)
                        for k, v in row.items()
                        if v is not None
                    },
                }
                if db.warnings:
                    note["engine_warnings"] = db.warnings[:8]
                rows.append(
                    {
                        **base,
                        "table_name": name,
                        "app_id": _first(row, ("AppId", "AppIdExePath", "Application")),
                        "user_sid": _first(row, ("UserId", "UserSid")),
                        "time": _first(row, ("TimeStamp", "Timestamp", "AppTime")),
                        "app_duration_ms": _first(row, ("AppDuration",)),
                        "bytes_sent": _first(row, ("BytesSent",)),
                        "bytes_received": _first(row, ("BytesRecvd", "BytesReceived")),
                        "energy_use": _first(row, ("EnergyUsage",)),
                        "bytes_read": _first(row, ("BytesRead",)),
                        "bytes_written": _first(row, ("BytesWritten",)),
                        "row_sequence": i,
                        "note": json.dumps(note, default=str, separators=(",", ":")),
                        "source_ref": f"srum:{name}:{i}@{source_path}",
                    }
                )
        return rows

    manifest: PluginManifest

    @staticmethod
    def _is_srum_path(row: dict) -> bool:
        path = (row.get("path") or "").lower()
        name = (row.get("name") or "").lower()
        return "\\system32\\sru\\" in path or name == "srudb.dat"

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        files = request.artifacts.get("file_record")
        if files is None or files.num_rows == 0:
            return
        candidates = [
            r
            for r in files.to_pylist()
            if not r.get("is_deleted")
            and not r.get("is_dir")
            and not r.get("snapshot_id")
            and self._is_srum_path(r)
        ]
        if not candidates:
            return
        ek = request.evidence.cache_key
        rows: list[dict] = []
        img = _tsk.open_image(request.evidence.path)
        try:
            for frow in candidates:
                fs = _tsk.open_volume_fs(img, int(frow.get("volume_offset") or 0))
                if fs is None:
                    continue
                blob = _tsk.read_file_bytes(fs, _tsk.tsk_path(frow["path"]), _MAX_DB_BYTES)
                if not blob:
                    continue
                header = parse_ese_header(blob[:4096])
                if header is None:
                    continue  # not an ESE database: extension is not ground truth
                page_count = len(blob) // header["page_size"]
                decoded = self._decode_rows(blob, frow["path"])
                if decoded:
                    rows.extend(decoded)
                    continue
                tables = scan_table_names(blob)
                if tables:
                    for table in tables:
                        rows.append(
                            {
                                "source_path": frow["path"],
                                "table_name": table,
                                "page_size": header["page_size"],
                                "page_count": page_count,
                                "format_revision": header["revision"],
                                "note": (
                                    "ESE tables present; b-tree decode not "
                                    "possible for this database (inventory-level "
                                    "row, ADR-0035)"
                                ),
                                "source_ref": f"srum:{table}@{frow['path']}",
                            }
                        )
                else:
                    rows.append(
                        {
                            "source_path": frow["path"],
                            "table_name": None,
                            "page_size": header["page_size"],
                            "page_count": page_count,
                            "format_revision": header["revision"],
                            "note": (
                                "ESE database header valid but no table names "
                                "recovered by the page scan"
                            ),
                            "source_ref": f"srum:db@{frow['path']}",
                        }
                    )
        finally:
            img.close()
        if not rows:
            return
        yield ExtractionResult(
            "srum_entry",
            build_table(
                "srum_entry",
                rows,
                evidence_key=ek,
                extractor_id="disk.srum",
                extractor_version="0.3.0",
                run_id=request.run_id,
            ),
        )


def _first(row: dict, names: tuple) -> object:
    """The first present column value; the typed columns are only filled
    when the table actually carries that column (no invented semantics)."""
    for name in names:
        value = row.get(name)
        if value is not None:
            return value
    return None
