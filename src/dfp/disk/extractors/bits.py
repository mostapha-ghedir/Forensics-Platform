"""Deep extractor: BITS (Background Intelligent Transfer Service) jobs.

Provided artifacts: bits_job. Requires file_record (to locate the database).

qmgr.db / qmgr0.db / qmgr1.db are ESE databases (\\Windows\\System32\\) that
record every BITS job — the Windows transfer service abused to download
payloads or stage exfiltration data (T1197). The database survives job
cancellation, so a cancelled transfer is still evidence.

Decoding goes through the in-repo ESE engine (ADR-0039). Column semantics are
mapped from the published BITS database layout (job identifier, owner SID,
display name, remote URL, local path, sizes, times); every unmapped column is
preserved in the row's note JSON — nothing is guessed into typed columns. A
row only exists when the table actually carries job-ish evidence (a URL, a
local path or a job id), so unrelated ESE tables produce no rows.
"""

from __future__ import annotations

import json
import struct
from collections.abc import Iterable
from datetime import UTC, datetime

from dfp.core.plugins.contracts import ExtractionRequest, ExtractionResult
from dfp.core.plugins.manifest import PluginManifest
from dfp.core.schema import build_table
from dfp.disk.extractors import _tsk

_MAX_DB_BYTES = 64 * 1024 * 1024
_MAX_ROWS = 20_000

# Candidate columns per field (case-insensitive); first present wins.
_JOB_COLUMNS = {
    "job_id": ("jobid", "jobguid", "id", "job_id"),
    "owner_sid": ("owner", "ownersid", "sid", "userid"),
    "display_name": ("displayname", "name", "description"),
    "remote_url": ("remoteurl", "url", "remote", "source"),
    "local_path": ("localpath", "local", "localname", "destination", "target"),
    "bytes_total": ("bytestotal", "totalbytes", "size", "filesize"),
    "bytes_transferred": ("bytestransferred", "transferred", "bytesdone"),
    "created_time": ("createdtime", "creationtime", "created", "submitted"),
    "modified_time": ("modifiedtime", "modificationtime", "modified"),
    "state": ("state", "status", "jobstate"),
}
_TIME_COLUMNS = _JOB_COLUMNS["created_time"] + _JOB_COLUMNS["modified_time"]


def _filetime(value: int) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromtimestamp(value / 10_000_000 - 11644473600, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return None


def _sid_string(raw: bytes | None) -> str | None:
    """Revisions-1 SID: 1 + 1 + 1 + 4 + 4*sub authorities."""
    if not raw or len(raw) < 8 or raw[0] != 1:
        return None
    count = raw[1]
    if len(raw) < 8 + 4 * count or count > 8:
        return None
    sub = [
        struct.unpack_from("<I", raw, 8 + 4 * i)[0] for i in range(count)
    ]
    return "S-1-" + "-".join(str(x) for x in ([raw[2], *sub]))


def decode_bits_db(blob: bytes, source_path: str) -> list[dict]:
    """Map ESE rows to bits_job rows where job evidence exists."""
    from dfp.disk.extractors import _ese

    try:
        db = _ese.EseDatabase(blob)
        tables = db.tables()
    except (ValueError, struct.error):
        return []
    rows: list[dict] = []
    for name, table in tables.items():
        if name.startswith("MSys"):  # catalog internals
            continue
        cols = {c.name.lower(): c for c in table.columns}
        mapping = {
            field: next((cols[k] for k in keys if k in cols), None)
            for field, keys in _JOB_COLUMNS.items()
        }
        has_evidence = any(
            mapping[f] is not None for f in ("job_id", "remote_url", "local_path")
        )
        if not has_evidence:
            continue
        try:
            table_rows = db.rows(table, limit=_MAX_ROWS)
        except (struct.error, ValueError):
            continue
        for i, row in enumerate(table_rows):
            url = _pick(row, mapping, "remote_url")
            local = _pick(row, mapping, "local_path")
            job_id = _pick(row, mapping, "job_id")
            if not (url or local or job_id):
                continue
            note = {
                "table": name,
                "columns": {
                    k: (v.isoformat() if hasattr(v, "isoformat") else v)
                    for k, v in row.items()
                    if v is not None and k not in (mapping or {}).values()
                },
            }
            owner = _pick(row, mapping, "owner_sid")
            if isinstance(owner, bytes):
                owner = _sid_string(owner) or owner.hex()
            created = _as_time(_pick(row, mapping, "created_time"))
            modified = _as_time(_pick(row, mapping, "modified_time"))
            state = _pick(row, mapping, "state")
            rows.append(
                {
                    "source_path": source_path,
                    "job_id": _guid(job_id) or (str(job_id) if job_id else None),
                    "owner_sid": owner,
                    "display_name": _maybe_str(_pick(row, mapping, "display_name")),
                    "remote_url": _maybe_str(url),
                    "local_path": _maybe_str(local),
                    "bytes_total": _maybe_int(_pick(row, mapping, "bytes_total")),
                    "bytes_transferred": _maybe_int(
                        _pick(row, mapping, "bytes_transferred")
                    ),
                    "created_time": created,
                    "modified_time": modified,
                    "state": _maybe_str(state),
                    "note": json.dumps(note, default=str, separators=(",", ":")),
                    "source_ref": f"bits:{name}:{i}@{source_path}",
                }
            )
    return rows


def _pick(row: dict, mapping: dict, field: str):
    """The value of the mapped column for this field, if the table has one."""
    col = mapping.get(field)
    return row.get(col.name) if col is not None else None


def _as_time(value) -> datetime | None:
    if isinstance(value, datetime):
        return value
    if isinstance(value, int):
        return _filetime(value)
    return None


def _guid(value) -> str | None:
    if isinstance(value, bytes) and len(value) == 16:
        d = struct.unpack("<IHH", value[0:8]) + struct.unpack("<Q", value[8:16])
        return f"{d[0]:08x}-{d[1]:04x}-{d[2]:04x}-{d[3]:012x}"
    return None


def _maybe_str(value) -> str | None:
    if value is None:
        return None
    if isinstance(value, bytes):
        try:
            return value.decode("utf-16-le", "replace").rstrip("\x00")[:512]
        except Exception:
            return value.hex()[:512]
    return str(value)[:512]


def _maybe_int(value) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


class DiskBits:
    """Decode BITS job databases found in the file listing."""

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
                fname = path.rsplit("\\", 1)[-1]
                if fname not in ("qmgr.db", "qmgr0.db", "qmgr1.db"):
                    continue
                fs = _tsk.open_volume_fs(img, int(frow.get("volume_offset") or 0))
                if fs is None:
                    continue
                blob = _tsk.read_file_bytes(fs, _tsk.tsk_path(frow["path"]), _MAX_DB_BYTES)
                # ESE database header signature at page 0, offset 4
                if not blob or blob[4:8] != b"\xef\xcd\xab\x89":
                    continue
                rows.extend(decode_bits_db(blob, frow["path"]))
        finally:
            img.close()
        yield ExtractionResult(
            "bits_job",
            build_table(
                "bits_job",
                rows,
                evidence_key=request.evidence.cache_key,
                extractor_id="disk.bits",
                extractor_version="0.1.0",
                run_id=request.run_id,
            ),
        )
