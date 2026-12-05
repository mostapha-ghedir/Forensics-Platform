"""Deep extractor: NTFS USN change journal ($UsnJrnl:$J).

Provided artifacts: usn_record. Requires file_record (to locate the journal).

The change journal is the primary deletion-forensics source on NTFS: every
create/delete/rename of every file, with timestamps, surviving the deletion
of the file itself (until the journal wraps). Record layout: USN_RECORD_V2
(NTFS 2.0+) and V3, per Microsoft documentation.
"""

from __future__ import annotations

import struct
from collections.abc import Iterable
from datetime import UTC, datetime

from dfp.core.plugins.contracts import ExtractionRequest, ExtractionResult
from dfp.core.plugins.manifest import PluginManifest
from dfp.core.schema import build_table
from dfp.disk.extractors import _tsk

_MAX_JOURNAL_BYTES = 256 * 1024 * 1024

# Reason flags (winnt.h USN_REASON_*): only the forensically relevant subset
# is decoded; unknown bits are kept in the hex `reason` column.
_REASONS = (
    (0x00000001, "DATA_OVERWRITE"),
    (0x00000002, "DATA_EXTEND"),
    (0x00000004, "DATA_TRUNCATION"),
    (0x00000010, "NAMED_DATA_OVERWRITE"),
    (0x00000020, "NAMED_DATA_EXTEND"),
    (0x00000040, "NAMED_DATA_TRUNCATION"),
    (0x00000100, "FILE_CREATE"),
    (0x00000200, "FILE_DELETE"),
    (0x00000400, "EA_CHANGE"),
    (0x00000800, "SECURITY_CHANGE"),
    (0x00001000, "RENAME_OLD_NAME"),
    (0x00002000, "RENAME_NEW_NAME"),
    (0x00004000, "INDEXABLE_CHANGE"),
    (0x00008000, "BASIC_INFO_CHANGE"),
    (0x00010000, "HARD_LINK_CHANGE"),
    (0x00020000, "COMPRESSION_CHANGE"),
    (0x00040000, "ENCRYPTION_CHANGE"),
    (0x00080000, "OBJECT_ID_CHANGE"),
    (0x00100000, "REPARSE_POINT_CHANGE"),
    (0x00200000, "STREAM_CHANGE"),
    (0x00400000, "TRANSACTED_CHANGE"),
    (0x00800000, "INTEGRITY_CHANGE"),
    (0x80000000, "CLOSE"),
)

_ATTRIBUTES = (
    (0x00000001, "READONLY"),
    (0x00000002, "HIDDEN"),
    (0x00000004, "SYSTEM"),
    (0x00000010, "DIRECTORY"),
    (0x00000020, "ARCHIVE"),
)


def _filetime(ft: int) -> datetime | None:
    if not ft:
        return None
    try:
        return datetime.fromtimestamp(ft / 10_000_000 - 11644473600, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return None


def _decode_flags(value: int, table: tuple[tuple[int, str], ...]) -> str:
    names = [n for bit, n in table if value & bit]
    return "|".join(names) if names else ""


def parse_usn(blob: bytes) -> list[dict]:
    """Walk the $J stream record by record (V2 and V3 layouts).

    The parser stops at the first structurally invalid record (length 0,
    unknown version, truncated name): a wrapped or partly overwritten journal
    ends there, and the records recovered so far are still valid evidence."""
    out: list[dict] = []
    off = 0
    while off + 8 <= len(blob):
        length, major, _minor = struct.unpack_from("<IHH", blob, off)
        if length < 8 or off + length > len(blob):
            break
        if major == 2:
            row = _parse_v2(blob, off, length)
        elif major == 3:
            row = _parse_v3(blob, off, length)
        else:
            break  # not a USN record: journal data ends here
        if row is None:
            break
        out.append(row)
        off += length
    return out


def _parse_v2(blob: bytes, off: int, length: int) -> dict | None:
    (file_ref, parent_ref, usn, ts, reason, _src, _sec, attrs, name_len, name_off) = (
        struct.unpack_from("<QQQQIIIIHH", blob, off + 8)
    )
    if name_off + name_len * 2 > length:
        return None
    name = blob[off + name_off : off + name_off + name_len * 2].decode("utf-16-le", "replace")
    return {
        "mft_ref": file_ref & 0xFFFFFFFFFFFF,
        "parent_mft_ref": parent_ref & 0xFFFFFFFFFFFF,
        "usn": usn,
        "timestamp": _filetime(ts),
        "reason": f"0x{reason:08x}",
        "reason_names": _decode_flags(reason, _REASONS),
        "file_attributes": _decode_flags(attrs, _ATTRIBUTES),
        "name": name,
    }


def _parse_v3(blob: bytes, off: int, length: int) -> dict | None:
    # V3 adds InstanceId (u32) before Usn; C natural alignment pads 4 bytes
    # after it, so Usn lands at record offset 32 (name at 68).
    (file_ref, parent_ref, _inst, _pad, usn, ts, reason, _src, _sec, attrs, name_len, name_off) = (
        struct.unpack_from("<QQI4xQQIIIIHH", blob, off + 8)
    )
    if name_off + name_len * 2 > length:
        return None
    name = blob[off + name_off : off + name_off + name_len * 2].decode("utf-16-le", "replace")
    return {
        "mft_ref": file_ref & 0xFFFFFFFFFFFF,
        "parent_mft_ref": parent_ref & 0xFFFFFFFFFFFF,
        "usn": usn,
        "timestamp": _filetime(ts),
        "reason": f"0x{reason:08x}",
        "reason_names": _decode_flags(reason, _REASONS),
        "file_attributes": _decode_flags(attrs, _ATTRIBUTES),
        "name": name,
    }


class DiskUsnJrnl:
    """Read $UsnJrnl:$J through TSK and emit USN records with reasons."""

    manifest: PluginManifest

    @staticmethod
    def _is_journal_name(row: dict) -> bool:
        """TSK yields the NTFS stream either as a combined name
        ('$UsnJrnl:$J') or as name + ads_name; the FAT fixture carries a
        plain '$UsnJrnl' file whose content is the $J stream."""
        name = (row.get("name") or "").lower()
        ads = (row.get("ads_name") or "").lower()
        if name == "$usnjrnl:$j":
            return True
        return name == "$usnjrnl" and ads in ("", "$j")

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        files = request.artifacts.get("file_record")
        if files is None or files.num_rows == 0:
            return
        candidates = [
            r
            for r in files.to_pylist()
            if not r.get("is_deleted")
            and not r.get("snapshot_id")
            and self._is_journal_name(r)
        ]
        if not candidates:
            return
        ek = request.evidence.cache_key
        rows: list[dict] = []
        img = _tsk.open_image(request.evidence.path)
        try:
            for jrow in candidates:
                fs = _tsk.open_volume_fs(img, int(jrow.get("volume_offset") or 0))
                if fs is None:
                    continue
                # TSK exposes the $J stream as "$UsnJrnl:$J"
                path = _tsk.tsk_path(jrow["path"]) + ":$J"
                blob = _tsk.read_file_bytes(fs, path, _MAX_JOURNAL_BYTES)
                if blob is None:
                    blob = _tsk.read_file_bytes(fs, _tsk.tsk_path(jrow["path"]), _MAX_JOURNAL_BYTES)
                if not blob:
                    continue
                vol = int(jrow.get("volume_offset") or 0)
                for rec in parse_usn(blob):
                    rows.append(
                        {
                            **rec,
                            "volume_offset": vol,
                            "source_ref": (f"usn:{rec['usn']}@{vol}"),
                        }
                    )
        finally:
            img.close()
        yield ExtractionResult(
            "usn_record",
            build_table(
                "usn_record",
                rows,
                evidence_key=ek,
                extractor_id="disk.usnjrnl",
                extractor_version="0.1.0",
                run_id=request.run_id,
            ),
        )
