"""Deep extractor: Recycle Bin $I metadata files.

Provided artifacts: recycle_item. Requires file_record (to locate the files).

Each deleted-to-bin item has a pair: `$Ixxxxxx` (metadata: original path,
size, deletion time) and `$Rxxxxxx` (content). Version 1 (Vista, 280 bytes,
ANSI path) and version 2 (Win10, 544 bytes, UTF-16 path) layouts are both
supported. Deleting via the shell is user-visible deletion — different
forensic value from raw USN deletes.
"""

from __future__ import annotations

import struct
from collections.abc import Iterable
from datetime import UTC, datetime

from dfp.core.plugins.contracts import ExtractionRequest, ExtractionResult
from dfp.core.plugins.manifest import PluginManifest
from dfp.core.schema import build_table
from dfp.disk.extractors import _tsk

_MAX_I_BYTES = 1024 * 1024


def _filetime(ft: int) -> datetime | None:
    if not ft:
        return None
    try:
        return datetime.fromtimestamp(ft / 10_000_000 - 11644473600, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return None


def parse_i_file(blob: bytes) -> dict | None:
    """Parse one $I file (v1 or v2) -> recycle_item fields (or None)."""
    if len(blob) < 24:
        return None
    file_size, del_time = struct.unpack_from("<QQ", blob, 0)
    version = struct.unpack_from("<I", blob, 0x10)[0]
    if version == 1:
        # v1: 260-byte ANSI path at 0x14
        if len(blob) < 0x14 + 260:
            return None
        path = blob[0x14 : 0x14 + 260].split(b"\x00")[0].decode("mbcs", "replace")
    elif version == 2:
        # v2: u32 path char-length at 0x14, UTF-16LE path at 0x18
        if len(blob) < 0x18:
            return None
        n = struct.unpack_from("<I", blob, 0x14)[0]
        if n == 0 or 0x18 + n * 2 > len(blob):
            return None
        path = blob[0x18 : 0x18 + n * 2].decode("utf-16-le", "replace")
    else:
        return None
    return {
        "original_path": path.split("\x00")[0],
        "file_size": file_size,
        "deleted_time": _filetime(del_time),
        "version": version,
    }


class DiskRecycle:
    """Parse every $I* file under $Recycle.Bin from the file listing."""

    manifest: PluginManifest

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        files = request.artifacts.get("file_record")
        if files is None or files.num_rows == 0:
            return
        candidates = [
            r
            for r in files.to_pylist()
            if (r.get("name") or "").lower().startswith("$i")
            and "$recycle.bin" in (r.get("path") or "").lower()
            and not r.get("is_dir")
            and not r.get("snapshot_id")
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
                blob = _tsk.read_file_bytes(fs, _tsk.tsk_path(frow["path"]), _MAX_I_BYTES)
                if not blob:
                    continue
                parsed = parse_i_file(blob)
                if parsed is None:
                    continue
                rows.append(
                    {
                        **parsed,
                        "source_path": frow["path"],
                        "source_ref": f"recycle:{frow['name']}",
                    }
                )
        finally:
            img.close()
        yield ExtractionResult(
            "recycle_item",
            build_table(
                "recycle_item",
                rows,
                evidence_key=ek,
                extractor_id="disk.recycle",
                extractor_version="0.1.0",
                run_id=request.run_id,
            ),
        )
