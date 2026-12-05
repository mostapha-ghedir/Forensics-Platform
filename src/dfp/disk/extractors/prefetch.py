"""Deep extractor: Windows prefetch (SCCA) files, incl. MAM compression.

Provided artifacts: prefetch_entry. Requires file_record (to locate the .pf
files).

Prefetch is execution evidence: Windows records that an executable ran, how
many times, and when it last ran — the filesystem itself cannot prove
execution. Layout per the reverse-engineered SCCA format (forensics.wiki /
libscca): version+signature header, a metrics array, a filename-string
section and a volumes-information section.

Win10 prefetch files are MAM-compressed: the whole SCCA payload is wrapped
in an LZXPRESS Huffman container ('MAM' magic + algorithm nibble + CRC
flag, decompressed size, optional CRC32) — decompressed here by the
in-repo MS-XCA engine (`_lzxpress`, spec-exact; ADR-0041). SCCA v26/30
carry the last EIGHT run times (most recent first) plus a run count, and
the strings section lists the files referenced at launch (the executable
plus its DLLs) — decoded as execution-supporting evidence.
"""

from __future__ import annotations

import json
import struct
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path

from dfp.core.plugins.contracts import ExtractionRequest, ExtractionResult
from dfp.core.plugins.manifest import PluginManifest
from dfp.core.schema import build_table
from dfp.disk.extractors import _tsk

_MAX_PF_BYTES = 16 * 1024 * 1024
_SCCA_MAGIC = b"SCCA"
_MAM_MAGIC = 0x004D414D

# (version, file-information size, last-run offset, run-count offset, metrics entry size)
_VERSIONS = {
    17: (0x98, 0x78, 0x90, 20),
    23: (0xF0, 0x80, 0x98, 32),
    26: (0x134, 0x80, 0xD0, 32),
    30: (0x134, 0x80, 0xD0, 32),
}


def _filetime(ft: int) -> datetime | None:
    if not ft:
        return None
    try:
        return datetime.fromtimestamp(ft / 10_000_000 - 11644473600, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return None


def _read_strings(blob: bytes, offset: int, count: int, size: int) -> list[str]:
    """SCCA strings section: `count` entries of [u32 char count][UTF-16LE]
    (no NUL); bounded and failure-tolerant (a damaged section yields the
    strings that decode)."""
    out = []
    pos = offset
    end = offset + size
    for _ in range(min(count, 256)):
        if pos + 4 > end or pos + 4 > len(blob):
            break
        chars = struct.unpack_from("<I", blob, pos)[0]
        pos += 4
        if chars > 0x1000 or pos + chars * 2 > min(end, len(blob)):
            break
        out.append(blob[pos : pos + chars * 2].decode("utf-16-le", "replace"))
        pos += chars * 2
    return out


def parse_prefetch(blob: bytes, source_path: str) -> dict | None:
    """Parse one SCCA prefetch file into a prefetch_entry row (or None).
    MAM-compressed Win10 files are decompressed first."""
    compressed = False
    if len(blob) >= 12 and (struct.unpack_from("<I", blob, 0)[0] & 0x00FFFFFF) == _MAM_MAGIC:
        from dfp.disk.extractors import _lzxpress

        try:
            blob = _lzxpress.decompress_mam(blob)
            compressed = True
        except ValueError:
            return None
    if len(blob) < 0x78 or blob[4:8] != _SCCA_MAGIC:
        return None
    version = struct.unpack_from("<I", blob, 0)[0]
    if version not in _VERSIONS:
        return None
    _fi_size, last_run_off, count_off, _metric_size = _VERSIONS[version]
    filename = blob[0x10 : 0x10 + 60].decode("utf-16-le", "replace").split("\x00")[0]
    last_run = None
    if len(blob) >= last_run_off + 8:
        last_run = _filetime(struct.unpack_from("<Q", blob, last_run_off)[0])
    run_count = None
    if len(blob) >= count_off + 4:
        run_count = struct.unpack_from("<I", blob, count_off)[0]
    # v26/30: the last 8 run times live in the file-information block,
    # most recent first
    run_times = []
    if version in (26, 30) and len(blob) >= last_run_off + 64:
        for i in range(8):
            ft = struct.unpack_from("<Q", blob, last_run_off + 8 * i)[0]
            if ft:
                run_times.append(_filetime(ft))
    volume_serial = None
    if len(blob) >= 0x78:
        # volumes section (libscca layout: off/count/size at 0x70)
        d_off, d_count, _d_len = struct.unpack_from("<III", blob, 0x70)
        if d_count and d_off + 0x18 <= len(blob):
            # volume entry: device path offset/length (entry-relative),
            # creation time, serial number
            _dev_off, _dev_len, _created, serial = struct.unpack_from("<IIQI", blob, d_off)
            if serial:
                volume_serial = f"{serial:08X}"
    # strings section (libscca layout: off/count/size at 0x64): the files
    # referenced at launch (the executable + its DLLs)
    referenced = []
    if len(blob) >= 0x70:
        c_off, c_count, c_len = struct.unpack_from("<III", blob, 0x64)
        if c_count and c_off + c_len <= len(blob):
            referenced = _read_strings(blob, c_off, c_count, c_len)
    return {
        "filename": filename,
        "source_path": source_path,
        "version": version,
        "run_count": run_count,
        "last_run_time": run_times[0] if run_times else last_run,
        "volume_serial": volume_serial,
        "run_times": json.dumps([t.isoformat() for t in run_times if t], separators=(",", ":"))
        or None,
        "referenced_files": json.dumps(referenced[:64], separators=(",", ":")) or None,
        "compressed": compressed,
        "source_ref": f"prefetch:{Path(source_path).name}",
    }


class DiskPrefetch:
    """Parse every .pf file under \\Windows\\Prefetch from the file listing."""

    manifest: PluginManifest

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        files = request.artifacts.get("file_record")
        if files is None or files.num_rows == 0:
            return
        candidates = [
            r
            for r in files.to_pylist()
            if (r.get("extension") or "").lower() == "pf"
            and "prefetch" in (r.get("path") or "").lower()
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
                blob = _tsk.read_file_bytes(fs, _tsk.tsk_path(frow["path"]), _MAX_PF_BYTES)
                if blob is None:
                    continue
                row = parse_prefetch(blob, frow["path"])
                if row is not None:
                    rows.append(row)
        finally:
            img.close()
        if not rows:
            return
        yield ExtractionResult(
            "prefetch_entry",
            build_table(
                "prefetch_entry",
                rows,
                evidence_key=ek,
                extractor_id="disk.prefetch",
                extractor_version="0.2.0",
                run_id=request.run_id,
            ),
        )
