"""Deep extractor: Windows Error Reporting reports and crash-dump modules.

Provided artifacts: wer_report. Requires file_record (to locate files).

Two sources:
  * .wer report files under ProgramData\\...\\WER\\ReportArchive / ReportQueue
    (and the per-user AppData mirrors): INI-style key=value files carrying
    EventTime (a Windows FILETIME), the faulting AppPath and the signature
    fields (Sig[i].Name / Sig[i].Value). WER is execution-adjacent evidence:
    a crash report names the binary that ran — and survives its deletion.
  * Minidumps (*.dmp, "MDMP" header) from the same WER trees plus
    \\Windows\\Minidump: the MINIDUMP ModuleListStream names every module
    loaded in the crashing process, with each module's PE link time. The
    module rows are per-DLL execution evidence (module lists prove load, not
    run counts).

Kernel dumps (PAGEDUMP/PAGEDU64, e.g. \\Windows\\MEMORY.DMP) are detected
and inventoried (size, note); their full decoding is out of scope and every
row says so instead of pretending. All parsing is bounded and defensive:
evidence is untrusted, hostile offsets are clipped, no code is executed.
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

_MAX_WER_BYTES = 512 * 1024
_MAX_DMP_BYTES = 32 * 1024 * 1024
_MAX_MODULES = 4096
_MAX_REPORTS = 2000

_MINIDUMP_MODULE_LIST_STREAM = 4
_MINIDUMP_MISC_STREAM = 15


def _filetime(value: int) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromtimestamp(value / 10_000_000 - 11644473600, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return None


def _epoch(value: int) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromtimestamp(value, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return None


def parse_wer_file(blob: bytes, path: str) -> list[dict]:
    """One .wer INI-ish report -> one wer_report row (kind wer_file)."""
    text = blob.decode("utf-16-le", "replace") if blob[:2] == b"\xff\xfe" else blob.decode(
        "utf-8", "replace"
    )
    fields: dict[str, str] = {}
    for line in text.splitlines()[:2000]:
        if len(line) > 2048:
            continue
        if "=" not in line:
            continue
        key, _, val = line.partition("=")
        fields[key.strip()[:128]] = val.strip()[:1024]
    if not fields:
        return []
    # EventTime is a decimal FILETIME; some builds prefix 0x
    raw_time = fields.get("EventTime") or ""
    try:
        when = _filetime(int(raw_time, 10 if raw_time.isdigit() else 0))
    except ValueError:
        when = None
    sig = {
        k: v
        for k, v in fields.items()
        if k.lower().startswith(("sig[", "dynamickey", "ui"))
    }
    report_id = ""
    if "ReportArchive" in path or "ReportQueue" in path:
        # .../ReportArchive/AppCrash_foo_59c5/Report.wer -> folder is the id
        parts = [p for p in path.split("\\") if p]
        report_id = parts[-2] if len(parts) >= 2 else ""
    app_path = fields.get("AppPath") or fields.get("TargetAppPath")
    friendly = fields.get("FriendlyEventName") or fields.get(
        "EventType", ""
    )
    return [
        {
            "source_path": path,
            "kind": "wer_file",
            "report_id": report_id,
            "event_type": (friendly or "report")[:64],
            "app_name": fields.get("AppName") or fields.get("OriginalFilename"),
            "app_path": app_path,
            "event_time": when,
            "module_path": None,
            "module_size": None,
            "module_timestamp": None,
            "detail": json.dumps(
                {"dynamic_sig": sig, "original_event_time": raw_time},
                separators=(",", ":"),
                default=str,
            ),
            "source_ref": f"wer:{path}",
        }
    ]


def parse_minidump(blob: bytes, path: str) -> list[dict]:
    """A user-mode minidump (MDMP): module rows + one summary row.

    Layout (MINIDUMP_HEADER + directories): 32-bit magic at 0, stream count at
    8, directory RVA at 16; each directory entry is (StreamType u32, DataSize
    u32, Rva u32). The ModuleListStream starts with a u32 module count
    followed by MINIDUMP_MODULE records: BaseOfImage u64, SizeOfImage u32,
    CheckSum u32, TimeDateStamp u32, ModuleNameRva u32, then fixed-size
    fields. A MINIDUMP_STRING at an RVA is a u32 byte length + UTF-16 text.
    """
    if len(blob) < 32 or blob[:4] != b"MDMP":
        return []
    num_streams = struct.unpack_from("<I", blob, 8)[0]
    dir_rva = struct.unpack_from("<I", blob, 16)[0]
    if num_streams > 64 or dir_rva + 12 * num_streams > len(blob):
        return []
    module_dir = misc_dir = None
    for i in range(num_streams):
        off = dir_rva + 12 * i
        stype, size, rva = struct.unpack_from("<III", blob, off)
        if stype == _MINIDUMP_MODULE_LIST_STREAM:
            module_dir = (size, rva)
        elif stype == _MINIDUMP_MISC_STREAM:
            misc_dir = (size, rva)
    rows: list[dict] = []
    process_note = {}
    if misc_dir and misc_dir[1] + 16 <= len(blob):
        # MINIDUMP_MISC_INFO: SizeOfInfo, Flags1, ProcessId, ProcessCreateTime
        size_info, flags1, pid, create = struct.unpack_from("<IIII", blob, misc_dir[1])
        if flags1 & 0x1:  # MINIDUMP_MISC1_PROCESS_ID
            process_note["process_id"] = pid
        if flags1 & 0x2:  # MINIDUMP_MISC1_PROCESS_TIMES
            process_note["process_create_time"] = _epoch(create)
    modules: list[str] = []
    if module_dir and module_dir[1] + 4 <= len(blob):
        count = struct.unpack_from("<I", blob, module_dir[1])[0]
        count = min(count, _MAX_MODULES)
        rec_off = module_dir[1] + 4
        rec_size = 108  # MINIDUMP_MODULE (through Reserved0/1)
        for i in range(count):
            off = rec_off + rec_size * i
            if off + rec_size > len(blob):
                break
            base, size_img, _csum, tstamp, name_rva = struct.unpack_from(
                "<QIIII", blob, off
            )
            name = _minidump_string(blob, name_rva)
            if not name:
                continue
            modules.append(name)
            rows.append(
                {
                    "source_path": path,
                    "kind": "minidump",
                    "report_id": path.rsplit("\\", 1)[-1],
                    "event_type": "module",
                    "app_name": None,
                    "app_path": None,
                    "event_time": None,
                    "module_path": name,
                    "module_size": size_img,
                    "module_timestamp": _epoch(tstamp),
                    "detail": None,
                    "source_ref": f"dmp:{path}:mod{i}",
                }
            )
    rows.append(
        {
            "source_path": path,
            "kind": "minidump",
            "report_id": path.rsplit("\\", 1)[-1],
            "event_type": "crash",
            "app_name": (modules[0].rsplit("\\", 1)[-1] if modules else None),
            "app_path": modules[0] if modules else None,
            "event_time": None,
            "module_path": None,
            "module_size": None,
            "module_timestamp": None,
            "detail": json.dumps(
                {
                    "module_count": len(modules),
                    "modules_sample": modules[:16],
                    **process_note,
                },
                separators=(",", ":"),
                default=str,
            ),
            "source_ref": f"dmp:{path}",
        }
    )
    return rows


def _minidump_string(blob: bytes, rva: int) -> str | None:
    if rva == 0 or rva + 4 > len(blob):
        return None
    length = struct.unpack_from("<I", blob, rva)[0]
    if length > 1024 or rva + 4 + length > len(blob):
        return None
    return blob[rva + 4 : rva + 4 + length].decode("utf-16-le", "replace")


def parse_kernel_dump(blob: bytes, path: str) -> list[dict]:
    """PAGEDUMP/PAGEDU64 detection row only — honest: not decoded further."""
    sig = blob[:8]
    if sig not in (b"PAGEDUMP", b"PAGEDU64"):
        return []
    return [
        {
            "source_path": path,
            "kind": "kernel_dump",
            "report_id": path.rsplit("\\", 1)[-1],
            "event_type": "crash",
            "app_name": None,
            "app_path": None,
            "event_time": None,
            "module_path": None,
            "module_size": None,
            "module_timestamp": None,
            "detail": json.dumps(
                {"signature": sig.decode("latin-1"), "size": len(blob)},
                separators=(",", ":"),
            ),
            "source_ref": f"kdmp:{path}",
        }
    ]


class DiskWer:
    """Extract WER reports and crash-dump module lists from the listing."""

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
                if len(rows) >= _MAX_REPORTS:
                    break
                if not (
                    "\\wer\\reportarchive" in path
                    or "\\wer\\reportqueue" in path
                    or path.endswith("\\memory.dmp")
                    or "\\minidump\\" in path
                    or (path.endswith(".dmp") and "\\wer\\" in path)
                ):
                    continue
                fs = _tsk.open_volume_fs(img, int(frow.get("volume_offset") or 0))
                if fs is None:
                    continue
                is_wer = path.endswith(".wer")
                cap = _MAX_WER_BYTES if is_wer else _MAX_DMP_BYTES
                blob = _tsk.read_file_bytes(fs, _tsk.tsk_path(frow["path"]), cap)
                if not blob:
                    continue
                if is_wer:
                    rows.extend(parse_wer_file(blob, frow["path"]))
                elif blob[:4] == b"MDMP":
                    rows.extend(parse_minidump(blob, frow["path"]))
                else:
                    rows.extend(parse_kernel_dump(blob, frow["path"]))
        finally:
            img.close()
        yield ExtractionResult(
            "wer_report",
            build_table(
                "wer_report",
                rows,
                evidence_key=request.evidence.cache_key,
                extractor_id="disk.wer",
                extractor_version="0.1.0",
                run_id=request.run_id,
            ),
        )
