"""Deep extractor: strings from disk-resident memory artifacts.

Provided artifacts: string_hit. Requires file_record.

Targets: pagefile.sys, swapfile.sys, hiberfil.sys, \\Windows\\MEMORY.DMP,
\\Windows\\Minidump\\*.dmp and LiveKernelReports — memory content that lives
ON DISK. This is explicitly NOT volatile-memory analysis: no process list is
claimed, no live state is reconstructed; only strings preserved in these
files are reported, with byte offsets for provenance.

Hibernation files on modern Windows are compressed (Xpress), so coverage
there is partial — strings survive only in uncompressed regions, and every
row's source_ref names the artifact so partial coverage is never mistaken
for a full memory image.

Extraction is regex-filtered (paths, URLs, shell commands, credential-dump
tool names) rather than dumping every string: a raw pagefile yields millions
of strings, most of them noise; the filtered set is what investigations use.
Bounded: capped bytes scanned per file and capped hits per artifact.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from dfp.core.plugins.contracts import ExtractionRequest, ExtractionResult
from dfp.core.plugins.manifest import PluginManifest
from dfp.core.schema import build_table
from dfp.disk.extractors import _tsk

_MAX_FILE_BYTES = 2 * 1024 * 1024 * 1024  # streaming: scanned in chunks
_CHUNK = 8 * 1024 * 1024
_MAX_HITS_PER_FILE = 5000

_ASCII_RE = re.compile(rb"[\x20-\x7e]{8,}")
_UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")

# Keep strings an investigator can act on (evidence-value filter).
_INTEREST_RE = re.compile(
    rb"(\\Users\\|\\Windows\\|\\ProgramData\\|\\Temp\\|"
    rb"https?://|powershell|cmd\.exe|Invoke-|mimikatz|procdump|"
    rb"vssadmin|bcdedit|whoami|net user|schtasks|sc\.create|"
    rb"wscript|cscript|rundll32|regsvr32|bitsadmin|certutil)", re.I
)

_TARGETS = (
    "\\pagefile.sys",
    "\\swapfile.sys",
    "\\hiberfil.sys",
    "\\memory.dmp",
)
_DIR_TARGETS = ("\\windows\\minidump\\", "\\windows\\livekernelreports\\")


def interesting_strings(blob: bytes, base_offset: int, hits: list[dict], cap: int):
    """ASCII + UTF-16LE strings matching the evidence filter."""
    for m in _ASCII_RE.finditer(blob):
        if len(hits) >= cap:
            return
        if _INTEREST_RE.search(m.group()):
            hits.append(
                {
                    "text": m.group().decode("ascii", "replace")[:2048],
                    "offset": base_offset + m.start(),
                    "encoding": "ascii",
                }
            )
    for m in _UTF16_RE.finditer(blob):
        if len(hits) >= cap:
            return
        if _INTEREST_RE.search(m.group()):
            hits.append(
                {
                    "text": m.group().decode("utf-16-le", "replace")[:2048],
                    "offset": base_offset + m.start(),
                    "encoding": "utf-16-le",
                }
            )


class DiskSwap:
    """Extract filtered strings from pagefile/hiberfil/crash dumps."""

    manifest: PluginManifest

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        files = request.artifacts.get("file_record")
        if files is None or files.num_rows == 0:
            return
        ek = request.evidence.cache_key
        rows: list[dict] = []
        img = _tsk.open_image(request.evidence.path)
        try:
            for frow in files.to_pylist():
                if frow.get("snapshot_id") or frow.get("is_dir"):
                    continue
                path = (frow.get("path") or "").lower()
                is_target = path in _TARGETS or any(
                    d in path for d in _DIR_TARGETS
                )
                if not is_target:
                    continue
                fs = _tsk.open_volume_fs(img, int(frow.get("volume_offset") or 0))
                if fs is None:
                    continue
                tag = path.rsplit("\\", 1)[-1].split(".")[0]  # pagefile | hiberfil | ...
                hits: list[dict] = []
                fobj = _tsk.open_file(fs, _tsk.tsk_path(frow["path"]))
                if fobj is None:
                    continue
                size = _tsk.file_size(fobj)
                if size is None or size <= 0:
                    continue
                remaining = min(size, _MAX_FILE_BYTES)
                offset = 0
                while remaining > 0 and len(hits) < _MAX_HITS_PER_FILE:
                    want = min(_CHUNK, remaining)
                    try:
                        blob = fobj.read_random(offset, want)
                    except (OSError, RuntimeError):
                        break
                    if not blob:
                        break
                    interesting_strings(blob, offset, hits, _MAX_HITS_PER_FILE)
                    offset += len(blob)
                    remaining -= len(blob)
                for h in hits:
                    rows.append(
                        {
                            "text": h["text"],
                            "offset": h["offset"],
                            "encoding": h["encoding"],
                            "source_ref": f"{tag}:{h['offset']}",
                        }
                    )
        finally:
            img.close()
        yield ExtractionResult(
            "string_hit",
            build_table(
                "string_hit",
                rows,
                evidence_key=ek,
                extractor_id="disk.diskswap",
                extractor_version="0.1.0",
                run_id=request.run_id,
            ),
        )
