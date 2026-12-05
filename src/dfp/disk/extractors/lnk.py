"""Deep extractor: Windows shortcuts (.lnk) — user activity evidence.

Provided artifacts: lnk_entry. Requires file_record.

Every .lnk on the volume is parsed (Recent items, Desktop, Start Menu,
pinned taskbar entries and anything else). The shortcut keeps the target
path, its size and three FILETIMEs, and survives the deletion of the target
file itself — on attacker systems this is often the only trace that a
tool was present and used.
"""

from __future__ import annotations

from collections.abc import Iterable

from dfp.core.plugins.contracts import ExtractionRequest, ExtractionResult
from dfp.core.plugins.manifest import PluginManifest
from dfp.core.schema import build_table
from dfp.disk.extractors import _lnk, _tsk

_MAX_LNK_BYTES = 8 * 1024 * 1024
_MAX_FILES = 5000


class DiskLnk:
    """Parse every .lnk on every live volume into lnk_entry rows."""

    manifest: PluginManifest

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
            and r.get("extension") == "lnk"
        ][:_MAX_FILES]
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
                blob = _tsk.read_file_bytes(fs, _tsk.tsk_path(frow["path"]), _MAX_LNK_BYTES)
                if not blob:
                    continue
                parsed = _lnk.parse_lnk(blob)
                if parsed is None:
                    continue  # not a shortcut: extension is not ground truth
                rows.append(
                    {
                        **{k: v for k, v in parsed.items()},
                        "source_path": frow["path"],
                        "source_ref": f"lnk:{frow['path']}",
                    }
                )
        finally:
            img.close()
        if not rows:
            return
        yield ExtractionResult(
            "lnk_entry",
            build_table(
                "lnk_entry",
                rows,
                evidence_key=ek,
                extractor_id="disk.lnk",
                extractor_version="0.1.0",
                run_id=request.run_id,
            ),
        )
