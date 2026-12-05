"""Deep extractor: full recursive file listing per volume, deleted included.

Provided artifacts: file_record. Requires disk_volume (ADR-0020 reuse).
"""

from __future__ import annotations

from collections.abc import Iterable

from dfp.core.plugins.contracts import ExtractionRequest, ExtractionResult
from dfp.core.plugins.manifest import PluginManifest
from dfp.core.schema import build_table
from dfp.disk.extractors import _tsk


class TskFiles:
    """Every directory entry on every volume, allocated and deleted (fls -r -p
    equivalent). Windows paths use backslashes; TSK already merges LFN names."""

    manifest: PluginManifest

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        vols = request.artifacts.get("disk_volume")
        if vols is None or vols.num_rows == 0:
            return
        ek = request.evidence.cache_key
        rows = []
        img = _tsk.open_image(request.evidence.path)
        try:
            for vol in vols.to_pylist():
                fs = _tsk.open_volume_fs(img, int(vol.get("offset_byte") or 0))
                if fs is None:
                    continue
                for r in _tsk.walk_files(
                    fs,
                    include_deleted=bool(request.params.get("include_deleted", True)),
                    max_entries=int(request.params.get("max_entries", 500_000)),
                ):
                    r["volume_offset"] = int(vol.get("offset_byte") or 0)
                    r["source_ref"] = f"fs:meta:{r.get('meta_addr')}@{r['volume_offset']}"
                    rows.append(r)
        finally:
            img.close()
        table = build_table(
            "file_record",
            rows,
            evidence_key=ek,
            extractor_id="disk.tsk_files",
            extractor_version="0.1.0",
            run_id=request.run_id,
        )
        # an empty table is still a valid artifact: the listing finished
        yield ExtractionResult("file_record", table)
