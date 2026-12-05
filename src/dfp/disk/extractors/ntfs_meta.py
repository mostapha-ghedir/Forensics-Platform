"""Deep extractor: NTFS reparse points and object ids from $MFT.

Provided artifacts: reparse_point, ntfs_object_id. Requires file_record.

Reparse points are junctions and symbolic links (substitute names point at
the real target) — used for persistence and redirection tricks, and needed
to resolve paths honestly during recovery. Object ids are the GUID a file
received at creation plus its birth identifiers (the volume it was born on,
the original file reference): a strong cross-rename/cross-move correlation
identity (ADR-0043).

Records are parsed with the shared _ntfs engine; $ATTRIBUTE_LIST
fragmentation is resolved first (follow_attribute_lists), so attributes
spread over extension records are seen even for large multi-record files.
Rows are emitted for live records (deleted records keep their reparse data
in $LogFile/$I30 coverage instead, and their object-id entries are usually
reused — claiming recovery there would be dishonest).
"""

from __future__ import annotations

from collections.abc import Iterable

from dfp.core.plugins.contracts import ExtractionRequest, ExtractionResult
from dfp.core.plugins.manifest import PluginManifest
from dfp.core.schema import build_table
from dfp.disk.extractors import _ntfs, _tsk

_MAX_MFT_BYTES = 256 * 1024 * 1024


class DiskNtfsMeta:
    """Emit reparse-point and object-id rows for every live MFT record."""

    manifest: PluginManifest

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        files = request.artifacts.get("file_record")
        if files is None or files.num_rows == 0:
            return
        mft_rows = [
            r
            for r in files.to_pylist()
            if (r.get("name") or "").lower() in ("$mft", "$mft:$data")
            and not r.get("is_deleted")
            and not r.get("snapshot_id")
            and not str(r.get("source_ref") or "").startswith("bitlocker:")
        ]
        if not mft_rows:
            return
        ek = request.evidence.cache_key
        reparse_rows: list[dict] = []
        objectid_rows: list[dict] = []
        img = _tsk.open_image(request.evidence.path)
        try:
            for mft in mft_rows:
                vol_off = int(mft.get("volume_offset") or 0)
                fs = _tsk.open_volume_fs(img, vol_off)
                if fs is None:
                    continue
                blob = _tsk.read_file_bytes(fs, _tsk.tsk_path(mft["path"]), _MAX_MFT_BYTES)
                if not blob:
                    continue
                records: dict[int, _ntfs.MftRecord] = {}
                for num in range(len(blob) // 1024):
                    rec = _ntfs.parse_mft_record(
                        blob[num * 1024 : (num + 1) * 1024], num
                    )
                    if rec is not None:
                        records[num] = rec
                if not records:
                    continue
                _ntfs.follow_attribute_lists(records)
                for num, rec in sorted(records.items()):
                    if not rec.in_use:
                        continue
                    path = None
                    fn = rec.best_name
                    if fn and fn.get("name"):
                        path = _mft_path(fn["name"], fn.get("parent", 5), records)
                    if rec.reparse:
                        tag = rec.reparse.get("tag")
                        reparse_rows.append(
                            {
                                "volume_offset": vol_off,
                                "mft_ref": num,
                                "path": path,
                                "tag": f"0x{(tag or 0):08x}",
                                "tag_name": rec.reparse.get("tag_name"),
                                "target_path": rec.reparse.get("substitute_name"),
                                "note": (
                                    "substitute name as stored (print name: "
                                    f"{rec.reparse.get('print_name')})"
                                ),
                                "source_ref": f"reparse:{num}@{vol_off}",
                            }
                        )
                    if rec.object_id:
                        oid = rec.object_id
                        objectid_rows.append(
                            {
                                "volume_offset": vol_off,
                                "mft_ref": num,
                                "object_id": oid.get("object_id"),
                                "birth_volume_id": oid.get("birth_volume_id"),
                                "birth_object_id": oid.get("birth_object_id"),
                                "birth_file_id": oid.get("birth_file_id"),
                                "note": (
                                    "birth fields are present only for files tracked "
                                    "after a move; absent = all-zero in the attribute"
                                ),
                                "source_ref": f"objid:{num}@{vol_off}",
                            }
                        )
        finally:
            img.close()
        if reparse_rows:
            yield ExtractionResult(
                "reparse_point",
                build_table(
                    "reparse_point",
                    reparse_rows,
                    evidence_key=ek,
                    extractor_id="disk.ntfs_meta",
                    extractor_version="0.1.0",
                    run_id=request.run_id,
                ),
            )
        if objectid_rows:
            yield ExtractionResult(
                "ntfs_object_id",
                build_table(
                    "ntfs_object_id",
                    objectid_rows,
                    evidence_key=ek,
                    extractor_id="disk.ntfs_meta",
                    extractor_version="0.1.0",
                    run_id=request.run_id,
                ),
            )


def _mft_path(name: str, parent: int, records: dict[int, _ntfs.MftRecord]) -> str:
    """\\a\\b\\name by walking parent references (cycle-safe)."""
    parts = [name]
    seen = set()
    node = parent
    for _hop in range(32):
        if node in (0, 5) or node in seen:
            break
        seen.add(node)
        rec = records.get(node)
        if rec is None or not rec.file_names:
            break
        fn = rec.best_name
        if fn is None or not fn.get("name"):
            break
        parts.append(fn["name"])
        node = fn.get("parent", 5)
    return "\\" + "\\".join(reversed(parts))
