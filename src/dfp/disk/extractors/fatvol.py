"""Deep extractor: FAT/exFAT deleted-entry recovery via the _fat engine.

Provided artifacts: file_record (deleted entries with raw-parse metadata),
carve_hit (recovered deleted content). Requires disk_volume.

TSK already lists live FAT files — this extractor deliberately emits ONLY
deleted entries parsed directly from the directory structures, so it adds
rows TSK does not (LFN-paired names for chain-cut FAT files, exFAT entries
whose InUse bits were cleared), never duplicates the live listing.

FAT deletion zeroes the FAT chain, so content recovery there uses the
contiguous-allocation heuristic (clusters following the recorded first
cluster) and every such row says so: recovery_status 'partial', validated
only when a format magic confirms the bytes. exFAT deletion clears the
InUse bits but typically leaves the FAT chain intact, so chain-walked
recovery there can genuinely be 'complete'.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable
from pathlib import Path

from dfp.core.plugins.contracts import ExtractionRequest, ExtractionResult
from dfp.core.plugins.manifest import PluginManifest
from dfp.core.schema import build_table
from dfp.disk.extractors import _fat, _tsk

_MAX_RECOVER_BYTES = 64 * 1024 * 1024
_MAX_RECOVERED_FILES = 2000
_MAX_ENTRIES = 100_000
_MAX_DIR_DEPTH = 16

_FAT_FS_TYPES = ("fat", "fat12", "fat16", "fat32", "msdos")
_MAGIC_CHECKS = (b"MZ", b"PK\x03\x04", b"\x89PNG", b"\xff\xd8\xff", b"%PDF", b"Rar!", b"7z\xbc\xaf")


def _ext(name: str) -> str | None:
    m = re.search(r"\.([A-Za-z0-9]{1,8})$", name or "")
    return m.group(1).lower() if m else None


def _looks_binary(content: bytes) -> bool:
    return any(content.startswith(magic) for magic in _MAGIC_CHECKS)


class DiskFatVol:
    """Recover deleted FAT/exFAT directory entries and (where possible)
    their content, straight from the boot sector and directory trees."""

    manifest: PluginManifest

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        volumes = request.artifacts.get("disk_volume")
        if volumes is None or volumes.num_rows == 0:
            return
        ek = request.evidence.cache_key
        file_rows: list[dict] = []
        carve_rows: list[dict] = []
        out_dir = Path(request.out_dir) / "fat_recovered"
        img = _tsk.open_image(request.evidence.path)

        def read(offset: int, size: int) -> bytes | None:
            try:
                return img.read(offset, size)
            except (OSError, RuntimeError):
                return None

        try:
            for vol in volumes.to_pylist():
                offset = int(vol.get("offset_byte") or 0)
                fs_type = (vol.get("fs_type") or "").lower()
                if "exfat" in fs_type:
                    exf = _fat.ExFatVolume.from_boot(read, offset)
                    if exf is None:
                        continue
                    rows, carves = self._walk_exfat(
                        exf, read, out_dir, ek, request.run_id
                    )
                    file_rows.extend(rows)
                    carve_rows.extend(carves)
                elif any(t in fs_type for t in _FAT_FS_TYPES):
                    fat = _fat.FatVolume.from_boot(read, offset)
                    if fat is None:
                        continue
                    rows, carves = self._walk_fat(
                        fat, read, out_dir, ek, request.run_id
                    )
                    file_rows.extend(rows)
                    carve_rows.extend(carves)
        finally:
            img.close()
        yield ExtractionResult(
            "file_record",
            build_table(
                "file_record",
                file_rows,
                evidence_key=ek,
                extractor_id="disk.fatvol",
                extractor_version="0.1.0",
                run_id=request.run_id,
            ),
        )
        if carve_rows:
            yield ExtractionResult(
                "carve_hit",
                build_table(
                    "carve_hit",
                    carve_rows,
                    evidence_key=ek,
                    extractor_id="disk.fatvol",
                    extractor_version="0.1.0",
                    run_id=request.run_id,
                ),
            )

    # -- FAT -----------------------------------------------------------------

    def _walk_fat(self, fat: _fat.FatVolume, read, out_dir, ek, run_id):
        file_rows: list[dict] = []
        carve_rows: list[dict] = []
        root = fat.root_dir_bytes()
        stack: list[tuple[str, bytes]] = [("", root)]
        seen_entries = 0
        while stack and seen_entries < _MAX_ENTRIES:
            prefix, data = stack.pop()
            entries = fat.entries(data)
            for e in entries:
                if e.name in (".", ".."):
                    continue
                seen_entries += 1
                child = (prefix + "\\" + e.name) if prefix else e.name
                if e.is_dir and not e.is_deleted:
                    sub = fat.dir_bytes(e.first_cluster)
                    if sub and len(stack) < 64:
                        stack.append((child, sub))
                    continue
                if not e.is_deleted:
                    continue  # live entries: TSK's listing owns them
                file_rows.append(
                    {
                        "path": "\\" + child,
                        "name": e.name,
                        "extension": _ext(e.name),
                        "size": e.size,
                        "is_dir": e.is_dir,
                        "is_deleted": True,
                        "meta_addr": e.first_cluster,
                        "volume_offset": fat.offset,
                        "mtime": e.mtime,
                        "source_ref": f"fatdir:{fat.offset}:{child}",
                    }
                )
                if e.first_cluster >= 2 and e.size and len(carve_rows) < (
                    _MAX_RECOVERED_FILES
                ):
                    carve_rows.extend(
                        _recover_fat(fat, read, out_dir, e, child, ek, run_id)
                    )
        return file_rows, carve_rows

    # -- exFAT ----------------------------------------------------------------

    def _walk_exfat(self, exf: _fat.ExFatVolume, read, out_dir, ek, run_id):
        file_rows: list[dict] = []
        carve_rows: list[dict] = []
        stack: list[tuple[str, int]] = [("", exf.root_cluster)]
        seen_entries = 0
        while stack and seen_entries < _MAX_ENTRIES:
            prefix, cluster = stack.pop()
            entries = exf.dir_entries(cluster)
            for e in entries:
                if e.name in (".", "..") or not e.name:
                    continue
                seen_entries += 1
                child = (prefix + "\\" + e.name) if prefix else e.name
                if e.is_dir and not e.is_deleted:
                    if len(stack) < 64:
                        stack.append((child, e.first_cluster))
                    continue
                if not e.is_deleted:
                    continue  # live entries: TSK's listing owns them
                file_rows.append(
                    {
                        "path": "\\" + child,
                        "name": e.name,
                        "extension": _ext(e.name),
                        "size": e.size,
                        "is_dir": e.is_dir,
                        "is_deleted": True,
                        "meta_addr": e.first_cluster,
                        "volume_offset": exf.offset,
                        "mtime": e.mtime,
                        "source_ref": f"exfatdir:{exf.offset}:{child}",
                    }
                )
                if e.first_cluster >= 2 and e.size and len(carve_rows) < (
                    _MAX_RECOVERED_FILES
                ):
                    carve_rows.extend(
                        _recover_exfat(exf, read, out_dir, e, child, ek, run_id)
                    )
        return file_rows, carve_rows


def _write_recovered(out_dir: Path, name: str, content: bytes, offset: int) -> Path:
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", name)[:120] or "recovered"
    target = out_dir / f"{safe}@{offset}"
    out_dir.mkdir(parents=True, exist_ok=True)
    target.write_bytes(content)
    return target


def _recover_fat(fat: _fat.FatVolume, read, out_dir, e, child, ek, run_id):
    """Contiguous-allocation heuristic recovery for a deleted FAT file.

    The FAT chain was zeroed on delete, so bytes are read as the run of
    clusters following the recorded first cluster — honest 'partial' with
    the method stated; validated only when a format magic matches."""
    clusters = (e.size + fat.cluster_size - 1) // fat.cluster_size
    if clusters <= 0 or e.first_cluster + clusters > fat.total_clusters + 2:
        return []
    if clusters * fat.cluster_size > _MAX_RECOVER_BYTES:
        return []
    content = bytearray()
    for c in range(e.first_cluster, e.first_cluster + clusters):
        data = read(fat.cluster_offset(c), fat.cluster_size)
        if data is None:
            return []
        content.extend(data)
    content = bytes(content[: e.size])
    status = "partial"
    validated = _looks_binary(content)
    path = _write_recovered(out_dir, child, content, fat.cluster_offset(e.first_cluster))
    return [
        {
            "file_type": "fat_recovered",
            "offset": fat.cluster_offset(e.first_cluster),
            "size": len(content),
            "sha256": hashlib.sha256(content).hexdigest(),
            "content_path": str(path),
            "source_region": "fat_directory_entry",
            "validated": validated,
            "recovery_status": status,
            "source_ref": f"fatrec:{fat.offset}:{child}",
        }
    ]


def _recover_exfat(exf: _fat.ExFatVolume, read, out_dir, e, child, ek, run_id):
    """Chain-walked recovery for a deleted exFAT file.

    exFAT deletion clears the InUse bits but usually leaves the FAT chain,
    so a chain that satisfies the recorded size is 'complete'; a shorter
    chain is 'partial'; no chain at all is 'metadata_only' (no row)."""
    chain = exf.chain(e.first_cluster, deleted=True)
    if not chain:
        return []
    available = len(chain) * exf.sectors_per_cluster * exf.bytes_per_sector
    if available > _MAX_RECOVER_BYTES:
        return []
    content = exf.read_chain(chain, min(e.size, available))
    if content is None:
        return []
    expected = (e.size + exf.sectors_per_cluster * exf.bytes_per_sector - 1) // (
        exf.sectors_per_cluster * exf.bytes_per_sector
    )
    status = "complete" if len(chain) >= expected else "partial"
    validated = _looks_binary(content)
    path = _write_recovered(out_dir, child, content, exf.cluster_offset(e.first_cluster))
    return [
        {
            "file_type": "exfat_recovered",
            "offset": exf.cluster_offset(e.first_cluster),
            "size": len(content),
            "sha256": hashlib.sha256(content).hexdigest(),
            "content_path": str(path),
            "source_region": "exfat_directory_entry",
            "validated": validated,
            "recovery_status": status,
            "source_ref": f"exfatrec:{exf.offset}:{child}",
        }
    ]
