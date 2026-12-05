"""Triage extractor: image structure (partitions, volumes, encryption state).

Provided artifacts: disk_partition, disk_volume, bitlocker_state.
"""

from __future__ import annotations

from collections.abc import Iterable

from dfp.core.plugins.contracts import ExtractionRequest, ExtractionResult
from dfp.core.plugins.manifest import PluginManifest
from dfp.core.schema import build_table
from dfp.disk.extractors import _tsk

# BitLocker volume signature (FVE) sits at offset 3 of the encrypted volume's
# boot sector: "-FVE-FS-". Source: libbde format documentation.
_FVE_SIG = b"-FVE-FS-"


class DiskImageInfo:
    """Partitions and filesystems of a disk image (triage tier)."""

    manifest: PluginManifest

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        img = _tsk.open_image(request.evidence.path)
        ek = request.evidence.cache_key
        part_rows: list[dict] = []
        vol_rows: list[dict] = []
        fve_rows: list[dict] = []
        try:
            parts = _tsk.iter_partitions(img)
            for p in parts:
                part_rows.append(
                    {
                        "slot": p.slot,
                        "type_code": p.type_code,
                        "description": p.description,
                        "start_byte": p.start_byte,
                        "length_bytes": p.length_bytes,
                        "is_allocated": p.is_allocated,
                        "source_ref": f"mbr:slot:{p.slot}",
                    }
                )
                fs = _tsk.open_volume_fs(img, p.start_byte)
                if fs is None:
                    # BitLocker check even when no plaintext filesystem opens
                    if self._volume_signature(img, p.start_byte) == "FVE":
                        fve_rows.append(self._fve_row(p))
                    continue
                info = fs.info
                vol_rows.append(
                    {
                        "partition_slot": p.slot,
                        "fs_type": _tsk.fs_type_name(fs),
                        "volume_label": "",
                        "block_size": int(info.block_size),
                        "block_count": int(info.block_count),
                        "offset_byte": p.start_byte,
                        "source_ref": f"part:{p.slot}",
                    }
                )
                pass  # FS_Info needs no explicit close
            if not parts:
                # no partition table: treat the whole image as one volume
                fs = _tsk.open_volume_fs(img, 0)
                if fs is not None:
                    vol_rows.append(
                        {
                            "partition_slot": -1,
                            "fs_type": _tsk.fs_type_name(fs),
                            "volume_label": "",
                            "block_size": int(fs.info.block_size),
                            "block_count": int(fs.info.block_count),
                            "offset_byte": 0,
                            "source_ref": "image:0",
                        }
                    )
                    pass  # FS_Info needs no explicit close
        finally:
            img.close()

        def _table(artifact: str, rows: list[dict]):
            return build_table(
                artifact,
                rows,
                evidence_key=ek,
                extractor_id="disk.image_info",
                extractor_version="0.1.0",
                run_id=request.run_id,
            )

        yield ExtractionResult("disk_partition", _table("disk_partition", part_rows))
        yield ExtractionResult("disk_volume", _table("disk_volume", vol_rows))
        # an empty bitlocker_state is still a valid artifact (scan finished,
        # no FVE volumes): registering it stops every bitlocker_state
        # consumer from re-requesting — and re-running — this extractor
        yield ExtractionResult("bitlocker_state", _table("bitlocker_state", fve_rows))

    @staticmethod
    def _volume_signature(img, offset: int) -> str:
        try:
            boot = img.read(offset, 16)
        except (OSError, RuntimeError):
            return ""
        if len(boot) >= 11 and boot[3:11] == _FVE_SIG:
            return "FVE"
        return ""

    @staticmethod
    def _fve_row(p: _tsk.Partition) -> dict:
        return {
            "partition_slot": p.slot,
            "encrypted": True,
            "signature": "FVE",
            "protector": "detected",
            "note": (
                "BitLocker-encrypted volume: filesystem extractors skipped. The "
                "FVEK can be recovered from the FVE metadata clear key (if "
                "present) or supplied from a paired memory image (fusion)."
            ),
            "source_ref": f"part:{p.slot}:boot",
        }
