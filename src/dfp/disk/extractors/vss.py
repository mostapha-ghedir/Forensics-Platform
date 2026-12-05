"""Deep extractor: Volume Shadow Snapshots (VSS) — enumeration, divergence,
and historical RECONSTRUCTION (ADR-0040).

Provided artifacts: vss_snapshot, file_record (historical), registry_value,
service_entry, bam_entry, event_record (historical hives + event logs).
Requires disk_partition, file_record.

Structures follow the libyal libvshadow format specification: the VSS
volume header lives at volume offset 0x1e00 (record type 1) and points at
the catalog; catalog blocks (16 KiB, record type 2) hold shadow-copy
entries (type 0x02: store GUID + creation time) and store entries (type 0x03:
store offsets). The store block list (record type 3) is the copy-on-write
map: each 32-byte block descriptor says "the block now living at
original-offset was saved at store-offset at snapshot time".

Historical reconstruction: a `SnapshotView` is a read-only pytsk3 image
that maps every read at a copy-on-write offset to the stored block and
reads everything else from the live volume — exactly how the shadow-copy
device layer reconstructs the volume at snapshot time. The view is walked
with the same TSK engine (pytsk3), producing:

  * historical `file_record` rows (snapshot_id = the shadow copy GUID)
  * historical registry extraction (hives read THROUGH the view, decoded by
    the same code paths as live hives — registry.extract_hive_rows)
  * historical event logs (EVTX through the view)
  * a live-vs-historical diff: files that existed at snapshot time but are
    missing from the current filesystem, with counts on the snapshot row

The view never writes the evidence (read-only mapping); every historical
row carries `snapshot_id` and a `vss:` source_ref so reports can state
WHICH snapshot a piece of evidence was reconstructed from. A snapshot with
no stored copy-on-write blocks reconstructs to the live volume — the
historical rows then simply mirror the live files and the diff is empty,
which the counts make visible rather than pretending.
"""

from __future__ import annotations

import hashlib
import json
import struct
import uuid as uuid_mod
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path

import pytsk3

from dfp.core.plugins.contracts import ExtractionRequest, ExtractionResult
from dfp.core.plugins.manifest import PluginManifest
from dfp.core.schema import build_table
from dfp.disk.extractors import _tsk
from dfp.disk.extractors.registry import _HIVE_PATTERNS, extract_hive_rows

_VSS_HEADER_OFFSET = 0x1E00
_BLOCK = 0x4000  # catalog / store blocks are 16 KiB
_MAX_CATALOG_BLOCKS = 256
_MAX_SNAPSHOTS = 128
_MAX_HISTORICAL_HIVES = 12
_MAX_HISTORICAL_EVTX = 12
_MAX_HIVE_BYTES = 400 * 1024 * 1024
_MAX_EVTX_BYTES = 512 * 1024 * 1024

# store block descriptor flags (libvshadow)
_FLAG_NOT_USED = 0x00000004


def _guid(raw: bytes) -> str:
    return str(uuid_mod.UUID(bytes_le=raw))


def _filetime(ft: int) -> datetime | None:
    if not ft:
        return None
    try:
        return datetime.fromtimestamp(ft / 10_000_000 - 11644473600, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return None


class _Reader:
    """Bounded, failure-tolerant raw reads relative to a partition start."""

    def __init__(self, img, start: int, length: int) -> None:
        self.img = img
        self.start = start
        self.length = length

    def read(self, offset: int, size: int) -> bytes | None:
        if offset < 0 or size <= 0 or offset + size > self.length:
            return None
        try:
            return self.img.read(self.start + offset, size)
        except (OSError, RuntimeError):
            return None


class SnapshotView(pytsk3.Img_Info):
    """A read-only historical volume view: reads at copy-on-write offsets
    come from the snapshot's stored blocks; everything else is read from the
    live volume. This is the copy-on-write device layer a shadow copy
    presents, reconstructed from the store block list."""

    def __init__(self, img, part_start: int, part_length: int, descriptors: list[dict]) -> None:
        # pytsk3's Img_Info __init__ probes the image (read/get_size through
        # the C layer) — every attribute must exist BEFORE super().__init__
        self._img = img
        self._start = part_start
        self._length = part_length
        # sorted, non-overlapping copy-on-write spans
        spans = []
        for d in descriptors:
            if d.get("flags", 0) & _FLAG_NOT_USED:
                continue
            spans.append((d["original_offset"], d["store_data_offset"]))
        spans.sort()
        self._spans = spans
        super().__init__(url="", type=pytsk3.TSK_IMG_TYPE_EXTERNAL)

    def _stored(self, offset: int) -> int | None:
        """The stored offset that serves `offset` (block-relative delta),
        or None when the live volume serves it."""
        lo, hi = 0, len(self._spans)
        while lo < hi:
            mid = (lo + hi) // 2
            span_orig = self._spans[mid][0]
            if span_orig + _BLOCK <= offset:
                lo = mid + 1
            elif span_orig > offset:
                hi = mid
            else:
                return self._spans[mid][1] + (offset - span_orig)
        return None

    def _next_stored(self, offset: int) -> int | None:
        for span_orig, _store in self._spans:
            if span_orig > offset:
                return span_orig
        return None

    def read(self, offset: int, size: int) -> bytes:
        if offset < 0 or size <= 0:
            return b""
        if offset >= self._length:
            return b""
        size = min(size, self._length - offset)
        out = bytearray()
        pos = offset
        end = offset + size
        while pos < end:
            stored = self._stored(pos)
            if stored is not None:
                take = min(end - pos, _BLOCK - (pos % _BLOCK))
                try:
                    blob = self._img.read(self._start + stored, take)
                except (OSError, RuntimeError):
                    blob = b""
            else:
                next_stored = self._next_stored(pos)
                take = min(end - pos, (next_stored - pos) if next_stored else end - pos)
                try:
                    blob = self._img.read(self._start + pos, take)
                except (OSError, RuntimeError):
                    blob = b""
            if not blob:
                out += b"\x00" * take
                pos += take
                continue
            out += blob
            pos += len(blob)
        return bytes(out)

    def get_size(self) -> int:
        return self._length

    def close(self) -> None:  # the underlying evidence image stays open (caller-owned)
        pass


def parse_vss_header(blob: bytes) -> dict | None:
    """The VSS volume header at volume+0x1e00 (>= 100 bytes)."""
    if len(blob) < 100:
        return None
    version, record_type = struct.unpack_from("<II", blob, 16)
    if record_type != 0x01 or version not in (1, 2):
        return None
    catalog_offset = struct.unpack_from("<Q", blob, 48)[0]
    if catalog_offset == 0:
        return None  # VSS enabled but no catalog: no stored snapshots
    return {
        "version": version,
        "catalog_offset": catalog_offset,
        "volume_id": _guid(blob[64:80]),
    }


def parse_catalog(reader: _Reader, catalog_offset: int) -> tuple[dict, dict]:
    """Walk catalog blocks (next-offset chain); collect type 0x02 and 0x03
    entries keyed by their store GUID."""
    copies: dict[str, dict] = {}
    stores: dict[str, dict] = {}
    offset = catalog_offset
    for _ in range(_MAX_CATALOG_BLOCKS):
        if offset == 0:
            break
        block = reader.read(offset, _BLOCK)
        if block is None or len(block) < 128:
            break
        _vss_id, version, record_type = struct.unpack_from("<16sII", block, 0)
        if record_type != 0x02 or version != 1:
            break
        next_off = struct.unpack_from("<Q", block, 40)[0]
        for pos in range(128, _BLOCK - 128 + 1, 128):
            entry_type = struct.unpack_from("<Q", block, pos)[0]
            if entry_type == 0:
                break  # unused/empty entry: end of this block's entries
            if entry_type == 0x02:
                volume_size = struct.unpack_from("<Q", block, pos + 8)[0]
                store_id = block[pos + 16 : pos + 32]
                flags = struct.unpack_from("<Q", block, pos + 40)[0]
                created = struct.unpack_from("<Q", block, pos + 48)[0]
                copies[_guid(store_id)] = {
                    "store_id": _guid(store_id),
                    "volume_size": volume_size,
                    "flags": flags,
                    "creation_time": _filetime(created),
                }
            elif entry_type == 0x03:
                block_list_off = struct.unpack_from("<Q", block, pos + 8)[0]
                store_id = block[pos + 16 : pos + 32]
                header_off = struct.unpack_from("<Q", block, pos + 32)[0]
                bitmap_off = struct.unpack_from("<Q", block, pos + 48)[0]
                stores[_guid(store_id)] = {
                    "store_id": _guid(store_id),
                    "block_list_offset": block_list_off,
                    "store_header_offset": header_off,
                    "bitmap_offset": bitmap_off,
                }
        offset = next_off
    return copies, stores


def parse_store_info(reader: _Reader, store: dict) -> dict:
    """Store header (record type 4) + the store information that follows it:
    shadow copy GUIDs, snapshot context, attribute flags and machine names."""
    out: dict = {
        "machine": None,
        "shadow_copy_id": store["store_id"],
        "snapshot_context": None,
        "attribute_flags": None,
    }
    blob = reader.read(store["store_header_offset"], 128 + 256)
    if blob is None or len(blob) < 128 + 64:
        return out
    _vss_id, _version, record_type = struct.unpack_from("<16sII", blob, 0)
    if record_type != 0x04:
        return out
    info_size = struct.unpack_from("<Q", blob, 48)[0]
    info = blob[128 : 128 + min(info_size or 256, 256)]
    if len(info) < 60:
        return out
    out["shadow_copy_id"] = _guid(info[16:32])
    context, _provider, attr_flags = struct.unpack_from("<III", info, 48)
    out["snapshot_context"] = f"0x{context:08x}"
    out["attribute_flags"] = f"0x{attr_flags:08x}"
    pos = 64
    machines = []
    for _ in range(2):  # operating machine, then service machine
        if pos + 2 > len(info):
            break
        size = struct.unpack_from("<H", info, pos)[0]
        pos += 2
        machines.append(info[pos : pos + size].decode("utf-16-le", "replace"))
        pos += size
    out["machine"] = machines[0] if machines else None
    return out


def parse_block_list(reader: _Reader, block_list_offset: int) -> list[dict]:
    """Store block list (record type 3) -> copy-on-write descriptors. Multiple
    16 KiB blocks chain via the next-block offset."""
    out: list[dict] = []
    offset = block_list_offset
    for _ in range(_MAX_CATALOG_BLOCKS):
        if offset == 0:
            break
        block = reader.read(offset, _BLOCK)
        if block is None or len(block) < 128:
            break
        _vss_id, _version, record_type = struct.unpack_from("<16sII", block, 0)
        if record_type != 0x03:
            break
        next_off = struct.unpack_from("<Q", block, 40)[0]
        for pos in range(128, _BLOCK - 32 + 1, 32):
            (original, _relative, store_data) = struct.unpack_from("<QQQ", block, pos)
            flags, _alloc_bitmap = struct.unpack_from("<II", block, pos + 24)
            if original == 0 and store_data == 0:
                break  # end of descriptors in this block
            out.append(
                {
                    "original_offset": original,
                    "store_data_offset": store_data,
                    "flags": flags,
                }
            )
        offset = next_off
    return out


def find_divergence(reader: _Reader, descriptors: list[dict]) -> list[dict]:
    """Compare each snapshot block with the live volume block at its original
    offset: sha256 pairs prove what changed since the snapshot was taken."""
    out: list[dict] = []
    for d in descriptors:
        if d["flags"] & _FLAG_NOT_USED:
            continue
        old = reader.read(d["store_data_offset"], _BLOCK)
        new = reader.read(d["original_offset"], _BLOCK)
        if old is None or new is None:
            continue
        if old == new:
            continue
        out.append(
            {
                "volume_offset": d["original_offset"],
                "size": _BLOCK,
                "snapshot_sha256": hashlib.sha256(old).hexdigest(),
                "live_sha256": hashlib.sha256(new).hexdigest(),
            }
        )
    return out


class DiskVss:
    """Enumerate shadow copies, measure divergence, and reconstruct each
    snapshot as a read-only historical filesystem view."""

    manifest: PluginManifest

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        parts = request.artifacts.get("disk_partition")
        if parts is None or parts.num_rows == 0:
            return
        ek = request.evidence.cache_key
        out_dir = Path(request.out_dir) / "vss"
        out_dir.mkdir(parents=True, exist_ok=True)
        rows: list[dict] = []
        hist_files: list[dict] = []
        hist_reg: list[dict] = []
        hist_service: list[dict] = []
        hist_bam: list[dict] = []
        hist_events: list[dict] = []
        hist_amcache: list[dict] = []
        hist_shells: list[dict] = []
        img = _tsk.open_image(request.evidence.path)
        try:
            for p in [r for r in parts.to_pylist() if r.get("is_allocated")]:
                start = int(p.get("start_byte") or 0)
                length = int(p.get("length_bytes") or 0)
                if length <= 0:
                    continue
                reader = _Reader(img, start, length)
                header = parse_vss_header(reader.read(_VSS_HEADER_OFFSET, 512) or b"")
                if header is None:
                    continue
                copies, stores = parse_catalog(reader, header["catalog_offset"])
                live_paths = self._live_paths(request, start)
                for store_id, copy in list(copies.items())[:_MAX_SNAPSHOTS]:
                    store = stores.get(store_id)
                    shadow_copy_id = store_id
                    machine = context = flags = None
                    descriptors: list[dict] = []
                    divergence: list[dict] = []
                    hrows: list[dict] = []
                    reg_rows: list[dict] = []
                    service_rows: list[dict] = []
                    bam_rows: list[dict] = []
                    event_rows: list[dict] = []
                    missing: list[str] = []
                    if store is not None:
                        info = parse_store_info(reader, store)
                        shadow_copy_id = info["shadow_copy_id"]
                        machine = info["machine"]
                        context = info["snapshot_context"]
                        flags = info["attribute_flags"]
                        descriptors = parse_block_list(reader, store["block_list_offset"])
                        divergence = find_divergence(reader, descriptors)
                        snapshot = SnapshotView(img, start, length, descriptors)
                        (
                            hrows,
                            reg_rows,
                            service_rows,
                            bam_rows,
                            event_rows,
                            missing,
                            hist_amc,
                            hist_shell,
                        ) = self._reconstruct(snapshot, shadow_copy_id, start, live_paths, out_dir)
                        hist_amcache.extend(hist_amc)
                        hist_shells.extend(hist_shell)
                        hist_files.extend(hrows)
                        hist_reg.extend(reg_rows)
                        hist_service.extend(service_rows)
                        hist_bam.extend(bam_rows)
                        hist_events.extend(event_rows)
                    rows.append(
                        {
                            "partition_slot": p.get("slot"),
                            "volume_offset": start,
                            "shadow_copy_id": shadow_copy_id,
                            "store_id": store_id,
                            "creation_time": copy["creation_time"],
                            "machine": machine,
                            "snapshot_context": context,
                            "attribute_flags": flags,
                            "block_count": len(descriptors),
                            "divergent_blocks": len(divergence),
                            "diverged_detail": json.dumps(divergence[:16], separators=(",", ":")),
                            "historical_files": len(hrows) if store is not None else None,
                            "missing_from_live": len(missing),
                            "missing_detail": json.dumps(missing[:16], separators=(",", ":"))
                            if missing
                            else None,
                            "source_ref": f"vss:store:{store_id}@part{p.get('slot')}",
                        }
                    )
        finally:
            img.close()
        if not rows:
            return
        yield ExtractionResult(
            "vss_snapshot",
            build_table(
                "vss_snapshot",
                rows,
                evidence_key=ek,
                extractor_id="disk.vss",
                extractor_version="0.2.0",
                run_id=request.run_id,
            ),
        )
        for artifact, artifact_rows in (
            ("file_record", hist_files),
            ("registry_value", hist_reg),
            ("service_entry", hist_service),
            ("event_record", hist_events),
            ("amcache_entry", hist_amcache),
            ("shellbag_entry", hist_shells),
        ):
            if artifact_rows:
                yield ExtractionResult(
                    artifact,
                    build_table(
                        artifact,
                        artifact_rows,
                        evidence_key=ek,
                        extractor_id="disk.vss",
                        extractor_version="0.2.0",
                        run_id=request.run_id,
                    ),
                )
        if hist_bam:
            yield ExtractionResult(
                "bam_entry",
                build_table(
                    "bam_entry",
                    hist_bam,
                    evidence_key=ek,
                    extractor_id="disk.vss",
                    extractor_version="0.2.0",
                    run_id=request.run_id,
                ),
            )

    # -- helpers -----------------------------------------------------------

    @staticmethod
    def _live_paths(request: ExtractionRequest, start: int) -> set[str]:
        """Live file paths of one volume (from the current listing)."""
        files = request.artifacts.get("file_record")
        if files is None:
            return set()
        return {
            (r.get("path") or "").lower()
            for r in files.to_pylist()
            if not r.get("snapshot_id") and int(r.get("volume_offset") or 0) == start
        }

    def _reconstruct(
        self,
        snapshot: SnapshotView,
        shadow_copy_id: str,
        start: int,
        live_paths: set[str],
        out_dir: Path,
    ) -> tuple[list[dict], list[dict], list[dict], list[dict], list[dict], list[str]]:
        """Walk the historical view: file rows, historical hives and event
        logs, and the live-vs-historical diff (paths the snapshot had that
        the current filesystem no longer lists)."""
        fs = _tsk.open_volume_fs(snapshot, 0)
        if fs is None:
            return [], [], [], [], [], []
        hrows: list[dict] = []
        hive_targets: list[tuple[str, str]] = []
        evtx_targets: list[str] = []
        for r in _tsk.walk_files(fs):
            r["volume_offset"] = start
            r["snapshot_id"] = shadow_copy_id
            r["source_ref"] = f"vss:{shadow_copy_id}:meta:{r.get('meta_addr')}@{start}"
            hrows.append(r)
            path = (r.get("path") or "").lower()
            if not r.get("is_dir"):
                for pattern, name in _HIVE_PATTERNS:
                    if pattern.search(path) and len(hive_targets) < _MAX_HISTORICAL_HIVES:
                        hive_targets.append((name, r["path"]))
                        break
                if path.endswith(".evtx") and len(evtx_targets) < _MAX_HISTORICAL_EVTX:
                    evtx_targets.append(r["path"])
        # the diff: historical paths the live filesystem no longer lists
        missing = [r["path"] for r in hrows if (r.get("path") or "").lower() not in live_paths]
        # historical hives, read through the view and decoded by the exact
        # same code paths as live hives (provenance: snapshot + hive path)
        try:
            from regipy.registry import RegistryHive
        except ImportError:
            RegistryHive = None
        reg_rows: list[dict] = []
        service_rows: list[dict] = []
        bam_rows: list[dict] = []
        amcache_out: list[dict] = []
        shells_out: list[dict] = []
        if RegistryHive is not None:
            for name, path in hive_targets:
                blob = _tsk.read_file_bytes(fs, _tsk.tsk_path(path), _MAX_HIVE_BYTES)
                if not blob or blob[:4] != b"regf":
                    continue
                hive_reg, hive_service, hive_bam, hive_amcache, hive_shells = (
                    extract_hive_rows(blob, name, path, start, out_dir, RegistryHive, {})
                )
                # historical amcache/shellbag rows are typed artifacts too:
                # they carry the snapshot provenance and are emitted by run()
                for rows_ in (
                    hive_reg,
                    hive_service,
                    hive_bam,
                    amcache_out,
                    shells_out,
                ):
                    for row in rows_:
                        ref = row.get("source_ref") or "hive"
                        row["source_ref"] = f"vss:{shadow_copy_id}:{ref}"
                        row["snapshot_id"] = shadow_copy_id
                reg_rows.extend(hive_reg)
                service_rows.extend(hive_service)
                bam_rows.extend(hive_bam)
                amcache_out.extend(hive_amcache)
                shells_out.extend(hive_shells)
        # historical event logs
        event_rows = self._historical_evtx(evtx_targets, fs, out_dir, shadow_copy_id)
        return (
            hrows,
            reg_rows,
            service_rows,
            bam_rows,
            event_rows,
            missing,
            amcache_out,
            shells_out,
        )

    @staticmethod
    def _historical_evtx(
        evtx_targets: list[str], fs, out_dir: Path, shadow_copy_id: str
    ) -> list[dict]:
        from dfp.disk.extractors.evtx import DiskEvtx

        evtx_dir = out_dir / "evtx"
        evtx_dir.mkdir(parents=True, exist_ok=True)
        out: list[dict] = []
        for i, path in enumerate(evtx_targets):
            blob = _tsk.read_file_bytes(fs, _tsk.tsk_path(path), _MAX_EVTX_BYTES)
            if not blob or blob[:8] != b"ElfFile\x00":
                continue
            tmp = evtx_dir / f"vss_{i}.evtx"
            tmp.write_bytes(blob)
            try:
                parsed = DiskEvtx._parse_file(tmp, f"vss:{shadow_copy_id}:{path}", 5000)
            except Exception:
                continue  # a damaged historical log never aborts the snapshot
            for row in parsed:
                row["snapshot_id"] = shadow_copy_id
            out.extend(parsed)
        return out
