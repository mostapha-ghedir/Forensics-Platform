"""Structure-aware FAT12/16/32 and exFAT engine (used by the fatvol extractor).

Everything is parsed directly from the boot sector and directory structures,
independently of TSK's listing, so deleted entries survive even when the
listing tool will not show them (chain-cut files, overwritten short names,
exFAT cleared InUse bits).

Layouts implemented (offsets per the published FAT/exFAT specifications):
  FAT BPB: bytes/sector 0x0B, sectors/cluster 0x0D, reserved 0x0E, FATs
  0x10, root entries 0x11, FAT size 0x16 (0x24 on FAT32), root cluster
  0x2C (FAT32 only).
  FAT dir entry (32 bytes): name[11], attr 0x0B, LFN marker 0x0F, write
  time/date 0x16/0x18, first cluster lo 0x1A (hi 0x14 on FAT32), size 0x1C.
  Deleted entries: first byte 0xE5 (an LFN whose 0xE5 lands on the sequence
  byte reads as 0x41 after the classic OR).
  exFAT boot: FAT offset 0x4C, FAT length 0x50, cluster heap 0x54, cluster
  count 0x58, root cluster 0x5C, bytes/sector shift 0x6A, sectors/cluster
  shift 0x6B. Directory entry sets: 0x85 file (primary) + 0xC0 stream
  (first cluster + size) + 0xC1 file names (UTF-16, 15 chars each); InUse
  is the high bit of the type byte — cleared when deleted.

Recovery is honest (ADR-0038 status semantics): a deleted file whose FAT
chain is intact and whose clusters are still free is `complete`; reallocated
clusters make it `partial`; a zeroed chain (chain cut on delete) leaves
`metadata_only`.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from datetime import UTC, datetime

_FAT_DELETED = 0xE5
_LFN_ATTR = 0x0F
_LFN_DELETED = 0xE5  # a deleted LFN sequence byte reads as 0xE5 too
_MAX_CHAIN = 1 << 20  # cluster-chain walk cap (corrupt FAT must not loop forever)
_MAX_ENTRIES = 200_000


def _fat_datetime(date: int, time: int) -> datetime | None:
    """DOS date/time -> UTC datetime; zero or out-of-range stays None."""
    if not date or not time:
        return None
    year = 1980 + ((date >> 9) & 0x7F)
    month = (date >> 5) & 0x0F
    day = date & 0x1F
    hour = (time >> 11) & 0x1F
    minute = (time >> 5) & 0x3F
    second = (time & 0x1F) * 2
    try:
        return datetime(year, month, day, hour, minute, second, tzinfo=UTC)
    except ValueError:
        return None


@dataclass
class FatDirEntry:
    name: str
    is_dir: bool
    is_deleted: bool
    is_lfn_part: bool
    first_cluster: int
    size: int
    mtime: datetime | None
    raw: bytes = b""


@dataclass
class FatVolume:
    """A FAT-family volume read through an image reader function."""

    read: object  # callable(offset, size) -> bytes | None
    offset: int  # volume start in the image
    fat_bits: int  # 12, 16, 32
    bytes_per_sector: int = 512
    sectors_per_cluster: int = 1
    reserved_sectors: int = 1
    num_fats: int = 2
    fat_size_sectors: int = 1
    root_entries: int = 0  # FAT12/16 fixed root dir
    root_cluster: int = 2  # FAT32
    total_clusters: int = 0
    cluster_size: int = 0
    fat_start: int = 0
    data_start: int = 0
    warnings: list[str] = field(default_factory=list)

    @classmethod
    def from_boot(cls, read, offset: int) -> FatVolume | None:
        boot = read(offset, 512)
        if not boot or len(boot) < 512 or boot[510:512] != b"\x55\xAA":
            return None
        bps = struct.unpack_from("<H", boot, 0x0B)[0]
        spc = boot[0x0D]
        reserved = struct.unpack_from("<H", boot, 0x0E)[0]
        nfats = boot[0x10]
        root_entries = struct.unpack_from("<H", boot, 0x11)[0]
        fat16_size = struct.unpack_from("<H", boot, 0x16)[0]
        total16 = struct.unpack_from("<H", boot, 0x13)[0]
        total32 = struct.unpack_from("<I", boot, 0x20)[0]
        root_cluster = struct.unpack_from("<I", boot, 0x2C)[0]
        total = total16 or total32
        if bps not in (512, 1024, 2048, 4096) or spc == 0 or not (1 <= nfats <= 4):
            return None
        fat_size = fat16_size or struct.unpack_from("<I", boot, 0x24)[0]
        is_fat32 = fat16_size == 0
        data_start = offset + (reserved + nfats * fat_size) * bps
        if not is_fat32:
            root_dir_sectors = ((root_entries * 32) + bps - 1) // bps
            data_start += root_dir_sectors * bps
        total_sectors = total - ((data_start - offset) // bps)
        total_clusters = total_sectors // spc
        fat_bits = 32 if is_fat32 else (16 if total_clusters >= 4085 else 12)
        vol = cls(
            read=read,
            offset=offset,
            fat_bits=fat_bits,
            bytes_per_sector=bps,
            sectors_per_cluster=spc,
            reserved_sectors=reserved,
            num_fats=nfats,
            fat_size_sectors=fat_size,
            root_entries=root_entries,
            root_cluster=root_cluster if is_fat32 else 0,
            total_clusters=total_clusters,
            cluster_size=bps * spc,
            fat_start=offset + reserved * bps,
            data_start=data_start,
        )
        if vol.total_clusters <= 0 or vol.total_clusters > 1 << 24:
            vol.warnings.append(f"implausible cluster count {vol.total_clusters}")
        return vol

    # -- FAT table ---------------------------------------------------------

    def fat_entry(self, cluster: int) -> int:
        """The FAT-table value for a cluster (0 = free, 0xFFFFFFFF chain end)."""
        if self.fat_bits == 32:
            off = cluster * 4
        elif self.fat_bits == 16:
            off = cluster * 2
        else:
            off = (cluster * 3) // 2
        if off + 4 > self.fat_size_sectors * self.bytes_per_sector:
            return 0xFFFFFFFF
        data = self.read(self.fat_start, off + 4)
        if not data:
            return 0xFFFFFFFF
        if self.fat_bits == 12:
            raw = int.from_bytes(data[off : off + 2], "little")
            return (raw >> 4) if cluster & 1 else (raw & 0xFFF)
        if self.fat_bits == 16:
            return int.from_bytes(data[off : off + 2], "little")
        return int.from_bytes(data[off : off + 4], "little") & 0x0FFFFFFF

    def chain(self, first: int, *, deleted: bool) -> list[int]:
        """Cluster chain from `first` until end/free/realloc. For deleted
        files the chain often stops at the first zero entry — the recorded
        part is returned (caller marks the status)."""
        chain: list[int] = []
        seen: set[int] = set()
        cur = first
        while 2 <= cur < self.total_clusters + 2 and cur not in seen:
            if len(chain) >= _MAX_CHAIN:
                self.warnings.append("cluster chain capped")
                break
            chain.append(cur)
            seen.add(cur)
            nxt = self.fat_entry(cur)
            if deleted and nxt == 0:
                break  # chain cut on deletion: metadata beyond this point
            end = 0x0FFFFFF8 if self.fat_bits != 12 else 0xFF8
            if nxt == 0 or nxt >= end:
                break
            cur = nxt
        return chain

    def cluster_offset(self, cluster: int) -> int:
        return self.data_start + (cluster - 2) * self.cluster_size

    def read_chain(self, chain: list[int], size: int) -> bytes | None:
        out = bytearray()
        for cluster in chain:
            if len(out) >= max(size, 1):
                break
            data = self.read(self.cluster_offset(cluster), self.cluster_size)
            if data is None:
                return None
            out.extend(data)
        return bytes(out[: size if size else len(out)])

    # -- directory walking -------------------------------------------------

    def root_dir_bytes(self) -> bytes:
        if self.fat_bits == 32:
            chain = self.chain(self.root_cluster, deleted=False)
            return self.read_chain(chain, 0) or b""
        sectors = (self.root_entries * 32 + self.bytes_per_sector - 1) // (
            self.bytes_per_sector
        )
        base = self.offset + (
            self.reserved_sectors + self.num_fats * self.fat_size_sectors
        ) * self.bytes_per_sector
        return self.read(base, sectors * self.bytes_per_sector) or b""

    def dir_bytes(self, first_cluster: int) -> bytes:
        chain = self.chain(first_cluster, deleted=False)
        return self.read_chain(chain, 0) or b""

    def entries(self, data: bytes) -> list[FatDirEntry]:
        """Decode 32-byte entries (SFN + LFN pairing; deleted kept)."""
        out: list[FatDirEntry] = []
        lfn_parts: list[str] = []
        lfn_deleted = False
        for off in range(0, len(data) - 31, 32):
            if len(out) >= _MAX_ENTRIES:
                break
            entry = data[off : off + 32]
            if entry[0] == 0x00:
                break  # end-of-directory
            attr = entry[0x0B]
            if attr == _LFN_ATTR:
                seq = entry[0]
                deleted = seq == _LFN_DELETED
                if deleted:
                    seq |= 0x40  # the 0xE5 replaced the sequence+0x40 flag
                chars = (
                    entry[0x01:0x0B]
                    + entry[0x0E:0x19]
                    + entry[0x1C:0x20]
                )
                lfn_parts.append(chars.decode("utf-16-le", "replace").rstrip("\uffff\x00"))
                lfn_deleted = lfn_deleted or deleted
                continue
            is_deleted = entry[0] == _FAT_DELETED
            name_bytes = entry[0:11]
            if is_deleted:
                name_bytes = b"?" + name_bytes[1:]
            base = name_bytes[0:8].decode("latin-1", "replace").rstrip()
            ext = name_bytes[8:11].decode("latin-1", "replace").rstrip()
            name = f"{base}.{ext}" if ext else base
            if lfn_parts and not is_deleted or (lfn_parts and is_deleted and lfn_deleted):
                name = "".join(reversed(lfn_parts))
            lfn_parts = []
            lfn_deleted = False
            first_lo = struct.unpack_from("<H", entry, 0x1A)[0]
            first_hi = struct.unpack_from("<H", entry, 0x14)[0] if self.fat_bits == 32 else 0
            size = struct.unpack_from("<I", entry, 0x1C)[0]
            mtime = _fat_datetime(
                struct.unpack_from("<H", entry, 0x18)[0],
                struct.unpack_from("<H", entry, 0x16)[0],
            )
            is_dir = bool(attr & 0x10) and name not in (".", "..")
            out.append(
                FatDirEntry(
                    name=name,
                    is_dir=is_dir,
                    is_deleted=is_deleted,
                    is_lfn_part=False,
                    first_cluster=(first_hi << 16) | first_lo,
                    size=size,
                    mtime=mtime,
                    raw=entry,
                )
            )
        return out


@dataclass
class ExFatEntry:
    name: str
    is_dir: bool
    is_deleted: bool
    first_cluster: int
    size: int
    mtime: datetime | None


@dataclass
class ExFatVolume:
    read: object
    offset: int
    bytes_per_sector: int = 512
    sectors_per_cluster: int = 1
    fat_start: int = 0
    fat_size: int = 0
    cluster_heap: int = 0
    cluster_count: int = 0
    root_cluster: int = 0
    warnings: list[str] = field(default_factory=list)

    @classmethod
    def from_boot(cls, read, offset: int) -> ExFatVolume | None:
        boot = read(offset, 512)
        if not boot or len(boot) < 128 or boot[:8] != b"EXFAT   ":
            return None
        if boot[0x1FE:0x200] != b"\x55\xAA":
            return None
        bps_shift = boot[0x6A]
        spc_shift = boot[0x6B]
        if not (9 <= bps_shift <= 12) or spc_shift > 25:
            return None
        fat_offset = struct.unpack_from("<I", boot, 0x4C)[0]
        fat_length = struct.unpack_from("<I", boot, 0x50)[0]
        heap = struct.unpack_from("<I", boot, 0x54)[0]
        count = struct.unpack_from("<I", boot, 0x58)[0]
        root = struct.unpack_from("<I", boot, 0x5C)[0]
        bps = 1 << bps_shift
        vol = cls(
            read=read,
            offset=offset,
            bytes_per_sector=bps,
            sectors_per_cluster=1 << spc_shift,
            fat_start=offset + fat_offset * bps,
            fat_size=fat_length * bps,
            cluster_heap=offset + heap * bps,
            cluster_count=count,
            root_cluster=root,
        )
        if count > 1 << 24 or fat_length == 0:
            vol.warnings.append("implausible exFAT geometry")
        return vol

    def fat_entry(self, cluster: int) -> int:
        off = cluster * 4
        if off + 4 > self.fat_size:
            return 0xFFFFFFFF
        data = self.read(self.fat_start, off + 4)
        if not data:
            return 0xFFFFFFFF
        return int.from_bytes(data[off : off + 4], "little") & 0x0FFFFFFF

    def chain(self, first: int, *, deleted: bool) -> list[int]:
        out: list[int] = []
        seen: set[int] = set()
        cur = first
        while 2 <= cur < self.cluster_count + 2 and cur not in seen:
            if len(out) >= _MAX_CHAIN:
                break
            out.append(cur)
            seen.add(cur)
            nxt = self.fat_entry(cur)
            if (nxt == 0 and deleted) or nxt >= 0xFFFFFFF8:
                break
            if nxt == 0:
                break
            cur = nxt
        return out

    def cluster_offset(self, cluster: int) -> int:
        return self.cluster_heap + (cluster - 2) * self.sectors_per_cluster * (
            self.bytes_per_sector
        )

    def read_chain(self, chain: list[int], size: int) -> bytes | None:
        out = bytearray()
        for cluster in chain:
            if size and len(out) >= size:
                break
            data = self.read(
                self.cluster_offset(cluster),
                self.sectors_per_cluster * self.bytes_per_sector,
            )
            if data is None:
                return None
            out.extend(data)
        if size:
            return bytes(out[:size])
        return bytes(out)

    def dir_entries(self, first_cluster: int) -> list[ExFatEntry]:
        """Decode directory entry sets (0x85 file + 0xC0 stream + 0xC1 names).

        Deleted sets keep the type bytes with the InUse bit cleared
        (0x05/0x40/0x41); a set whose primary entry is missing is skipped
        rather than half-guessed."""
        chain = self.chain(first_cluster, deleted=False)
        data = self.read_chain(chain, 0) or b""
        entries: list[ExFatEntry] = []
        i = 0
        while i + 32 <= len(data) and len(entries) < _MAX_ENTRIES:
            primary = data[i : i + 32]
            ptype = primary[0]
            if ptype == 0x00:
                break
            if (ptype & 0x7F) != 0x05:  # generic primary 'File' is 0x85/0x05
                i += 32
                continue
            in_use = bool(ptype & 0x80)
            secondary_count = primary[1]
            attrs = struct.unpack_from("<H", primary, 0x04)[0]
            create = struct.unpack_from("<I", primary, 0x08)[0]
            modify = struct.unpack_from("<I", primary, 0x0C)[0]
            first_cluster = 0
            size = 0
            name_parts: list[str] = []
            ok = True
            for j in range(secondary_count):
                off = i + 32 * (j + 1)
                if off + 32 > len(data):
                    ok = False
                    break
                sec = data[off : off + 32]
                stype = sec[0] & 0x7F
                if stype == 0x40:  # 0xC0 stream extension (deleted: 0x40)
                    flags = sec[1]
                    size = struct.unpack_from("<Q", sec, 8)[0]
                    first_cluster = struct.unpack_from("<I", sec, 0x14)[0]
                    if not (sec[0] & 0x80) and in_use:
                        ok = False  # torn set (deleted primary, live stream)
                        break
                    _ = flags
                elif stype == 0x41:  # 0xC1 file name (deleted: 0x41)
                    chars = sec[2:32].decode("utf-16-le", "replace")
                    name_parts.append(chars.rstrip("\x00"))
                else:
                    ok = False
                    break
            if not ok or not name_parts:
                i += 32 * (secondary_count + 1)
                continue
            mtime = _exfat_timestamp(modify)
            entries.append(
                ExFatEntry(
                    name="".join(name_parts),
                    is_dir=bool(attrs & 0x10),
                    is_deleted=not in_use,
                    first_cluster=first_cluster,
                    size=size,
                    mtime=mtime,
                )
            )
            _ = create
            i += 32 * (secondary_count + 1)
        return entries

def _exfat_timestamp(raw: int) -> datetime | None:
    """exFAT u32 timestamp = DOS date (high 16) + DOS time (low 16)."""
    if not raw:
        return None
    return _fat_datetime((raw >> 16) & 0xFFFF, raw & 0xFFFF)
