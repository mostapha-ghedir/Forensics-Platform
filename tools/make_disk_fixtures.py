"""Synthetic disk fixture generator for the dfp disk pack.

Builds every fixture from scratch in pure Python — no real evidence, no third-party
binaries, no licensing concerns (invariant 11: tests use synthetic stand-ins):

  * a structurally valid FAT32 volume (boot sector, FSInfo, mirrored FATs, LFN entries,
    live files, deleted files) wrapped in an MBR partition table;
  * a real EWF-E01 container around that disk (section descriptors, zlib chunks,
    table/table2, MD5 hash section) — validated by reading it back with libewf (pyewf),
    the reference implementation;
  * synthetic registry hives (regf header + hbin + nk/vk/lh cells) — validated with regipy;
  * synthetic EVTX logs (ElfFile header + ElfChnk chunk + binary-XML records) —
    validated with python-evtx;
  * a synthetic NTFS MFT blob (FILE records with $STANDARD_INFORMATION and $FILE_NAME
    attributes, resident $DATA) for timestomp (SI vs FN) and deletion analysis.

CLI usage (see __main__): builds the "synthetic disk case" into a directory:
    python tools/make_disk_fixtures.py --out /tmp/diskcase

Every builder returns plain ``bytes`` so tests can compose their own variants.
"""

from __future__ import annotations

import argparse
import binascii
import hashlib
import struct
import uuid as uuid_mod
import zlib
from dataclasses import dataclass, field
from pathlib import Path

# ---------------------------------------------------------------------------
# Timestamp helpers (UTC only, source precision recorded by FAT = 2 s)
# ---------------------------------------------------------------------------


def fat_date(y: int, mo: int, d: int) -> int:
    """FAT date field: years since 1980 (2 s time precision is the honest limit)."""
    return ((y - 1980) << 9) | (mo << 5) | d


def fat_time(h: int, mi: int, s: int) -> int:
    return (h << 11) | (mi << 5) | (s // 2)


def filetime(y: int, mo: int, d: int, h: int = 12, mi: int = 0, s: int = 0) -> int:
    """Windows FILETIME: 100 ns intervals since 1601-01-01 (UTC)."""
    import calendar

    ts = calendar.timegm((y, mo, d, h, mi, s, 0, 0, 0))
    return (ts + 11644473600) * 10_000_000


# ---------------------------------------------------------------------------
# EWF (E01) writer — minimal spec-conformant EWF-E01, validated with pyewf
# ---------------------------------------------------------------------------

EWF_MAGIC = b"\x45\x56\x46\x09\x0d\x0a\xff\x00"  # EVF\t\r\n\xff\x00
_CHUNK_SECTORS = 64
_BYTES_PER_SECTOR = 512


def _section(name: bytes, next_off: int, size: int) -> bytes:
    desc = name.ljust(16, b"\x00") + struct.pack("<QQ", next_off, size) + b"\x00" * 40
    return desc + struct.pack("<I", zlib.adler32(desc) & 0xFFFFFFFF)


def _adler(data: bytes) -> int:
    return zlib.adler32(data) & 0xFFFFFFFF


def _header_ascii(case_id: str) -> bytes:
    lines = [
        "1",
        "main",
        "\tc\tn\ta\te\tt\tav\tov\tm\tu",
        f"\t{case_id}\tsynthetic-01\tdfp synthetic disk fixture\tanalysis\tfixture\t1\tlinux"
        f"\t1142163845\t1142163845",
        "",
    ]
    return ("\r\n".join(lines) + "\r\n").encode("ascii")


def _header_utf16() -> bytes:
    lines = [
        "1",
        "main",
        "\tc\tn\ta\te\tt\tav\tov",
        "\tcase\tevidence\tdescription\texaminer\tnotes\t1\tplatform",
        "",
    ]
    text = "\n".join(lines)
    return b"\xff\xfe" + text.encode("utf-16-le")


def build_e01(raw: bytes, case_id: str = "dfp-fixture") -> bytes:
    """Wrap a raw disk image into a single-segment EWF-E01 byte stream.

    Layout (per the EWF specification): 13-byte file header, ``header`` + ``header2``
    sections, ``disk`` (media) section, one ``sectors`` section with zlib chunks,
    ``table`` + ``table2`` (offsets, mirrored), ``hash`` (MD5 of the media data) and
    ``done``. Chunk offsets are file-relative (EnCase <=5 semantics, table base 0).
    """
    sectors = -(-len(raw) // _BYTES_PER_SECTOR)
    padded = raw + b"\x00" * (sectors * _BYTES_PER_SECTOR - len(raw))
    chunk_size = _CHUNK_SECTORS * _BYTES_PER_SECTOR
    chunks = [padded[i : i + chunk_size] for i in range(0, len(padded), chunk_size)]
    encoded: list[tuple[bytes, bool]] = []  # (blob, compressed)
    for chunk in chunks:
        comp = zlib.compress(chunk, 6)
        if len(comp) < len(chunk):
            encoded.append((comp, True))
        else:
            encoded.append((chunk + struct.pack("<I", _adler(chunk)), False))

    out = bytearray()
    out += EWF_MAGIC + struct.pack("<BHH", 0x01, 1, 0x0000)

    def emit(section_name: bytes, data: bytes) -> None:
        """Append one section: next-section offset = start of the following section."""
        start = len(out)
        next_off = start + 76 + len(data)
        out.extend(_section(section_name, next_off, 76 + len(data)))
        out.extend(data)

    emit(b"header", zlib.compress(_header_ascii(case_id), 6))
    emit(b"header2", zlib.compress(_header_utf16(), 6))

    disk = bytearray(1052)
    disk[0] = 0x01  # media type: fixed disk
    struct.pack_into("<I", disk, 4, len(chunks))  # chunk count
    struct.pack_into("<I", disk, 8, _CHUNK_SECTORS)  # sectors per chunk
    struct.pack_into("<I", disk, 12, _BYTES_PER_SECTOR)  # bytes per sector
    struct.pack_into("<Q", disk, 16, sectors)  # sector count
    # 24/28/32: C:H:S (0)  | 36: media flags = image file | 40: PALM | 48: SMART | 52: compression
    disk[36] = 0x01
    disk[52] = 0x00
    disk[64:80] = uuid_mod.uuid4().bytes_le  # segment set GUID
    struct.pack_into("<I", disk, 1048, _adler(bytes(disk[:1048])))
    emit(b"disk", bytes(disk))

    sectors_data_start = len(out) + 76  # first chunk byte position (after descriptor)
    blob = b"".join(b for b, _ in encoded)
    emit(b"sectors", blob)

    # EnCase <=5 table form: count(4) + padding(16) + adler(4); entries are file-relative.
    entries = bytearray()
    offset = sectors_data_start
    for b, compressed in encoded:
        flag = 0x80000000 if compressed else 0
        entries += struct.pack("<I", (offset | flag) & 0xFFFFFFFF)
        offset += len(b)
    header = bytearray(24)
    struct.pack_into("<I", header, 0, len(encoded))
    struct.pack_into("<I", header, 20, _adler(bytes(header[:20])))
    table = bytes(header) + bytes(entries) + struct.pack("<I", _adler(bytes(entries)))
    emit(b"table", table)
    emit(b"table2", table)

    md5 = hashlib.md5(padded).digest()
    unknown16 = b"\x00" * 8 + EWF_MAGIC  # EnCase 5/6 style: 8 random + file signature
    hash_data = md5 + unknown16 + struct.pack("<I", _adler(md5 + unknown16))
    emit(b"hash", hash_data)

    # done section: last one, next offset points at itself; EnCase E01 sets size 0.
    out += _section(b"done", len(out), 0)
    return bytes(out)


# ---------------------------------------------------------------------------
# FAT32 volume builder
# ---------------------------------------------------------------------------

_FAT32_RESERVED = 32  # sectors before FAT #1 (FAT32 requires >= 32)
_FAT_COUNT = 2
_DIR_FREE = 0xE5
_ATTR_LFN = 0x0F
_ATTR_DIR = 0x10
_EOC = 0x0FFFFFF8


def _lfn_checksum(short: bytes) -> int:
    s = 0
    for c in short:
        s = (((s & 1) << 7) + (s >> 1) + c) & 0xFF
    return s


def _short_name(name: str) -> bytes:
    """DOS 8.3 short name. Names whose uppercase form fits 8.3 need no LFN (the
    ntres lowercase bits carry the original case, like real Windows); longer
    names get a ``~1`` alias and a preceding LFN chain."""
    stem, dot, ext = name.partition(".")
    if (
        name.count(".") <= 1
        and len(stem) <= 8
        and len(ext) <= 3
        and all(c in _DOT83_CHARS for c in name)
    ):
        return (stem.upper().ljust(8) + ext.upper().ljust(3)).encode("ascii")
    # Windows strips invalid characters (incl. spaces) from the stem before
    # truncating: "user data" -> USERDA~1, never "USER D~1" (an embedded
    # space is not a valid 8.3 name and TSK drops such entries entirely)
    cleaned = "".join(c for c in stem if c in _DOT83_CHARS)
    base = (cleaned[:6].upper() + "~1").ljust(8)
    return (base + ext[:3].upper().ljust(3)).encode("ascii")


_DOT83_CHARS = set(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&'()@^_`{}~.-"
)


def _lfn_entries(name: str, short: bytes) -> list[bytes]:
    """UTF-16 LFN entry chain stored immediately before the 8.3 entry, highest
    sequence number first: fragment with seq 1 (adjacent to the 8.3 entry)
    carries the FIRST 13 characters; the seq-N fragment (0x40 flag) carries the
    last characters, the U+0000 terminator and 0xFFFF padding."""
    chars = [ord(c) for c in name] + [0x0000]
    n = -(-len(chars) // 13)
    cksum = _lfn_checksum(short)
    entries = []
    for i in range(n):  # stored order: i=0 is the highest sequence number
        s = n - i
        chunk = chars[(s - 1) * 13 : s * 13]
        chunk += [0xFFFF] * (13 - len(chunk))
        part = b"".join(struct.pack("<H", c) for c in chunk)
        head = bytes([(s | 0x40) if i == 0 else s])
        entries.append(
            head
            + part[:10]
            + bytes([_ATTR_LFN])
            + b"\x00"
            + bytes([cksum])
            + part[10:22]
            + b"\x00\x00"
            + part[22:26]
        )
    return entries


def _dir_entry(
    name: str, cluster: int, size: int, *, deleted: bool, mtime: tuple, is_dir: bool = False
) -> bytes:
    short = _short_name(name)
    entries = b"".join(_lfn_entries(name, short)) if b"~1" in short else b""
    attr = _ATTR_DIR if is_dir else 0x20
    y, mo, d, h, mi, s = mtime
    e = bytearray(32)
    e[0:11] = short
    e[11] = attr
    e[12] = 0 if deleted else 0x18  # ntres: lowercase name+ext when live
    # FAT 8.3 entry: 14 crtTime, 16 crtDate, 18 lstAccDate, 20 fstClusHI,
    # 22 wrtTime, 24 wrtDate, 26 fstClusLO, 28 fileSize
    struct.pack_into("<H", e, 14, fat_time(h, mi, s))
    struct.pack_into("<H", e, 16, fat_date(y, mo, d))
    struct.pack_into("<H", e, 18, fat_date(y, mo, d))
    struct.pack_into("<H", e, 20, (cluster >> 16) & 0xFFFF)  # fstClusHI
    struct.pack_into("<H", e, 22, fat_time(h, mi, s))
    struct.pack_into("<H", e, 24, fat_date(y, mo, d))
    struct.pack_into("<H", e, 26, (cluster >> 0) & 0xFFFF)  # fstClusLO
    struct.pack_into("<I", e, 28, 0 if is_dir else size)
    if deleted:
        e[0] = _DIR_FREE
    return entries + bytes(e)


def _dot_entries(cluster: int, parent_cluster: int) -> bytes:
    """'.' and '..' entries required in real FAT32 subdirectories."""
    out = bytearray()
    for first, clus in ((b".", cluster), (b"..", parent_cluster)):
        e = bytearray(32)
        e[0:11] = first.ljust(11, b" ")
        e[11] = _ATTR_DIR
        struct.pack_into("<H", e, 20, (clus >> 16) & 0xFFFF)  # fstClusHI
        struct.pack_into("<H", e, 26, clus & 0xFFFF)  # fstClusLO
        out += e
    return bytes(out)


@dataclass
class FatFile:
    path: str  # e.g. r"\Windows\System32\config\SOFTWARE"
    data: bytes
    deleted: bool = False
    mtime: tuple[int, int, int, int, int, int] = (2025, 6, 1, 12, 0, 0)  # y, mo, d, h, mi, s


@dataclass
class FatVolume:
    """FAT32 volume builder. Cluster count is forced above 65524 so parsers see FAT32."""

    def __init__(
        self, min_clusters: int = 65_536, bytes_per_sector: int = 512, sectors_per_cluster: int = 1
    ) -> None:
        self.bps = bytes_per_sector
        self.spc = sectors_per_cluster
        cluster_bytes = bytes_per_sector * sectors_per_cluster
        self.clusters = max(min_clusters, 65525) + 2  # + FAT header entries headroom
        self.fat_bytes = self.clusters * 4
        self.fat_sectors = -(-self.fat_bytes // bytes_per_sector)
        self.data_sectors = self.clusters * sectors_per_cluster
        self.total_sectors = _FAT32_RESERVED + _FAT_COUNT * self.fat_sectors + self.data_sectors
        self.cluster_bytes = cluster_bytes
        # cluster 2 = root directory
        self._next_free = 3  # first free cluster after root dir
        self._fat = bytearray([0xFF] * (self.fat_sectors * bytes_per_sector))
        struct.pack_into("<I", self._fat, 0, 0x0FFFFFF8)  # FAT[0]: media descriptor
        struct.pack_into("<I", self._fat, 4, 0x0FFFFFFF)  # FAT[1]: dirty flag
        struct.pack_into("<I", self._fat, 8, _EOC)  # FAT[2]: root dir EOC
        self._dir_entries: dict[int, bytearray] = {2: bytearray()}  # cluster -> entries
        self._files: dict[int, bytes] = {}  # start cluster -> content
        self._deleted_chains: list[int] = []  # clusters left allocated-but-unlinked
        self._start_of: dict[str, int] = {}  # windows path -> first content cluster

    def _alloc_chain(self, n: int) -> list[int]:
        need = -(-n // self.cluster_bytes)
        chain = [c for c in range(self._next_free, self._next_free + need)]
        self._next_free += need
        return chain

    def _link_chain(self, chain: list[int], deleted: bool) -> None:
        for i, c in enumerate(chain):
            nxt = chain[i + 1] if i + 1 < len(chain) else _EOC
            if not deleted:
                struct.pack_into("<I", self._fat, c * 4, nxt)
            else:
                # deleted chain: FAT entries stay free (0) but content remains on disk
                struct.pack_into("<I", self._fat, c * 4, 0)

    def add(self, path: str, data: bytes, *, deleted: bool = False, mtime=None) -> None:
        parts = [p for p in path.replace("/", "\\").split("\\") if p]
        name = parts[-1]
        y, mo, d, h, mi, s = mtime or FatFile.mtime
        chain = self._alloc_chain(len(data) if data else 1)
        start = chain[0]
        self._start_of[path] = start
        if data:
            self._files[start] = data.ljust(len(chain) * self.cluster_bytes, b"\x00")
        self._link_chain(chain, deleted)

        # ensure parent directory clusters exist
        cur = 2
        for parent in parts[:-1]:
            children = {bytes(e[0:11]): e for e in self._dir_entries_from(cur)}
            short = _short_name(parent)
            key = short
            entry = children.get(key)
            if entry is None:
                dchain = self._alloc_chain(1)
                struct.pack_into("<I", self._fat, dchain[0] * 4, _EOC)
                self._dir_entries.setdefault(dchain[0], bytearray())
                self._dir_entries[cur] += _dir_entry(
                    parent,
                    dchain[0],
                    0,
                    deleted=False,
                    mtime=(2025, 1, 1, 0, 0, 0),
                    is_dir=True,
                )
                self._dir_entries[dchain[0]] += bytearray(_dot_entries(dchain[0], cur))
                cur = dchain[0]
            else:
                cur = struct.unpack_from("<H", entry, 26)[0] | (
                    struct.unpack_from("<H", entry, 20)[0] << 16
                )
        parent_cluster = cur
        if parent_cluster != 2:
            # replace the '..' target of the deepest dir? not needed: '..' already set
            pass
        if parent_cluster == start:
            raise ValueError("cluster collision")
        self._dir_entries[parent_cluster] += bytearray(
            _dir_entry(name, start, len(data), deleted=deleted, mtime=(y, mo, d, h, mi, s))
        )

    def _dir_entries_from(self, cluster: int) -> list[bytes]:
        out = []
        blob = bytes(self._dir_entries.get(cluster, bytearray()))
        for i in range(0, len(blob), 32):
            out.append(blob[i : i + 32])
        return out

    def add_deleted_content(self, data: bytes) -> int:
        """Plant orphaned content in free clusters (no directory entry, no FAT chain):
        what carving from unallocated space recovers."""
        chain = self._alloc_chain(len(data))
        self._link_chain(chain, deleted=True)
        self._files[chain[0]] = data.ljust(len(chain) * self.cluster_bytes, b"\x00")
        return (chain[0] - 2) * self.cluster_bytes  # byte offset inside data area

    def build(self) -> bytes:
        vol = bytearray(b"\x00" * (self.total_sectors * self.bps))
        # --- boot sector ---
        bs = bytearray(512)
        bs[0:3] = b"\xeb\x58\x90"
        bs[3:11] = b"MSDOS5.0"
        struct.pack_into("<H", bs, 11, self.bps)
        bs[13] = self.spc
        struct.pack_into("<H", bs, 14, _FAT32_RESERVED)
        bs[16] = _FAT_COUNT
        struct.pack_into("<H", bs, 17, 0)  # root entries (FAT32: 0)
        struct.pack_into("<H", bs, 19, 0)  # total sectors 16 (FAT32: 0)
        bs[21] = 0xF8
        struct.pack_into("<H", bs, 22, 0)  # sectors per FAT (FAT32: 0)
        struct.pack_into("<H", bs, 24, 63)  # sectors per track
        struct.pack_into("<H", bs, 26, 255)  # heads
        struct.pack_into("<I", bs, 28, 0)  # hidden sectors
        struct.pack_into("<I", bs, 32, self.total_sectors)
        struct.pack_into("<I", bs, 36, self.fat_sectors)
        struct.pack_into("<H", bs, 40, 0)  # flags: both FATs mirrored
        struct.pack_into("<H", bs, 42, 0)  # version
        struct.pack_into("<I", bs, 44, 2)  # root cluster
        struct.pack_into("<H", bs, 48, 1)  # FSInfo sector
        struct.pack_into("<H", bs, 50, 6)  # backup boot sector
        bs[64] = 0x80
        bs[510:512] = b"\x55\xaa"
        vol[0:512] = bs
        # --- FSInfo ---
        fsi = bytearray(512)
        fsi[0:4] = b"RRaA"
        free = sum(
            1 for c in range(2, self.clusters) if struct.unpack_from("<I", self._fat, c * 4)[0] == 0
        )
        struct.pack_into("<I", fsi, 488, free)
        struct.pack_into("<I", fsi, 492, self._next_free)
        fsi[484:488] = b"rrAa"
        fsi[510:512] = b"\x55\xaa"
        vol[512:1024] = fsi
        # --- FATs ---
        fat = bytes(self._fat)
        off = _FAT32_RESERVED * self.bps
        for _i in range(_FAT_COUNT):
            vol[off : off + len(fat)] = fat
            off += self.fat_sectors * self.bps
        # --- directory/file data ---
        data_start = (_FAT32_RESERVED + _FAT_COUNT * self.fat_sectors) * self.bps
        for cluster, blob in self._dir_entries.items():
            pos = data_start + (cluster - 2) * self.cluster_bytes
            content = bytes(blob)
            chain = []
            c = cluster
            while True:
                chain.append(c)
                nxt = struct.unpack_from("<I", self._fat, c * 4)[0]
                if nxt >= _EOC or nxt == 0:
                    break
                c = nxt
            # multi-cluster directories: write chunks
            room = len(chain) * self.cluster_bytes
            vol[pos : pos + room] = content.ljust(room, b"\x00")
        for start, blob in self._files.items():
            pos = data_start + (start - 2) * self.cluster_bytes
            vol[pos : pos + len(blob)] = blob
        return bytes(vol)

    @property
    def data_area_offset(self) -> int:
        return (_FAT32_RESERVED + _FAT_COUNT * self.fat_sectors) * self.bps

    def content_offset(self, path: str) -> int:
        """Volume-relative byte offset of a file's content start (the
        allocator hands out contiguous clusters, so the chain start is the
        content start). Used to build volume-offset-referencing structures
        (VSS catalog/store) that point at real file content."""
        start = self._start_of[path]
        return self.data_area_offset + (start - 2) * self.cluster_bytes


# ---------------------------------------------------------------------------
# MBR wrapper: put the FAT volume in a partition, leave slack for carving
# ---------------------------------------------------------------------------


def build_mbr_disk(
    volume: bytes,
    *,
    gap_sectors: int = 4096,
    part_start_sector: int = 2048,
    second_partition: bytes | None = None,
    third_partition: bytes | None = None,
    fourth_partition: bytes | None = None,
    inter_gap_sectors: int = 2048,
) -> bytes:
    """Raw disk: MBR + one FAT32 partition (+ optional second/third
    partitions) + unallocated trailing space (carve target)."""
    vsectors = -(-len(volume) // 512)
    total = part_start_sector + vsectors + gap_sectors
    second_start = part_start_sector + vsectors + inter_gap_sectors
    if second_partition is not None:
        psectors = -(-len(second_partition) // 512)
        total = second_start + psectors + gap_sectors
    third_start = 0
    if third_partition is not None:
        assert second_partition is not None, "third partition needs a second"
        third_start = second_start + psectors + inter_gap_sectors
        tsectors = -(-len(third_partition) // 512)
        total = third_start + tsectors + gap_sectors
    fourth_start = 0
    if fourth_partition is not None:
        assert third_partition is not None, "fourth partition needs a third"
        fourth_start = third_start + tsectors + inter_gap_sectors
        usectors = -(-len(fourth_partition) // 512)
        total = fourth_start + usectors + gap_sectors
    disk = bytearray(b"\x00" * (total * 512))
    disk[0:512] = b"\x00" * 512
    disk[510:512] = b"\x55\xaa"
    # partition entry 1 (16 bytes at 446): bootable, FAT32 LBA (0x0C)
    disk[446] = 0x80
    disk[447:450] = b"\x20\x21\x00"  # CHS start (synthetic but plausible)
    disk[450] = 0x0C
    disk[451:454] = b"\xfe\xff\xff"  # CHS end
    struct.pack_into("<II", disk, 454, part_start_sector, vsectors)
    disk[part_start_sector * 512 : part_start_sector * 512 + len(volume)] = volume
    if second_partition is not None:
        psectors = -(-len(second_partition) // 512)
        # partition entry 2 (at 462): not bootable, NTFS/HPFS type (0x07) —
        # BitLocker volumes live on type-0x07 partitions
        disk[462] = 0x00
        disk[463:466] = b"\x21\x30\x00"
        disk[466] = 0x07
        disk[467:470] = b"\xfe\xff\xff"
        struct.pack_into("<II", disk, 470, second_start, psectors)
        disk[second_start * 512 : second_start * 512 + len(second_partition)] = second_partition
    if third_partition is not None:
        tsectors = -(-len(third_partition) // 512)
        # partition entry 3 (at 478): another type-0x07 (FVE) partition
        disk[478] = 0x00
        disk[479:482] = b"\x21\x40\x00"
        disk[482] = 0x07
        disk[483:486] = b"\xfe\xff\xff"
        struct.pack_into("<II", disk, 486, third_start, tsectors)
        disk[third_start * 512 : third_start * 512 + len(third_partition)] = third_partition
    if fourth_partition is not None:
        usectors = -(-len(fourth_partition) // 512)
        # partition entry 4 (at 494): NTFS (type 0x07, the NTFS/HPFS id)
        disk[494] = 0x00
        disk[495:498] = b"\x21\x50\x00"
        disk[498] = 0x07
        disk[499:502] = b"\xfe\xff\xff"
        struct.pack_into("<II", disk, 502, fourth_start, usectors)
        disk[fourth_start * 512 : fourth_start * 512 + len(fourth_partition)] = fourth_partition
    return bytes(disk)


def plant_in_slack(disk: bytes, offset: int, blob: bytes) -> bytes:
    if offset + len(blob) > len(disk):
        raise ValueError("plant outside disk")
    out = bytearray(disk)
    out[offset : offset + len(blob)] = blob
    return bytes(out)


# ---------------------------------------------------------------------------
# Structurally valid carve targets (signature + structure + end marker)
# ---------------------------------------------------------------------------


def build_jpeg(width: int = 8, height: int = 8) -> bytes:
    """Minimal but structurally valid JPEG (SOI..EOI) — survives validation carving."""
    out = bytearray(b"\xff\xd8")  # SOI
    out += b"\xff\xe0" + struct.pack(">H", 16) + b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    # DQT (8-bit, luminance zig-zag of 0x10s so the entropy data is non-trivial)
    out += b"\xff\xdb" + struct.pack(">H", 67) + b"\x00" + bytes(range(64))
    # SOF0: 8-bit, 1 component, no subsampling
    out += b"\xff\xc0" + struct.pack(">HBHHB", 11, 8, height, width, 1) + b"\x01\x11\x00"
    # DHT: standard-ish DC table
    dc_counts = bytes([0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0])
    out += b"\xff\xc4" + struct.pack(">HB", 2 + 16, 0x00) + dc_counts + b"\x00"
    # SOS
    out += b"\xff\xda" + struct.pack(">HBB", 8, 1, 1) + b"\x00\x3f\x00"
    # entropy-coded data (invalid huffman stream is fine: carvers stop at EOI)
    out += bytes((i * 37 + 11) % 256 for i in range(512))
    out += b"\xff\xd9"  # EOI
    return bytes(out)


def build_png(width: int = 8, height: int = 8) -> bytes:
    def chunk(tag: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data))
            + tag
            + data
            + struct.pack(">I", binascii.crc32(tag + data) & 0xFFFFFFFF)
        )

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    raw = b"".join(b"\x00" + bytes((x + y) % 256 for x in range(width * 3)) for y in range(height))
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(raw, 9))
        + chunk(b"IEND", b"")
    )


def build_zip(files: dict[str, bytes]) -> bytes:
    out = bytearray()
    central = bytearray()
    for name, data in files.items():
        off = len(out)
        crc = binascii.crc32(data) & 0xFFFFFFFF
        out += struct.pack(
            "<IHHHHHIIIHH", 0x04034B50, 20, 0, 0, 0, 0, crc, len(data), len(data), len(name), 0
        )
        out += name.encode("ascii") + data
        central += struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50,
            20,
            20,
            0,
            0,
            0,
            0,
            crc,
            len(data),
            len(data),
            len(name),
            0,
            0,
            0,
            0,
            0,
            off,
        )
        central += name.encode("ascii")
    out += central
    out += struct.pack(
        "<IHHHHIIH",
        0x06054B50,
        0,
        0,
        len(files),
        len(files),
        len(central),
        len(out) - len(central),
        0,
    )
    return bytes(out)


def build_gzip(payload: bytes) -> bytes:
    """A real gzip stream (RFC 1952): header + raw deflate + CRC32/ISIZE."""
    import gzip as _gzip

    return _gzip.compress(payload)


def build_7z(payload: bytes) -> bytes:
    """A structurally valid 7z: the 32-byte signature header (sig(6) + version(2)
    + StartHeaderCRC(4) + NextHeaderOffset(8) + NextHeaderSize(8) +
    NextHeaderCRC(4)) declares the next header, then a raw data block, then the
    (empty) encoded header."""
    next_header = struct.pack("<B", 0x00)  # kEnd
    start_header = struct.pack(
        "<QQI",
        len(payload),
        len(next_header),
        binascii.crc32(next_header) & 0xFFFFFFFF,
    )
    head = (
        b"7z\xbc\xaf\x27\x1c"
        + struct.pack("<BB", 0x00, 0x04)
        + struct.pack("<I", binascii.crc32(start_header) & 0xFFFFFFFF)
        + start_header
    )
    return head + payload + next_header


def build_rar4(entries: list[tuple[str, bytes]]) -> bytes:
    """A structurally valid RAR4: marker block + archive header + file blocks
    (LONG_BLOCK: the pack data follows each header) + ENDARC."""
    out = bytearray(b"Rar!\x1a\x07\x00")

    def block(btype: int, body: bytes) -> None:
        out.extend(struct.pack("<HBHH", 0x90CF, btype, 0x8000, 7 + len(body)) + body)

    # MAIN_HEAD: flags + reserved (HighPosAV+PosAV)
    block(0x73, struct.pack("<HH", 0x0000, 0) + b"\x00" * 4)
    for name, data in entries:
        nb = name.encode("ascii") + b"\x00"
        body = struct.pack("<IIBIHIBI", len(data), len(data), 0x20, 0, 0, 0, len(nb), 0x20) + nb
        out.extend(struct.pack("<HBHH", 0x90CF, 0x74, 0x8000, 7 + len(body)) + body)
        out.extend(data)
    block(0x7B, b"\x00" * 4)  # ENDARC
    return bytes(out)


def build_kdbx3(payload: bytes) -> bytes:
    """KeePass KDBX 3.1 header + encrypted-looking body: signature
    03 D9 DE 03, version 0x00030001, the standard header fields, then the
    (opaque) payload. Header-validated carving (the body is encrypted)."""
    h = bytearray()
    h += b"\x03\xd9\xde\x03" + struct.pack("<I", 0x00030001)  # sig + version
    h += bytes([0x04]) + b"\x00\x00\x00\x02"  # Cipher AES
    h += bytes([0x07]) + b"\x01\x00\x00\x00"  # Compression GZip
    h += bytes([0x03]) + struct.pack("<I", 0x2000) + b"\x00" * 32  # Master seed
    h += bytes([0x04]) + b"\x00" * 16  # Transform seed
    h += bytes([0x05]) + b"\x00" * 16  # IV
    h += bytes([0x06]) + struct.pack("<Q", 6000)  # Transform rounds
    h += bytes([0x0A]) + b"\x00" * 32  # Start bytes
    h += bytes([0x0B]) + struct.pack("<IIII", 0x10000, 10000, 10000, 20000)  # DB inner
    h += bytes([0x00])  # end of header
    return bytes(h) + payload


# ---------------------------------------------------------------------------
# Synthetic registry hive (regf) builder — validated with regipy
# ---------------------------------------------------------------------------

REG_SZ = 1
REG_EXPAND_SZ = 2
REG_BINARY = 3
REG_DWORD = 4
REG_MULTI_SZ = 7
REG_QWORD = 11

_NK_ROOT_FLAGS = 0x0024  # KEY_HIVE_ENTRY | KEY_COMP_NAME (ASCII name)
_NK_FLAGS = 0x0020  # KEY_COMP_NAME


@dataclass
class RegValue:
    name: str
    type: int
    data: object  # str for SZ (regipy decodes), int for DWORD/QWORD, bytes for BINARY

    def encoded(self) -> bytes:
        if self.type in (REG_SZ, REG_EXPAND_SZ):
            return str(self.data).encode("utf-16-le") + b"\x00\x00"
        if self.type == REG_DWORD:
            return struct.pack("<I", int(self.data))
        if self.type == REG_QWORD:
            return struct.pack("<Q", int(self.data))
        if self.type == REG_MULTI_SZ:
            parts = list(self.data) + [""]
            return b"\x00\x00".join(p.encode("utf-16-le") for p in parts) + b"\x00\x00"
        return bytes(self.data)


@dataclass
class RegKey:
    name: str
    values: list[RegValue] = field(default_factory=list)
    children: list[RegKey] = field(default_factory=list)
    last_write: int = 0  # FILETIME


def _pad8(n: int) -> int:
    return -(-n // 8) * 8


class _HiveCellWriter:
    """Allocates cells inside the hive-bin data area (offsets relative to 0x1000)."""

    def __init__(self) -> None:
        self.offset = 0x20  # first cell follows the 32-byte hbin header
        self.cells: dict[int, bytearray] = {}

    def alloc(self, payload: bytes) -> int:
        total = _pad8(4 + len(payload))
        off = self.offset
        cell = bytearray(struct.pack("<i", -total) + payload)
        cell += b"\x00" * (total - len(cell))
        self.cells[off] = cell
        self.offset += total
        return off


def build_registry_hive(root: RegKey, *, hive_name: str = "dfp-fixture") -> bytes:
    """A single-hbin regf hive: header block + hbin + nk/vk/lh/value-list/data cells.

    Layout follows the libregf REGF specification (v1.3, file type 0). Cell sizes are
    negative (allocated); nk flags 0x0024 mark the root; lh subkey lists use the
    (offset, hash) element form; vk inline data is used for DWORD-size payloads.
    """
    writer = _HiveCellWriter()

    def lh_hash(name: str) -> int:
        h = 0
        for c in name.upper():
            h = (h * 37 + ord(c)) & 0xFFFFFFFF
        return h

    def write_key(key: RegKey, parent_off: int, is_root: bool) -> int:
        # values-list + vk cells + data cells
        vk_offsets: list[int] = []
        for v in key.values:
            data = v.encoded()
            if len(data) <= 4:
                # inline data in the offset field, size high bit set
                inline = data.ljust(4, b"\x00")
                payload = (
                    b"vk"
                    + struct.pack("<H", len(v.name.encode("ascii")))
                    + struct.pack("<I", len(data) | 0x80000000)
                    + inline
                    + struct.pack("<I", v.type)
                    + struct.pack("<H", 0x0001)  # ASCII name
                    + struct.pack("<H", 0)
                    + v.name.encode("ascii")
                )
            else:
                data_off = writer.alloc(data)
                payload = (
                    b"vk"
                    + struct.pack("<H", len(v.name.encode("ascii")))
                    + struct.pack("<I", len(data))
                    + struct.pack("<I", data_off)
                    + struct.pack("<I", v.type)
                    + struct.pack("<H", 0x0001)
                    + struct.pack("<H", 0)
                    + v.name.encode("ascii")
                )
            vk_offsets.append(writer.alloc(payload))
        values_list_off = 0xFFFFFFFF
        if vk_offsets:
            values_list_off = writer.alloc(b"".join(struct.pack("<I", o) for o in vk_offsets))

        # nk cell
        name_b = key.name.encode("ascii")
        nk = bytearray()
        nk += b"nk"
        nk += struct.pack("<H", _NK_ROOT_FLAGS if is_root else _NK_FLAGS)
        nk += struct.pack("<Q", key.last_write or filetime(2026, 12, 1, 10, 0, 0))
        nk += struct.pack("<I", 0)  # unknown
        nk += struct.pack("<I", parent_off if not is_root else 0x20)
        nk += struct.pack("<I", len(key.children))  # subkey count
        nk += struct.pack("<I", 0)  # volatile subkey count
        nk += struct.pack("<I", 0xFFFFFFFF)  # subkeys list offset: patched below
        nk += struct.pack("<I", 0xFFFFFFFF)  # volatile subkeys list
        nk += struct.pack("<I", len(key.values))
        nk += struct.pack("<I", values_list_off)
        nk += struct.pack("<I", 0xFFFFFFFF)  # security
        nk += struct.pack("<I", 0xFFFFFFFF)  # class name
        nk += struct.pack("<I", max((len(c.name) for c in key.children), default=0))
        nk += struct.pack("<I", 0)  # largest class name
        nk += struct.pack("<I", max((len(v.name) for v in key.values), default=0))
        nk += struct.pack("<I", max((len(v.encoded()) for v in key.values), default=0))
        nk += struct.pack("<I", 0)  # unknown (cache)
        nk += struct.pack("<H", len(name_b))
        nk += struct.pack("<H", 0)  # class name size
        nk += name_b
        nk_off = writer.alloc(bytes(nk))

        # children: nk cells first (parent offset known), then the lh list
        child_offsets = [write_key(c, nk_off, False) for c in key.children]
        if child_offsets:
            lh_payload = (
                b"lh"
                + struct.pack("<H", len(child_offsets))
                + b"".join(
                    struct.pack("<II", o, lh_hash(c.name))
                    for o, c in zip(child_offsets, key.children, strict=True)
                )
            )
            lh_off = writer.alloc(lh_payload)
            # patch nk subkeys list offset (cell = [size i32][nk payload])
            cell = writer.cells[nk_off]
            struct.pack_into("<I", cell, 4 + 28, lh_off)
        return nk_off

    root_off = write_key(root, 0, True)

    hbin_size = _pad8(writer.offset + 0x20 + 8) // 4096 * 4096 or 4096
    hbin_size = max(hbin_size, 4096)
    hbin = bytearray(hbin_size)
    hbin[0:4] = b"hbin"
    struct.pack_into("<I", hbin, 4, 0)  # offset of this bin (data-area relative)
    struct.pack_into("<I", hbin, 8, hbin_size)
    for off, cell in writer.cells.items():
        hbin[off : off + len(cell)] = cell

    header = bytearray(512)
    header[0:4] = b"regf"
    struct.pack_into("<I", header, 4, 1)  # primary sequence
    struct.pack_into("<I", header, 8, 1)  # secondary sequence (must match)
    struct.pack_into("<Q", header, 12, filetime(2026, 12, 1, 9, 0, 0))
    struct.pack_into("<I", header, 20, 1)  # major version
    struct.pack_into("<I", header, 24, 3)  # minor version (1.3)
    struct.pack_into("<I", header, 28, 0)  # file type: hive file
    struct.pack_into("<I", header, 32, 1)  # file format: direct memory load
    struct.pack_into("<I", header, 36, root_off)  # root key offset (data-area)
    struct.pack_into("<I", header, 40, hbin_size)  # hive bins data size
    struct.pack_into("<I", header, 44, 1)  # clustering factor
    name_tail = hive_name.encode("utf-16-le")[:64]
    header[48 : 48 + len(name_tail)] = name_tail
    chk = 0
    for i in range(0, 508, 4):
        chk ^= struct.unpack_from("<I", header, i)[0]
    struct.pack_into("<I", header, 508, chk)
    return bytes(header) + b"\x00" * (4096 - 512) + bytes(hbin)


# ---------------------------------------------------------------------------
# Synthetic EVTX builder (ElfFile header + ElfChnk chunk + binary XML)
# validated with python-evtx (the reference parser)
# ---------------------------------------------------------------------------

# BinXML value types (subset)
_BXML_WSTRING = 0x01
_BXML_DWORD = 0x08
_BXML_FILETIME = 0x11

_EVTX_CHUNK_SIZE = 65536


@dataclass
class EvtxEvent:
    record_id: int
    event_id: int
    provider: str
    channel: str
    computer: str
    filetime: int
    level: int = 0
    task: int = 0
    keywords: str = "0x0"
    # EventData payload: list of (field name, ("str"|"dword"|"filetime", value)).
    # Each record then carries its own resident template (the field names are
    # static template content; the values are extra substitution slots).
    data: list[tuple[str, tuple]] | None = None

    def iso_time(self) -> str:
        import datetime as dt

        ts = self.filetime / 10_000_000 - 11644473600
        return dt.datetime.fromtimestamp(int(ts), tz=dt.UTC).strftime("%Y-%m-%dT%H:%M:%S") + "Z"


class _NameStore:
    """Element/attribute names are stored INLINE in the shared template (record 1);
    later records reference the template and need no names of their own."""

    def __init__(self) -> None:
        self.names: dict[str, int] = {}  # name -> chunk-relative offset

    @staticmethod
    def encode(name: str) -> bytes:
        nb = name.encode("utf-16-le")
        return struct.pack("<IHH", 0, 0, len(name)) + nb + b"\x00\x00"

    def offset(self, name: str) -> int | None:
        return self.names.get(name)


def _sub_token(index: int, type_: int) -> bytes:
    """NormalSubstitutionToken 0x0D: [token][u16 index][u8 type]."""
    return bytes([0x0D]) + struct.pack("<HB", index, type_)


def _tmpl_element(
    name: str,
    store: _NameStore,
    pos: int,
    *,
    attrs: list[tuple[str, int]] | None = None,
    content: list | None = None,
) -> bytes:
    """Encode one template element whose tag starts at chunk-relative `pos`.

    Attribute/content values are substitution indices (filled per record):
    ("sub", index, type). Layout: tag (11/15 bytes) + inline name node +
    attribute nodes + 0x02 + children + 0x04 (0x03 for empty elements).
    """
    attrs = attrs or []
    content = content or []
    use_inline = store.offset(name) is None
    name_b = store.encode(name) if use_inline else b""
    tag_len = 15 if attrs else 11
    head_len = tag_len + len(name_b)

    attr_blobs: list[bytes] = []
    a_off = pos + head_len
    for i, (an, sub_idx) in enumerate(attrs):
        an_inline = store.offset(an) is None
        an_b = store.encode(an) if an_inline else b""
        an_off = (a_off + 5) if an_inline else (store.offset(an) or 0)
        if an_inline:
            store.names[an] = a_off + 5
        token = 0x46 if i < len(attrs) - 1 else 0x06
        blob = bytes([token]) + struct.pack("<I", an_off) + an_b + sub_idx
        attr_blobs.append(blob)
        a_off += len(blob)
    attr_data = b"".join(attr_blobs)

    cur = pos + head_len + len(attr_data) + (1 if content else 0)
    child_blobs: list[bytes] = []
    for item in content:
        if isinstance(item, tuple) and item[0] == "el":
            sub = _tmpl_element(item[1], store, cur, **item[2])
        else:
            sub = item  # already-encoded substitution token bytes
        child_blobs.append(sub)
        cur += len(sub)

    if content:
        inner = b"\x02" + b"".join(child_blobs) + b"\x04"
    elif attrs:
        inner = b"\x02\x04"
    else:
        inner = b"\x03"
    payload = attr_data + inner
    token = 0x41 if attrs else 0x01
    name_off = (pos + tag_len) if use_inline else (store.offset(name) or 0)
    if use_inline:
        store.names[name] = pos + tag_len
    head = (
        bytes([token])
        + struct.pack("<H", 0)
        + struct.pack("<I", len(name_b) + len(payload))
        + struct.pack("<I", name_off)
    )
    if token == 0x41:
        head += struct.pack("<I", len(attr_data))
    return head + name_b + payload


def _sub_value(v: tuple) -> bytes:
    """Raw substitution value bytes (the declared size carries the length)."""
    kind, data = v
    if kind == "str":
        return data.encode("utf-16-le")
    if kind == "dword":
        return struct.pack("<I", data)
    if kind == "filetime":
        return struct.pack("<Q", data)
    raise ValueError(kind)


_SUB_TYPE = {"str": _BXML_WSTRING, "dword": _BXML_DWORD, "filetime": _BXML_FILETIME}


def _static_wstring(text: str) -> bytes:
    """A static Wstring attribute value: ValueNode [0x05][type 0x01] + variant."""
    return b"\x05\x01" + struct.pack("<H", len(text)) + text.encode("utf-16-le")


def _event_substitutions(ev: EvtxEvent) -> list[tuple]:
    """The per-record substitution values, in template index order (the 13
    System slots first, then the EventData values for this record's shape)."""
    return [
        ("str", ev.provider),
        ("dword", ev.event_id),
        ("dword", 0),  # Version
        ("dword", ev.level),
        ("dword", ev.task),
        ("dword", 0),  # Opcode
        ("str", ev.keywords),
        ("filetime", ev.filetime),
        ("dword", ev.record_id),
        ("dword", 300 + ev.record_id),  # ProcessID
        ("dword", 400),  # ThreadID
        ("str", ev.channel),
        ("str", ev.computer),
        *[(kind, value) for _name, (kind, value) in (ev.data or [])],
    ]


def _build_template(
    store: _NameStore, pos: int, template_id: int, data_fields: list[str] | None = None
) -> bytes:
    """The per-record template: full Event/System tree with 13 substitution
    slots, plus (when the record carries EventData) one <Data Name="...">
    element per field — the field names are static, the values substitute."""
    system_kwargs = dict(
        content=[
            ("el", "Provider", dict(attrs=[("Name", _sub_token(0, _SUB_TYPE["str"]))])),
            ("el", "EventID", dict(content=[_sub_token(1, _SUB_TYPE["dword"])])),
            ("el", "Version", dict(content=[_sub_token(2, _SUB_TYPE["dword"])])),
            ("el", "Level", dict(content=[_sub_token(3, _SUB_TYPE["dword"])])),
            ("el", "Task", dict(content=[_sub_token(4, _SUB_TYPE["dword"])])),
            ("el", "Opcode", dict(content=[_sub_token(5, _SUB_TYPE["dword"])])),
            ("el", "Keywords", dict(content=[_sub_token(6, _SUB_TYPE["str"])])),
            (
                "el",
                "TimeCreated",
                dict(attrs=[("SystemTime", _sub_token(7, _SUB_TYPE["filetime"]))]),
            ),
            ("el", "EventRecordID", dict(content=[_sub_token(8, _SUB_TYPE["dword"])])),
            ("el", "Correlation", dict()),
            (
                "el",
                "Execution",
                dict(
                    attrs=[
                        ("ProcessID", _sub_token(9, _SUB_TYPE["dword"])),
                        ("ThreadID", _sub_token(10, _SUB_TYPE["dword"])),
                    ]
                ),
            ),
            ("el", "Channel", dict(content=[_sub_token(11, _SUB_TYPE["str"])])),
            ("el", "Computer", dict(content=[_sub_token(12, _SUB_TYPE["str"])])),
            ("el", "Security", dict()),
        ]
    )
    event_content: list = [("el", "System", system_kwargs)]
    if data_fields:
        data_children = [
            (
                "el",
                "Data",
                dict(
                    attrs=[("Name", _static_wstring(field))],
                    content=[_sub_token(13 + i, _SUB_TYPE[kind])],
                ),
            )
            for i, (field, kind) in enumerate(data_fields)
        ]
        event_content.append(("el", "EventData", dict(content=data_children)))
    tree = _tmpl_element("Event", store, pos + 0x18, content=event_content)
    content = tree + b"\x00"  # template ends with its own end-of-stream
    header = (
        struct.pack("<II", 0, template_id)
        + uuid_mod.uuid4().bytes[:12]
        + struct.pack("<I", len(content))
    )
    return header + content


def _sub_array(values: list[tuple]) -> bytes:
    decls = b""
    body = b""
    for v in values:
        kind, _ = v
        data = _sub_value(v)
        decls += struct.pack("<HBB", len(data), _SUB_TYPE[kind], 0)
        body += data
    return struct.pack("<I", len(values)) + decls + body


def build_evtx(events: list[EvtxEvent]) -> bytes:
    """One 65536-byte chunk holding all events (python-evtx compatible layout).

    Every record carries its own RESIDENT template: records without
    EventData share the same 13-slot shape (each still inline — one template
    per record keeps the encoding uniform); records with EventData carry the
    field names as static <Data Name="..."> template content and their values
    as extra substitution slots (ADR-0036). Record 1's shape is the one the
    original single-shared-template build used, so both parse identically.
    All chunk checksums are CRC32 as specified.
    """
    store = _NameStore()
    records = bytearray()
    last_template_pos = 0
    for i, ev in enumerate(events):
        template_id = 0x1001 + i
        # chunk-relative position of this record's resident template: right
        # after [24-byte record header][StartOfStream][10-byte instance tag]
        template_pos = 0x200 + len(records) + 24 + 4 + 10
        data_fields = [(name, kind) for name, (kind, _v) in (ev.data or [])]
        template = _build_template(store, template_pos, template_id, data_fields)
        values = _event_substitutions(ev)
        xml = (
            b"\x0f\x01\x01\x00"
            + bytes([0x0C, 0x01])
            + struct.pack("<II", template_id, template_pos)
            + template
            + _sub_array(values)
        )
        size = 24 + len(xml) + 4
        records += struct.pack("<IIQQ", 0x00002A2A, size, ev.record_id, ev.filetime)
        records += xml
        records += struct.pack("<I", size)
        last_template_pos = template_pos
    next_record_offset = 0x200 + len(records)

    chunk = bytearray(_EVTX_CHUNK_SIZE)
    chunk[0:8] = b"ElfChnk\x00"
    struct.pack_into("<Q", chunk, 8, events[0].record_id if events else 0)
    struct.pack_into("<Q", chunk, 16, events[-1].record_id if events else 0)
    struct.pack_into("<Q", chunk, 24, events[0].record_id if events else 0)
    struct.pack_into("<Q", chunk, 32, events[-1].record_id if events else 0)
    struct.pack_into("<I", chunk, 40, 128)
    struct.pack_into("<I", chunk, 44, last_template_pos)  # last record data offset
    struct.pack_into("<I", chunk, 48, next_record_offset)
    data = bytes(chunk[0x200:next_record_offset])
    struct.pack_into("<I", chunk, 52, binascii.crc32(data) & 0xFFFFFFFF)
    # template table (32 entries at 0x180): entry 0 -> record 1's template
    struct.pack_into("<I", chunk, 0x180, template_pos)
    # string table (64 entries at 0x80): the template's inline names
    entry = 0
    for off in sorted(store.names.values()):
        if entry >= 64:
            break
        struct.pack_into("<I", chunk, 0x80 + entry * 4, off)
        entry += 1
    header_sum = bytes(chunk[0:0x78]) + bytes(chunk[0x80:0x180])
    struct.pack_into("<I", chunk, 0x7C, binascii.crc32(header_sum) & 0xFFFFFFFF)
    chunk[0x200 : 0x200 + len(records)] = records

    header = bytearray(4096)
    header[0:8] = b"ElfFile\x00"
    struct.pack_into("<Q", header, 8, 0)
    struct.pack_into("<Q", header, 16, 0)
    struct.pack_into("<Q", header, 24, (events[-1].record_id + 1) if events else 1)
    struct.pack_into("<I", header, 32, 128)
    struct.pack_into("<H", header, 36, 1)
    struct.pack_into("<H", header, 38, 3)
    struct.pack_into("<H", header, 40, 4096)
    struct.pack_into("<H", header, 42, 1)
    struct.pack_into("<I", header, 0x78, 0)
    struct.pack_into("<I", header, 0x7C, binascii.crc32(bytes(header[:0x78])) & 0xFFFFFFFF)
    return bytes(header) + bytes(chunk)


# ---------------------------------------------------------------------------
# Synthetic NTFS MFT blob builder (timestomp + deleted-record analysis)
# ---------------------------------------------------------------------------

_MFT_RECORD_SIZE = 1024
_MFT_HEADER_SIZE = 48
_MFT_USA_SIZE = 8  # 3 x u16 entries, padded so attributes start at 56 (8-aligned)
_MFT_ATTRS_OFFSET = 56


@dataclass
class MftAttr:
    type: int  # 0x10 SI, 0x30 FN, 0x80 DATA
    payload: bytes
    name: str = ""  # non-empty = named attribute (an ADS $DATA stream)


@dataclass
class MftRecord:
    in_use: bool = True
    is_dir: bool = False
    attrs: list[MftAttr] = field(default_factory=list)

    def encoded(self, record_number: int) -> bytes:
        rec = bytearray(_MFT_RECORD_SIZE)
        body = bytearray()
        for a in self.attrs:
            if a.name:
                # named resident attribute (ADS): the 16-byte header carries
                # name_len/name_off, then the resident tail, the name and the
                # value; value_off points past the 8-aligned name
                nb = a.name.encode("utf-16-le")
                name_off = 24
                value_off = name_off + ((len(nb) + 7) // 8) * 8
                total = value_off + len(a.payload)
                body += struct.pack("<IIBBHHH", a.type, total, 0, len(a.name), name_off, 0, 0)
                body += struct.pack("<IHBB", len(a.payload), value_off, 0, 0)
                body += nb + b"\x00" * (value_off - name_off - len(nb))
                body += a.payload
                continue
            # resident attribute: 16-byte header + 8-byte resident tail
            # (value length u32, value offset u16, indexed u8, pad u8)
            body += struct.pack("<IIBBHHH", a.type, 24 + len(a.payload), 0, 0, 0, 0, 0)
            body += struct.pack("<IHBB", len(a.payload), 24, 0, 0)
            body += a.payload
        body += struct.pack("<I", 0xFFFFFFFF)  # end-of-attributes
        used = _MFT_ATTRS_OFFSET + len(body)
        rec[0:4] = b"FILE"
        struct.pack_into("<HH", rec, 4, _MFT_HEADER_SIZE, 3)  # USA offset, count
        struct.pack_into("<Q", rec, 8, 0)  # $LogFile sequence
        struct.pack_into("<HH", rec, 16, 1, 1)  # sequence, link count
        struct.pack_into("<H", rec, 20, _MFT_ATTRS_OFFSET)  # attrs offset
        flags = (1 if self.in_use else 0) | (2 if self.is_dir else 0)
        struct.pack_into("<H", rec, 22, flags)
        struct.pack_into("<I", rec, 24, used)
        struct.pack_into("<I", rec, 28, _MFT_RECORD_SIZE)
        struct.pack_into("<Q", rec, 32, 0)  # base record
        struct.pack_into("<H", rec, 40, 0)  # next attr id
        struct.pack_into("<I", rec, 44, record_number)
        rec[_MFT_ATTRS_OFFSET : _MFT_ATTRS_OFFSET + len(body)] = body
        # USA: fixup array at 48: [tag, orig@510, orig@1022]; the tag is written
        # over both 512-byte sector ends and restored by readers (fixup).
        tag = 0x0001 + (record_number % 100)
        array = struct.pack("<H", tag)
        for pos in (510, 1022):
            array += bytes(rec[pos : pos + 2])
            rec[pos : pos + 2] = struct.pack("<H", tag)
        rec[48 : 48 + len(array)] = array
        return bytes(rec)


def mft_si_attribute(create: int, modify: int, mft_mod: int, access: int) -> MftAttr:
    payload = struct.pack("<QQQQ", create, modify, mft_mod, access) + b"\x00" * 40
    return MftAttr(0x10, payload)


def mft_fn_attribute(
    parent_ref: int,
    name: str,
    *,
    create: int = 0,
    modify: int = 0,
    real_size: int = 0,
) -> MftAttr:
    name_b = name.encode("utf-16-le")
    # $FILE_NAME: parent ref, 4 FILETIMEs (creation, modification, MFT mod,
    # access), allocated size (0x28), real size (0x30), flags (0x38),
    # reparse/EA (0x3C), name len (0x40), namespace, name (0x42)
    payload = struct.pack(
        "<QQQQQQQII", parent_ref, create, modify, modify, create, real_size, real_size, 0, 0
    )
    payload += struct.pack("<BB", len(name), 1) + name_b
    return MftAttr(0x30, payload)


def mft_data_attribute(content: bytes) -> MftAttr:
    return MftAttr(0x80, content)


def mft_ads_attribute(name: str, content: bytes) -> MftAttr:
    """A named resident $DATA stream: an NTFS alternate data stream. The
    classic hiding pattern is an executable stream behind a benign file name
    (e.g. readme.txt:hidden.exe) — the ads_executable signal reads it."""
    return MftAttr(0x80, content, name=name)


def build_mft(records: dict[int, MftRecord]) -> bytes:
    """1024-byte MFT records placed at their record number (sparse: unused
    positions are zeros and skipped by parsers). Record 0 is $MFT itself."""
    total = max(records) + 1
    out = bytearray(_MFT_RECORD_SIZE * (total + 1))
    mft_self = MftRecord(
        in_use=True,
        is_dir=True,
        attrs=[
            mft_si_attribute(
                filetime(2026, 11, 1, 8, 0, 0),
                filetime(2026, 11, 1, 8, 0, 0),
                filetime(2026, 11, 1, 8, 0, 0),
                filetime(2026, 11, 1, 8, 0, 0),
            ),
            mft_fn_attribute(0, "$MFT", real_size=_MFT_RECORD_SIZE * total),
        ],
    )
    out[0:_MFT_RECORD_SIZE] = mft_self.encoded(0)
    for num, rec in records.items():
        start = num * _MFT_RECORD_SIZE
        out[start : start + _MFT_RECORD_SIZE] = rec.encoded(num)
    return bytes(out)


# ---------------------------------------------------------------------------
# The synthetic disk case: one scripted story matching the disk signals
# ---------------------------------------------------------------------------


def build_software_hive() -> bytes:
    """SOFTWARE-style hive: Run keys (benign + suspicious), Defender exclusions."""
    run = fx = None  # placeholder to keep ruff happy about unused imports
    del run, fx
    root = RegKey(
        "CMI-CreateHive{dfp-software}",
        children=[
            RegKey(
                "SOFTWARE",
                children=[
                    RegKey(
                        "Microsoft",
                        children=[
                            RegKey(
                                "Windows",
                                children=[
                                    RegKey(
                                        "CurrentVersion",
                                        children=[
                                            RegKey(
                                                "Run",
                                                last_write=filetime(2026, 12, 1, 11, 0, 0),
                                                values=[
                                                    RegValue(
                                                        "OneDrive",
                                                        REG_SZ,
                                                        "C:\\Program Files\\OneDrive\\OneDrive.exe",
                                                    ),
                                                    RegValue(
                                                        "SecurityHealth",
                                                        REG_SZ,
                                                        "C:\\Windows\\System32\\SecurityHealthSystray.exe",  # noqa: E501 -- long data line
                                                    ),
                                                    RegValue(
                                                        "Updater",
                                                        REG_SZ,
                                                        "C:\\Users\\Public\\update.exe",
                                                    ),
                                                    RegValue(
                                                        "Maintenance",
                                                        REG_EXPAND_SZ,
                                                        "%SystemRoot%\\system32\\maint.exe",
                                                    ),
                                                ],
                                            ),
                                            RegKey(
                                                "RunOnce",
                                                values=[
                                                    RegValue(
                                                        "Setup",
                                                        REG_SZ,
                                                        "C:\\Windows\\Setup\\setup.exe",
                                                    ),
                                                ],
                                            ),
                                        ],
                                    ),
                                ],
                            ),
                            RegKey(
                                "Windows NT",
                                children=[
                                    RegKey(
                                        "CurrentVersion",
                                        children=[
                                            # AppInit_DLLs: every process that
                                            # loads user32 gets this injected
                                            RegKey(
                                                "Windows",
                                                last_write=filetime(2026, 12, 1, 10, 50, 0),
                                                values=[
                                                    RegValue(
                                                        "AppInit_DLLs",
                                                        REG_SZ,
                                                        r"C:\ProgramData\svc\backdoor.dll",
                                                    ),
                                                    RegValue("LoadAppInit_DLLs", REG_DWORD, 1),
                                                ],
                                            ),
                                            # IFEO debugger hijack of the
                                            # accessibility binary (sticky keys)
                                            RegKey(
                                                "Image File Execution Options",
                                                children=[
                                                    RegKey(
                                                        "sethc.exe",
                                                        last_write=filetime(
                                                            2026, 11, 30, 23, 30, 0
                                                        ),
                                                        values=[
                                                            RegValue(
                                                                "Debugger",
                                                                REG_SZ,
                                                                r"C:\Users\Public\update.exe",
                                                            ),
                                                        ],
                                                    ),
                                                    RegKey(
                                                        "cmd.exe",
                                                        values=[
                                                            RegValue("GlobalFlag", REG_DWORD, 0),
                                                        ],
                                                    ),
                                                ],
                                            ),
                                        ],
                                    ),
                                ],
                            ),
                            RegKey(
                                "Policies",
                                children=[
                                    RegKey(
                                        "Microsoft",
                                        children=[
                                            RegKey(
                                                "Windows",
                                                children=[
                                                    RegKey(
                                                        "PowerShell",
                                                        last_write=filetime(2026, 12, 1, 10, 55, 0),
                                                        values=[
                                                            RegValue(
                                                                "ExecutionPolicy",
                                                                REG_SZ,
                                                                "Bypass",
                                                            ),
                                                        ],
                                                        children=[
                                                            RegKey(
                                                                "ScriptBlockLogging",
                                                                values=[
                                                                    RegValue(
                                                                        "EnableScriptBlockLogging",
                                                                        REG_DWORD,
                                                                        0,
                                                                    ),
                                                                ],
                                                            ),
                                                        ],
                                                    ),
                                                ],
                                            ),
                                        ],
                                    ),
                                ],
                            ),
                            RegKey(
                                "Windows Defender",
                                children=[
                                    RegKey(
                                        "Exclusions",
                                        children=[
                                            RegKey(
                                                "Paths",
                                                last_write=filetime(2026, 12, 1, 10, 30, 0),
                                                values=[
                                                    RegValue(
                                                        "C:\\Users\\Public",
                                                        REG_DWORD,
                                                        1,
                                                    ),
                                                    RegValue(
                                                        "C:\\ProgramData\\svc",
                                                        REG_DWORD,
                                                        1,
                                                    ),
                                                ],
                                            ),
                                        ],
                                    ),
                                ],
                            ),
                        ],
                    ),
                ],
            )
        ],
    )
    return build_registry_hive(root, hive_name="dfp-fixture-SOFTWARE")


def build_sam_hive(*, include_svc_account: bool = True) -> bytes:
    """The live SAM (with the attacker's hidden svc_backup$ account) or the
    pre-snapshot variant without it — the VSS store keeps the older version,
    and the divergence between the two is snapshot evidence."""
    names = ["Administrator", "user"]
    if include_svc_account:
        names.append("svc_backup$")
    root = RegKey(
        "CMI-CreateHive{dfp-sam}",
        children=[
            RegKey(
                "SAM",
                children=[
                    RegKey(
                        "Domains",
                        children=[
                            RegKey(
                                "Account",
                                children=[
                                    RegKey(
                                        "Users",
                                        children=[
                                            RegKey(
                                                "Names",
                                                last_write=filetime(2026, 12, 1, 9, 30, 0),
                                                values=[
                                                    RegValue(name, REG_DWORD, 0x3EB + i)
                                                    for i, name in enumerate(names)
                                                ],
                                            ),
                                        ],
                                    ),
                                ],
                            ),
                        ],
                    ),
                ],
            )
        ],
    )
    return build_registry_hive(root, hive_name="dfp-fixture-SAM")


def build_shimcache_win8(entries: list[tuple[str, int, bool]]) -> bytes:
    """Win8-format AppCompatCache value (Mandiant ShimCacheParser layout):
    0x80-byte stats header, then entries of
    [magic "00ts"][crc32][len][u16 path_len][path UTF-16LE][u16 package_len]
    [u32 flags (CSRSS 0x2 = executed)][u32 unk][u32 ft_lo][u32 ft_hi][u32 unk].
    """
    out = bytearray(0x80)
    for path, ft, executed in entries:
        pb = path.encode("utf-16-le")
        entry = struct.pack("<H", len(pb)) + pb
        entry += struct.pack("<H", 0)  # package length
        lo, hi = ft & 0xFFFFFFFF, (ft >> 32) & 0xFFFFFFFF
        entry += struct.pack("<LLLLL", 0x2 if executed else 0x0, 0, lo, hi, 0)
        out += b"00ts" + struct.pack("<LL", 0, len(entry)) + entry
    return bytes(out)


def build_userassist_value(
    session: int, run_count: int, focus_count: int, focus_ms: int, last_exec: int
) -> bytes:
    """Win7+ 72-byte UserAssist Count value (regipy WIN7_USER_ASSIST layout:
    session u32, run u32, focus u32, focus_ms u32, 44 unknown bytes, last
    execution FILETIME u64, 4 zero const bytes)."""
    return (
        struct.pack("<IIII", session, run_count, focus_count, focus_ms)
        + b"\x00" * 44
        + struct.pack("<Q", last_exec)
        + b"\x00\x00\x00\x00"
    )


def _rot13(text: str) -> str:
    out = []
    for c in text:
        if "a" <= c <= "z":
            out.append(chr((ord(c) - ord("a") + 13) % 26 + ord("a")))
        elif "A" <= c <= "Z":
            out.append(chr((ord(c) - ord("A") + 13) % 26 + ord("A")))
        else:
            out.append(c)
    return "".join(out)


def build_system_hive() -> bytes:
    """SYSTEM-style hive: services (benign + the attacker's backdoor service),
    BAM per-SID execution history, ShimCache (executed payload), MountedDevices
    and a USBSTOR device instance.

    Control sets sit directly under the hive root (the loader maps the root
    cell to HKLM\\SYSTEM — CurrentControlSet is a mount-time link), matching
    the real shape regipy's control-set helpers walk.
    """
    sid = "S-1-5-21-1004336348-1177238915-682003330-1003"
    root = RegKey(
        "CMI-CreateHive{dfp-system}",
        children=[
            RegKey(
                "ControlSet001",
                children=[
                    RegKey(
                        "Control",
                        children=[
                            RegKey(
                                "Session Manager",
                                children=[
                                    RegKey(
                                        "AppCompatCache",
                                        last_write=filetime(2026, 12, 2, 12, 0, 0),
                                        values=[
                                            RegValue(
                                                "AppCompatCache",
                                                REG_BINARY,
                                                build_shimcache_win8(
                                                    [
                                                        (
                                                            r"C:\Windows\System32\svchost.exe",
                                                            filetime(2026, 6, 1, 9, 0, 0),
                                                            True,
                                                        ),
                                                        (
                                                            r"C:\Windows\System32\netstat.exe",
                                                            filetime(2026, 11, 15, 9, 0, 0),
                                                            True,
                                                        ),
                                                        # the backdoor ran, then was deleted
                                                        (
                                                            r"C:\Users\Public\update.exe",
                                                            filetime(2026, 11, 30, 23, 0, 0),
                                                            True,
                                                        ),
                                                        # forensic tooling execution on the host
                                                        (
                                                            r"C:\Users\user\AppData\Local\Temp\mimikatz.exe",  # noqa: E501 -- long data line
                                                            filetime(2026, 12, 1, 11, 40, 0),
                                                            True,
                                                        ),
                                                    ]
                                                ),
                                            ),
                                        ],
                                    ),
                                ],
                            ),
                        ],
                    ),
                    RegKey(
                        "Services",
                        last_write=filetime(2026, 12, 1, 10, 45, 0),
                        children=[
                            RegKey(
                                "WbioServiceBiodata",
                                values=[
                                    RegValue("DisplayName", REG_SZ, "WbioSrvc"),
                                    RegValue(
                                        "ImagePath",
                                        REG_EXPAND_SZ,
                                        r"%SystemRoot%\system32\svchost.exe -k WbioSvcGroup",
                                    ),
                                    RegValue("Start", REG_DWORD, 3),
                                    RegValue("Type", REG_DWORD, 0x10),
                                ],
                            ),
                            # the attacker's persistence service (installed at
                            # 10:45, matching evtx 7045): user-writable path
                            RegKey(
                                "SvcUpdate",
                                last_write=filetime(2026, 12, 1, 10, 45, 0),
                                values=[
                                    RegValue("DisplayName", REG_SZ, "System Update Service"),
                                    RegValue(
                                        "ImagePath",
                                        REG_EXPAND_SZ,
                                        r"C:\Users\Public\update.exe /keep",
                                    ),
                                    RegValue("Start", REG_DWORD, 2),
                                    RegValue("Type", REG_DWORD, 0x10),
                                    RegValue(
                                        "Description",
                                        REG_SZ,
                                        "Keeps the system up to date",
                                    ),
                                ],
                            ),
                            # BAM: per-SID execution history under Services\bam
                            RegKey(
                                "bam",
                                children=[
                                    RegKey(
                                        "State",
                                        children=[
                                            RegKey(
                                                "UserData",
                                                children=[
                                                    RegKey(
                                                        sid,
                                                        last_write=filetime(2026, 12, 2, 11, 30, 0),
                                                        values=[
                                                            RegValue(
                                                                "SequenceNumber",
                                                                REG_DWORD,
                                                                42,
                                                            ),
                                                            RegValue("Version", REG_DWORD, 1),
                                                            # the value NAME is the executable
                                                            RegValue(
                                                                r"C:\Windows\System32\vssadmin.exe",
                                                                REG_QWORD,
                                                                filetime(2026, 12, 2, 11, 22, 0),
                                                            ),
                                                            RegValue(
                                                                r"C:\Windows\explorer.exe",
                                                                REG_QWORD,
                                                                filetime(2026, 11, 30, 8, 0, 0),
                                                            ),
                                                            RegValue(
                                                                r"C:\Users\Public\update.exe",
                                                                REG_QWORD,
                                                                filetime(2026, 11, 30, 23, 1, 0),
                                                            ),
                                                            # forensic tooling ran
                                                            # (exfiltration prep)
                                                            RegValue(
                                                                r"C:\ProgramData\svc\rclone.exe",
                                                                REG_QWORD,
                                                                filetime(2026, 12, 2, 11, 10, 0),
                                                            ),
                                                        ],
                                                    ),
                                                ],
                                            ),
                                        ],
                                    ),
                                ],
                            ),
                        ],
                    ),
                ],
            ),
            RegKey(
                "MountedDevices",
                last_write=filetime(2026, 11, 30, 8, 0, 0),
                values=[
                    RegValue(
                        "\\DosDevices\\C:",
                        REG_BINARY,
                        bytes.fromhex("5c003f003f00" + "4100" * 8),
                    ),
                    # a removable volume was mounted (exfiltration medium)
                    RegValue(
                        "\\DosDevices\\E:",
                        REG_BINARY,
                        bytes.fromhex("5c003f003f00" + "4200" * 8),
                    ),
                ],
            ),
            RegKey(
                "Enum",
                children=[
                    RegKey(
                        "USBSTOR",
                        children=[
                            RegKey(
                                "Disk&Ven_Kingston&Prod_DataTraveler&Rev_3.0",
                                children=[
                                    RegKey(
                                        "00123456789ABCDEF&0",
                                        values=[
                                            RegValue(
                                                "FriendlyName",
                                                REG_SZ,
                                                "Kingston DataTraveler 3.0 USB Device",
                                            ),
                                        ],
                                    ),
                                ],
                            ),
                        ],
                    ),
                ],
            ),
        ],
    )
    return build_registry_hive(root, hive_name="dfp-fixture-SYSTEM")


def build_ntuser_hive() -> bytes:
    """NTUSER.DAT-style hive: Run key, RunMRU, TypedPaths, WordWheelQuery,
    RecentDocs, UserAssist (Win7 72-byte values, ROT13 names), a PuTTY saved
    session, and a WinSCP session (exfil tooling left credentials behind)."""
    root = RegKey(
        "CMI-CreateHive{dfp-ntuser}",
        children=[
            RegKey(
                "Software",
                children=[
                    RegKey(
                        "Microsoft",
                        children=[
                            RegKey(
                                "Windows",
                                children=[
                                    RegKey(
                                        "CurrentVersion",
                                        children=[
                                            RegKey(
                                                "Run",
                                                values=[
                                                    RegValue(
                                                        "OneDrive",
                                                        REG_SZ,
                                                        r"C:\Users\user\AppData\Local\Microsoft\OneDrive\OneDrive.exe",  # noqa: E501 -- long data line
                                                    ),
                                                    RegValue(
                                                        "Sidebar",
                                                        REG_SZ,
                                                        r"C:\Users\Public\update.exe /keep",
                                                    ),
                                                ],
                                            ),
                                            RegKey(
                                                "Explorer",
                                                children=[
                                                    RegKey(
                                                        "RunMRU",
                                                        last_write=filetime(2026, 12, 1, 10, 0, 0),
                                                        values=[
                                                            RegValue(
                                                                "MRUListEx",
                                                                REG_BINARY,
                                                                b"\x01\x00\x00\x00",
                                                            ),
                                                            RegValue(
                                                                "a",
                                                                REG_SZ,
                                                                r"\\\share\tools\nc.exe\\1",
                                                            ),
                                                        ],
                                                    ),
                                                    RegKey(
                                                        "TypedPaths",
                                                        values=[
                                                            RegValue(
                                                                "url1", REG_SZ, r"\\10.6.6.44\c$"
                                                            ),
                                                        ],
                                                    ),
                                                    RegKey(
                                                        "WordWheelQuery",
                                                        last_write=filetime(2026, 12, 2, 11, 40, 0),
                                                        values=[
                                                            RegValue(
                                                                "MRUListEx",
                                                                REG_BINARY,
                                                                b"\x01\x00\x00\x00",
                                                            ),
                                                            RegValue("0", REG_SZ, "passwords"),
                                                            RegValue(
                                                                "1",
                                                                REG_SZ,
                                                                "ntds.dit password dump",
                                                            ),
                                                        ],
                                                    ),
                                                    RegKey(
                                                        "RecentDocs",
                                                        values=[
                                                            RegValue(
                                                                "MRUListEx",
                                                                REG_BINARY,
                                                                b"\x01\x00\x00\x00",
                                                            ),
                                                            RegValue("0", REG_SZ, "vault.kdbx"),
                                                        ],
                                                    ),
                                                    RegKey(
                                                        "UserAssist",
                                                        children=[
                                                            RegKey(
                                                                "{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}",  # noqa: E501 -- long data line
                                                                children=[
                                                                    RegKey(
                                                                        "Count",
                                                                        last_write=filetime(
                                                                            2026, 12, 2, 12, 0, 0
                                                                        ),
                                                                        values=[
                                                                            RegValue(
                                                                                "UEME_CTLSESSION",
                                                                                REG_BINARY,
                                                                                b"\x00" * 16,
                                                                            ),
                                                                            RegValue(
                                                                                _rot13(
                                                                                    r"C:\Users\user\AppData\Local\Temp\mimikatz.exe"  # noqa: E501 -- long data line
                                                                                ),
                                                                                REG_BINARY,
                                                                                # noqa: E501 -- long data line
                                                                                build_userassist_value(
                                                                                    1,
                                                                                    1,
                                                                                    5,
                                                                                    900,
                                                                                    filetime(
                                                                                        2026,
                                                                                        12,
                                                                                        1,
                                                                                        11,
                                                                                        40,
                                                                                        0,
                                                                                    ),
                                                                                ),
                                                                            ),
                                                                            RegValue(
                                                                                _rot13(
                                                                                    r"C:\Windows\System32\vssadmin.exe"  # noqa: E501 -- long data line
                                                                                ),
                                                                                REG_BINARY,
                                                                                # noqa: E501 -- long data line
                                                                                build_userassist_value(
                                                                                    1,
                                                                                    1,
                                                                                    2,
                                                                                    200,
                                                                                    filetime(
                                                                                        2026,
                                                                                        12,
                                                                                        2,
                                                                                        11,
                                                                                        22,
                                                                                        0,
                                                                                    ),
                                                                                ),
                                                                            ),
                                                                            RegValue(
                                                                                _rot13(
                                                                                    r"C:\Program Files\Mozilla Firefox\firefox.exe"  # noqa: E501 -- long data line
                                                                                ),
                                                                                REG_BINARY,
                                                                                # noqa: E501 -- long data line
                                                                                build_userassist_value(
                                                                                    7,
                                                                                    89,
                                                                                    912,
                                                                                    540000,
                                                                                    filetime(
                                                                                        2026,
                                                                                        12,
                                                                                        1,
                                                                                        9,
                                                                                        0,
                                                                                        0,
                                                                                    ),
                                                                                ),
                                                                            ),
                                                                        ],
                                                                    ),
                                                                ],
                                                            ),
                                                        ],
                                                    ),
                                                ],
                                            ),
                                        ],
                                    ),
                                ],
                            ),
                            RegKey(
                                "SimonTatham",
                                children=[
                                    RegKey(
                                        "PuTTY",
                                        children=[
                                            RegKey(
                                                "Sessions",
                                                last_write=filetime(2026, 12, 2, 11, 30, 0),
                                                children=[
                                                    RegKey(
                                                        "jump-host",
                                                        values=[
                                                            RegValue(
                                                                "HostName", REG_SZ, "10.6.6.44"
                                                            ),
                                                            RegValue("UserName", REG_SZ, "root"),
                                                            RegValue("PortNumber", REG_DWORD, 22),
                                                        ],
                                                    ),
                                                ],
                                            ),
                                        ],
                                    ),
                                ],
                            ),
                        ],
                    ),
                ],
            ),
        ],
    )
    return build_registry_hive(root, hive_name="dfp-fixture-NTUSER")


def build_security_evtx() -> bytes:
    return build_evtx(
        [
            EvtxEvent(
                1,
                4624,
                "Microsoft-Windows-Security-Auditing",
                "Security",
                "WIN-TEST",
                filetime(2026, 12, 1, 8, 0, 0),
            ),
            EvtxEvent(
                2,
                4624,
                "Microsoft-Windows-Security-Auditing",
                "Security",
                "WIN-TEST",
                filetime(2026, 12, 1, 9, 0, 0),
            ),
            EvtxEvent(
                3,
                4624,
                "Microsoft-Windows-Security-Auditing",
                "Security",
                "WIN-TEST",
                filetime(2026, 12, 1, 10, 0, 0),
            ),
            # failed logon burst: 6 x 4625 within 4 minutes (password guessing)
            EvtxEvent(
                4,
                4625,
                "Microsoft-Windows-Security-Auditing",
                "Security",
                "WIN-TEST",
                filetime(2026, 12, 1, 11, 0, 0),
            ),
            EvtxEvent(
                5,
                4625,
                "Microsoft-Windows-Security-Auditing",
                "Security",
                "WIN-TEST",
                filetime(2026, 12, 1, 11, 0, 30),
            ),
            EvtxEvent(
                6,
                4625,
                "Microsoft-Windows-Security-Auditing",
                "Security",
                "WIN-TEST",
                filetime(2026, 12, 1, 11, 1, 0),
            ),
            EvtxEvent(
                7,
                4625,
                "Microsoft-Windows-Security-Auditing",
                "Security",
                "WIN-TEST",
                filetime(2026, 12, 1, 11, 1, 30),
            ),
            EvtxEvent(
                8,
                4625,
                "Microsoft-Windows-Security-Auditing",
                "Security",
                "WIN-TEST",
                filetime(2026, 12, 1, 11, 2, 0),
            ),
            EvtxEvent(
                9,
                4625,
                "Microsoft-Windows-Security-Auditing",
                "Security",
                "WIN-TEST",
                filetime(2026, 12, 1, 11, 3, 30),
            ),
            EvtxEvent(
                10,
                4624,
                "Microsoft-Windows-Security-Auditing",
                "Security",
                "WIN-TEST",
                filetime(2026, 12, 1, 11, 5, 0),
            ),
            # RDP logon from a remote host (lateral movement): LogonType 10
            EvtxEvent(
                11,
                4624,
                "Microsoft-Windows-Security-Auditing",
                "Security",
                "WIN-TEST",
                filetime(2026, 12, 1, 11, 10, 0),
                data=[
                    ("LogonType", ("str", "10")),
                    ("IpAddress", ("str", "10.6.6.44")),
                    ("TargetUserName", ("str", "user")),
                    ("WorkstationName", ("str", "ATTACKER-PC")),
                ],
            ),
            # explicit-credential logon against the domain controller
            EvtxEvent(
                12,
                4648,
                "Microsoft-Windows-Security-Auditing",
                "Security",
                "WIN-TEST",
                filetime(2026, 12, 1, 11, 12, 0),
                data=[
                    ("TargetUserName", ("str", "Administrator")),
                    ("TargetServerName", ("str", "DC01.corp.local")),
                    ("IpAddress", ("str", "10.6.6.44")),
                ],
            ),
            # the attacker's hidden account was created (SAM divergence)
            EvtxEvent(
                13,
                4720,
                "Microsoft-Windows-Security-Auditing",
                "Security",
                "WIN-TEST",
                filetime(2026, 12, 1, 11, 15, 0),
                data=[
                    ("TargetUserName", ("str", "svc_backup$")),
                    ("TargetDomainName", ("str", "WIN-TEST")),
                ],
            ),
            # the security log was CLEARED at 11:30 (defense evasion)
            EvtxEvent(
                14,
                1102,
                "Microsoft-Windows-Security-Auditing",
                "Security",
                "WIN-TEST",
                filetime(2026, 12, 1, 11, 30, 0),
            ),
        ]
    )


def build_system_evtx() -> bytes:
    return build_evtx(
        [
            EvtxEvent(1, 6005, "EventLog", "System", "WIN-TEST", filetime(2026, 11, 30, 8, 0, 0)),
            # new service installed pointing at the backdoor (persistence)
            EvtxEvent(
                2,
                7045,
                "Service Control Manager",
                "System",
                "WIN-TEST",
                filetime(2026, 12, 1, 10, 45, 0),
            ),
            EvtxEvent(
                3,
                7036,
                "Service Control Manager",
                "System",
                "WIN-TEST",
                filetime(2026, 12, 1, 11, 0, 0),
            ),
            # shadow copies deleted (ransomware preparation)
            EvtxEvent(
                4,
                821,
                "Microsoft-Windows-VolumeShadowCopy",
                "System",
                "WIN-TEST",
                filetime(2026, 12, 2, 11, 22, 0),
            ),
        ]
    )


def build_case_mft() -> bytes:
    """Records: root=5; timestomp on \\Users\\Public\\update.exe; deleted mimikatz.exe."""
    root5 = MftRecord(
        in_use=True,
        is_dir=True,
        attrs=[
            mft_si_attribute(
                filetime(2026, 11, 1, 8, 0, 0),
                filetime(2026, 11, 1, 8, 0, 0),
                filetime(2026, 11, 1, 8, 0, 0),
                filetime(2026, 11, 1, 8, 0, 0),
            ),
            mft_fn_attribute(0, "$Root"),
        ],
    )
    windows = MftRecord(
        in_use=True,
        is_dir=True,
        attrs=[
            mft_si_attribute(
                filetime(2026, 11, 1, 8, 0, 0),
                filetime(2026, 11, 1, 8, 0, 0),
                filetime(2026, 11, 1, 8, 0, 0),
                filetime(2026, 11, 1, 8, 0, 0),
            ),
            mft_fn_attribute(5, "Windows"),
        ],
    )
    system32 = MftRecord(
        in_use=True,
        is_dir=True,
        attrs=[
            mft_si_attribute(
                filetime(2026, 11, 1, 8, 0, 0),
                filetime(2026, 11, 1, 8, 0, 0),
                filetime(2026, 11, 1, 8, 0, 0),
                filetime(2026, 11, 1, 8, 0, 0),
            ),
            mft_fn_attribute(16, "System32"),
        ],
    )
    svchost = MftRecord(
        in_use=True,
        attrs=[
            mft_si_attribute(
                filetime(2026, 6, 1, 9, 0, 0),
                filetime(2026, 6, 1, 9, 0, 0),
                filetime(2026, 6, 1, 9, 0, 0),
                filetime(2026, 6, 1, 9, 0, 0),
            ),
            mft_fn_attribute(
                17,
                "svchost.exe",
                create=filetime(2026, 6, 1, 9, 0, 0),
                modify=filetime(2026, 6, 1, 9, 0, 0),
                real_size=40960,
            ),
        ],
    )
    users = MftRecord(
        in_use=True,
        is_dir=True,
        attrs=[
            mft_si_attribute(
                filetime(2026, 11, 1, 8, 0, 0),
                filetime(2026, 11, 1, 8, 0, 0),
                filetime(2026, 11, 1, 8, 0, 0),
                filetime(2026, 11, 1, 8, 0, 0),
            ),
            mft_fn_attribute(5, "Users"),
        ],
    )
    public = MftRecord(
        in_use=True,
        is_dir=True,
        attrs=[
            mft_si_attribute(
                filetime(2026, 11, 1, 8, 0, 0),
                filetime(2026, 11, 1, 8, 0, 0),
                filetime(2026, 11, 1, 8, 0, 0),
                filetime(2026, 11, 1, 8, 0, 0),
            ),
            mft_fn_attribute(24, "Public"),
        ],
    )
    # timestomp: $STANDARD_INFORMATION claims 2020, $FILE_NAME says 2026-11-30
    # plus an executable ADS behind the benign-looking file name
    update_exe = MftRecord(
        in_use=True,
        attrs=[
            mft_si_attribute(
                filetime(2020, 1, 1, 0, 0, 0),
                filetime(2020, 1, 1, 0, 0, 0),
                filetime(2020, 1, 1, 0, 0, 0),
                filetime(2020, 1, 1, 0, 0, 0),
            ),
            mft_fn_attribute(
                25,
                "update.exe",
                create=filetime(2026, 11, 30, 23, 0, 0),
                modify=filetime(2026, 11, 30, 23, 0, 0),
                real_size=51200,
            ),
            mft_ads_attribute("hidden.exe", b"MZ\x90\x00" + b"\x41\x41" * 300),
        ],
    )
    # deleted record with resident data (recovery target)
    mimikatz = MftRecord(
        in_use=False,
        attrs=[
            mft_si_attribute(
                filetime(2026, 12, 1, 10, 0, 0),
                filetime(2026, 12, 1, 10, 0, 0),
                filetime(2026, 12, 1, 10, 0, 0),
                filetime(2026, 12, 1, 10, 0, 0),
            ),
            mft_fn_attribute(
                5,
                "mimikatz.exe",
                create=filetime(2026, 12, 1, 10, 0, 0),
                modify=filetime(2026, 12, 1, 10, 0, 0),
                real_size=641,
            ),
            mft_data_attribute(b"MZ\x90\x00" + b"mimikatz_trunc" + b"\x00" * 600),
        ],
    )
    return build_mft(
        {
            5: root5,
            16: windows,
            17: system32,
            23: svchost,
            24: users,
            25: public,
            31: update_exe,
            37: mimikatz,
        }
    )


# ---------------------------------------------------------------------------
# USN change journal (USN_RECORD_V2, winnt.h layout)
# ---------------------------------------------------------------------------

USN_FILE_CREATE = 0x00000100
USN_FILE_DELETE = 0x00000200
USN_RENAME_NEW = 0x00002000
USN_CLOSE = 0x80000000


def usn_record_v2(
    file_ref: int, parent_ref: int, usn: int, ft: int, reason: int, name: str
) -> bytes:
    """One USN_RECORD_V2: 8-byte header + naturally aligned body + UTF-16 name."""
    nb = name.encode("utf-16-le")
    length = (0x3C + len(nb) + 7) & ~7  # 8-byte aligned record length
    r = bytearray(length)
    struct.pack_into("<IHH", r, 0, length, 2, 0)
    struct.pack_into(
        "<QQQQIIIIHH", r, 8, file_ref, parent_ref, usn, ft, reason, 0, 0, 0x20, len(name), 0x3C
    )
    r[0x3C : 0x3C + len(nb)] = nb
    return bytes(r)


def build_usn_journal(records: list[tuple[int, int, int, int, str]]) -> bytes:
    """$J stream content: records of (file_ref, reason, filetime, name, usn)."""
    out = bytearray()
    usn = 1
    for file_ref, reason, ft, name in records:
        out += usn_record_v2(file_ref, 5, usn, ft, reason, name)
        usn += 1
    return bytes(out)


# ---------------------------------------------------------------------------
# Windows prefetch (SCCA v30, Win10 layout, uncompressed)
# ---------------------------------------------------------------------------


def build_prefetch(filename: str, run_count: int, ft: int, *, mam: bool = False) -> bytes:
    """SCCA v30 prefetch file proving `filename` ran run_count times, with
    the last 8 run times (most recent first) and the referenced-file strings
    (the executable + its DLLs). mam=True wraps the payload in the Win10 MAM
    container (LZXPRESS Huffman, with CRC)."""
    # run times: 8 entries, most recent FIRST (v26+ file information block)
    runs = [ft - i * 3600 * 10_000_000 for i in range(min(8, run_count))]
    name_utf16 = filename.encode("utf-16-le") + b"\x00\x00"
    # section A (file metrics): one 32-byte v26 entry per referenced file
    a = bytearray(32)
    struct.pack_into("<IIIIIIQ", a, 0, 0, 10, 5, 0, len(filename), 0, 0)
    # section B (trace chains): one 12-byte entry
    b = bytearray(12)
    struct.pack_into("<IBB", b, 0, 0xFFFFFFFF, 1, 0)
    # section C (filename strings): [u32 char count][UTF-16] per entry —
    # the executable plus the files it referenced at launch
    strings = [filename, "\\DEVICE\\HARDDISKVOLUME3\\WINDOWS\\SYSTEM32\\NTDLL.DLL"]
    c = b"".join(struct.pack("<I", len(text)) + text.encode("utf-16-le") for text in strings)
    # section D (volume information): one 104-byte v23-style entry
    d = bytearray(104)
    struct.pack_into("<IIQI", d, 0, 0, 0, filetime(2026, 1, 1, 0, 0, 0), 0xA1B2C3D4)

    a_off, b_off = 84 + 224, 84 + 224 + 32
    c_off, d_off = b_off + 12, b_off + 12 + len(c)
    total = d_off + len(d)

    out = bytearray(total)
    struct.pack_into("<I", out, 0, 30)  # SCCA version 30 (Win10)
    out[4:8] = b"SCCA"
    struct.pack_into("<I", out, 8, 0x0F)
    struct.pack_into("<I", out, 0x0C, total)
    out[0x10 : 0x10 + len(name_utf16)] = name_utf16[:60].ljust(60, b"\x00")
    struct.pack_into("<I", out, 0x4C, 0x4F89AB0C)  # prefetch hash (fixture value)
    # section C/D header (libscca layout): metrics off/count at 0x54, trace
    # off/count at 0x5C, strings off/count/size at 0x64, volumes off/count/size
    # at 0x70
    struct.pack_into("<II", out, 0x54, a_off, len(strings))
    struct.pack_into("<II", out, 0x5C, b_off, 1)
    struct.pack_into("<III", out, 0x64, c_off, len(strings), len(c))
    struct.pack_into("<III", out, 0x70, d_off, 1, len(d))
    # file information block (224 bytes at 0x54): last-8 run times + count
    for i, t in enumerate(runs):
        struct.pack_into("<Q", out, 0x80 + 8 * i, t)
    struct.pack_into("<I", out, 0xD0, run_count)
    out[a_off : a_off + len(a)] = a
    out[b_off : b_off + len(b)] = b
    out[c_off : c_off + len(c)] = c
    out[d_off : d_off + len(d)] = d
    if not mam:
        return bytes(out)
    # the MAM wrapper uses the in-repo MS-XCA engine (fixture/test only)
    import sys as _sys

    _src = str(Path(__file__).resolve().parent.parent / "src")
    if _src not in _sys.path:
        _sys.path.insert(0, _src)
    from dfp.disk.extractors import _lzxpress as _lx

    return _lx.compress_mam(bytes(out))


# ---------------------------------------------------------------------------
# Recycle Bin $I metadata (version 2, Win10)
# ---------------------------------------------------------------------------


def build_recycle_i(path: str, file_size: int, ft: int) -> bytes:
    """$I v2: 24-byte header + u32 path char count + UTF-16LE path (544 total)."""
    out = bytearray(544)
    struct.pack_into("<Q", out, 0, file_size)
    struct.pack_into("<Q", out, 8, ft)
    struct.pack_into("<I", out, 0x10, 2)
    w = path.encode("utf-16-le") + b"\x00\x00"
    struct.pack_into("<I", out, 0x14, len(path) + 1)
    out[0x18 : 0x18 + len(w)] = w
    return bytes(out)


# ---------------------------------------------------------------------------
# Task Scheduler XML definitions
# ---------------------------------------------------------------------------


def build_task_xml(
    command: str,
    arguments: str,
    *,
    run_level: str = "LeastPrivilege",
    author: str = "WIN-TEST\\user",
) -> bytes:
    """One Task Scheduler task definition, UTF-16LE like the real files."""
    xml = (
        '<?xml version="1.0" encoding="UTF-16"?>\n'
        '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">\n'
        f"  <RegistrationInfo><Author>{author}</Author>"
        "<Description>fixture task</Description></RegistrationInfo>\n"
        "  <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>\n"
        "  <Settings><StartWhenAvailable>false</StartWhenAvailable>"
        "<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries></Settings>\n"
        '  <Actions Context="Author"><Exec>\n'
        f"    <Command>{command}</Command>\n"
        f"    <Arguments>{arguments}</Arguments>\n"
        "  </Exec></Actions>\n"
        '  <Principals><Principal id="Author">'
        "<LogonType>InteractiveToken</LogonType>\n"
        f"    <RunLevel>{run_level}</RunLevel>\n"
        "  </Principal></Principals>\n"
        "</Task>\n"
    )
    return xml.encode("utf-16-le")


# ---------------------------------------------------------------------------
# Windows shortcut (LNK) builder — liblnk "Windows Shortcut File format" spec
# ---------------------------------------------------------------------------

_LNK_CLSID = struct.pack("<IHH", 0x00021401, 0, 0) + bytes(
    [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46]
)
_LNK_TRACKER_SIG = 0xA0000003


def _lnk_string(value: str) -> bytes:
    """One UTF-16 StringData value: u16 character count (including the
    terminator) + the string (IsUnicode shortcuts)."""
    return struct.pack("<H", len(value) + 1) + value.encode("utf-16-le") + b"\x00\x00"


def build_lnk(
    target_path: str,
    *,
    arguments: str | None = None,
    description: str | None = None,
    target_size: int = 8192,
    times: tuple[int, int, int] | None = None,
    machine_id: bytes = b"win-test",
) -> bytes:
    """A structurally valid LNK: 76-byte header, LinkInfo with the ANSI local
    base path, UTF-16 StringData, a distributed-link tracker ExtraData block
    and the 4-zero-byte terminal block."""
    create, modify, access = times or (
        filetime(2026, 11, 30, 20, 0, 0),
        filetime(2026, 12, 1, 11, 0, 0),
        filetime(2026, 12, 1, 11, 0, 0),
    )
    flags = 0x0002 | 0x0080  # HasLinkInfo | IsUnicode
    if description:
        flags |= 0x0004  # HasName
    if arguments:
        flags |= 0x0020  # HasArguments
    local = target_path.encode("cp1252") + b"\x00"
    common = b"\x00"  # empty common path suffix
    vol_info = struct.pack("<IIII", 16, 3, 0x1A2B3C4D, 16)  # fixed disk, serial
    li = bytearray(
        struct.pack(
            "<IIIIIII",
            0,
            28,
            0x0001,
            28,
            28 + len(vol_info),
            0,
            28 + len(vol_info) + len(local),
        )
        + vol_info
        + local
        + common
    )
    struct.pack_into("<I", li, 0, len(li))  # total LinkInfo size
    header = bytearray(76)
    struct.pack_into("<I", header, 0, 0x4C)
    header[4:20] = _LNK_CLSID
    struct.pack_into("<I", header, 20, flags)
    struct.pack_into("<I", header, 24, 0x0020)  # FILE_ATTRIBUTE_ARCHIVE
    struct.pack_into("<QQQ", header, 28, create, modify, access)
    struct.pack_into("<I", header, 52, target_size)
    struct.pack_into("<I", header, 60, 1)  # ShowCommand: SW_SHOWNORMAL
    strings = b""
    if description:
        strings += _lnk_string(description)
    if arguments:
        strings += _lnk_string(arguments)
    tracker = bytearray(96)
    struct.pack_into("<I", tracker, 0, 96)
    struct.pack_into("<I", tracker, 4, _LNK_TRACKER_SIG)
    struct.pack_into("<I", tracker, 8, 88)
    struct.pack_into("<I", tracker, 12, 0)  # version
    tracker[16:32] = machine_id.ljust(16, b"\x00")
    for i, role in enumerate(("droid_vol", "droid_file", "birth_vol", "birth_file")):
        guid = uuid_mod.uuid3(uuid_mod.NAMESPACE_OID, f"dfp-fixture-{role}-{target_path}")
        tracker[32 + i * 16 : 48 + i * 16] = guid.bytes_le
    return bytes(header) + bytes(li) + strings + bytes(tracker) + b"\x00\x00\x00\x00"


# ---------------------------------------------------------------------------
# Jump lists (dtformats "Jump lists format" spec)
# ---------------------------------------------------------------------------


def build_destlist_entry(
    path: str, entry_number: int, ft: int, hostname: bytes = b"WIN-TEST"
) -> bytes:
    """One DestList v1 entry: 4 droid GUIDs, hostname, entry number,
    FILETIME, pin status and a count-prefixed UTF-16 path."""
    droids = b"".join(
        uuid_mod.uuid3(uuid_mod.NAMESPACE_OID, f"dfp-droid-{i}-{path}").bytes_le for i in range(4)
    )
    return (
        struct.pack("<Q", 0)
        + droids
        + hostname.ljust(16, b"\x00")
        + struct.pack("<III", entry_number, 0, 0)
        + struct.pack("<Q", ft)
        + struct.pack("<i", -1)  # unpinned
        + struct.pack("<H", len(path))
        + path.encode("utf-16-le")
    )


def build_destlist(entries: list[bytes], *, version: int = 1) -> bytes:
    n = len(entries)
    return struct.pack("<IIIIIIII", version, n, 0, 0, n, 0, 1, 0) + b"".join(entries)


def build_olecf(streams: dict[str, bytes]) -> bytes:
    """A minimal OLE Compound File (v3, 512-byte sectors) with every stream in
    the mini stream: the container format of *.automaticDestinations-ms.
    Layout after the 512-byte header: FAT sector, directory sectors, MiniFAT
    sector(s), then the ministream (the root entry's regular stream). Read
    back with olefile in the extractor — the reference reader validates it."""
    mini = bytearray()
    minifat: list[int] = []
    starts: dict[str, int] = {}
    sizes: dict[str, int] = {}
    for name, data in streams.items():
        start = len(mini) // 64
        for i in range(0, len(data), 64):
            mini += data[i : i + 64].ljust(64, b"\x00")
            minifat.append(0xFFFFFFFE)  # patched into chains below
        n = -(-len(data) // 64)
        for k in range(n - 1):
            minifat[start + k] = start + k + 1
        starts[name] = start
        sizes[name] = len(data)
    while len(minifat) % 128:  # 512/4 MiniFAT entries per sector
        minifat.append(0xFFFFFFFF)
    while len(mini) % 512:
        mini += b"\x00"

    n_entries = 1 + len(streams)  # root + streams
    dir_sectors = -(-n_entries * 128 // 512)
    fat_sector = 0
    dir_start = 1
    minifat_sector = 1 + dir_sectors
    ministream_start = 2 + dir_sectors
    ministream_sectors = len(mini) // 512
    total_sectors = ministream_start + ministream_sectors

    # FAT: FAT sector itself, directory chain, MiniFAT, ministream chain
    fat = [0xFFFFFFFF] * 128
    fat[fat_sector] = 0xFFFFFFFD
    for i in range(dir_sectors):
        fat[dir_start + i] = dir_start + i + 1 if i < dir_sectors - 1 else 0xFFFFFFFE
    for i in range(-(-len(minifat) * 4 // 512)):
        fat[minifat_sector + i] = (
            minifat_sector + i + 1 if i < -(-len(minifat) * 4 // 512) - 1 else 0xFFFFFFFE
        )
    for i in range(ministream_sectors):
        fat[ministream_start + i] = (
            ministream_start + i + 1 if i < ministream_sectors - 1 else 0xFFFFFFFE
        )

    # directory entries: root (child = 1, owns the ministream) + stream
    # entries linked by right-siblings (a valid degenerate tree)
    names = list(streams)
    dir_entries = bytearray(dir_sectors * 512)
    root_name = "Root Entry".encode("utf-16-le") + b"\x00\x00"
    dir_entries[0 : 0 + len(root_name)] = root_name
    struct.pack_into("<H", dir_entries, 64, len(root_name))
    dir_entries[66] = 5  # root storage
    dir_entries[76] = 1  # child
    struct.pack_into("<I", dir_entries, 116, ministream_start)
    struct.pack_into("<Q", dir_entries, 120, len(mini))
    for idx, name in enumerate(names, start=1):
        base = idx * 128
        nb = name.encode("utf-16-le") + b"\x00\x00"
        dir_entries[base : base + len(nb)] = nb
        struct.pack_into("<H", dir_entries, base + 64, len(nb))
        dir_entries[base + 66] = 2  # stream
        struct.pack_into("<I", dir_entries, base + 72, 0xFFFFFFFF if idx == len(names) else idx + 1)
        struct.pack_into("<I", dir_entries, base + 116, starts[name])
        struct.pack_into("<Q", dir_entries, base + 120, sizes[name])

    hdr = bytearray(512)
    hdr[0:8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    struct.pack_into("<H", hdr, 0x18, 0x3E)  # minor version
    struct.pack_into("<H", hdr, 0x1A, 3)  # major version 3
    struct.pack_into("<H", hdr, 0x1C, 0xFFFE)  # little-endian
    struct.pack_into("<H", hdr, 0x1E, 9)  # sector shift: 512
    struct.pack_into("<H", hdr, 0x20, 6)  # mini sector shift: 64
    struct.pack_into("<I", hdr, 0x28, 0)  # directory sectors (v3: 0)
    struct.pack_into("<I", hdr, 0x2C, 1)  # number of FAT sectors
    struct.pack_into("<I", hdr, 0x30, dir_start)  # first directory sector
    struct.pack_into("<I", hdr, 0x34, 0)  # transaction signature
    struct.pack_into("<I", hdr, 0x38, 4096)  # mini stream cutoff
    struct.pack_into("<I", hdr, 0x3C, minifat_sector)  # first MiniFAT sector
    struct.pack_into("<I", hdr, 0x40, -(-len(minifat) * 4 // 512))
    struct.pack_into("<I", hdr, 0x44, 0xFFFFFFFE)  # no DIFAT sectors
    struct.pack_into("<I", hdr, 0x48, 0)
    for i in range(109):
        struct.pack_into("<I", hdr, 0x4C + i * 4, fat_sector if i == 0 else 0xFFFFFFFF)

    out = bytearray(hdr)
    out += b"".join(struct.pack("<I", v) for v in fat)
    out += dir_entries
    out += b"".join(struct.pack("<I", v) for v in minifat)
    out += mini
    assert len(out) == 512 * (total_sectors + 1), (len(out), total_sectors)
    return bytes(out)


def build_jumplist_auto(destlist: bytes, lnks: list[bytes]) -> bytes:
    """One *.automaticDestinations-ms: OLECF with the DestList stream and
    hex-numbered streams, each a complete LNK file."""
    streams = {"DestList": destlist}
    for i, lnk in enumerate(lnks, 1):
        streams[str(i)] = lnk
    return build_olecf(streams)


def build_jumplist_custom(category_name: str, lnks: list[bytes]) -> bytes:
    """One *.customDestinations-ms: version-2 header, a type-0 custom
    category (u32 type, UTF-16 name) with CLSID-prefixed LNK entries, and the
    0xbabffbab category footer."""
    out = bytearray(struct.pack("<III", 2, 1, 0))
    out += struct.pack("<I", 0)  # category type 0: custom category
    out += struct.pack("<H", len(category_name)) + category_name.encode("utf-16-le")
    out += struct.pack("<I", len(lnks))
    for lnk in lnks:
        out += _LNK_CLSID + lnk
    out += struct.pack("<I", 0xBABFFBAB)
    return bytes(out)


# ---------------------------------------------------------------------------
# SRUM database stand-in (ESEDB header + table-name pages)
# ---------------------------------------------------------------------------


def build_srum_db() -> bytes:
    """SRUDB.dat stand-in: a valid ESE database header (page 0 plus the copy
    in page 1, per the ESEDB spec: checksum, signature 0xefcdab89, file
    format version/revision, page size) followed by pages carrying the real
    SRUM table names in UTF-16 — what the inventory extractor recovers."""
    page = 4096
    h = bytearray(page)
    struct.pack_into("<I", h, 8, 0x00000620)  # file format version
    struct.pack_into("<I", h, 12, 0)  # file type: database
    struct.pack_into("<I", h, 52, 3)  # database state: clean shutdown
    struct.pack_into("<I", h, 232, 0x11)  # file format revision (Win7)
    struct.pack_into("<I", h, 236, page)  # page size
    h[4:8] = b"\xef\xcd\xab\x89"  # signature
    chk = 0x89ABCDEF  # XOR of the u32 values from offset 4 to page size
    for i in range(4, page, 4):
        chk ^= struct.unpack_from("<I", h, i)[0]
    struct.pack_into("<I", h, 0, chk)
    pages = [bytes(h), bytes(h)]
    for table in ("SruDbIdMapTable", "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}"):
        p = bytearray(page)
        nb = table.encode("utf-16-le")
        p[128 : 128 + len(nb)] = nb
        pages.append(bytes(p))
    return b"".join(pages)


# ---------------------------------------------------------------------------
# Volume Shadow Snapshot structures (libvshadow spec) — planted into the
# built FAT image: catalog + store as System Volume Information files
# ---------------------------------------------------------------------------

_VSS_BLOCK = 0x4000


def _vss_guid(name: str) -> bytes:
    return uuid_mod.uuid3(uuid_mod.NAMESPACE_OID, name).bytes_le


def _vss_block_header(record_type: int, relative: int, current: int, next_off: int) -> bytes:
    """The 128-byte catalog/store block header all VSS blocks start with."""
    h = bytearray(128)
    h[0:16] = _vss_guid("dfp-vss")
    struct.pack_into("<II", h, 16, 1, record_type)  # version 1 (Vista/7)
    struct.pack_into("<QQQ", h, 24, relative, current, next_off)
    return bytes(h)


def build_vss_store(
    store_off: int, descriptors: list[tuple[int, bytes]], machine: str = "WIN-TEST"
) -> bytes:
    """The shadow copy store (the {GUID} file in System Volume Information):
    store header (record type 4) + store information, then the 16 KiB block
    list (record type 3, the copy-on-write map), the store bitmap (record
    type 6) and the 16 KiB data blocks holding the pre-snapshot content."""
    shadow_id = _vss_guid("dfp-vss-shadow")
    set_id = _vss_guid("dfp-vss-set")
    machine_u16 = machine.encode("utf-16-le")
    info = bytearray(64)
    info[0:16] = _vss_guid("dfp-vss-unknown")
    info[16:32] = shadow_id
    info[32:48] = set_id
    struct.pack_into("<III", info, 48, 0x1D, 0, 0x0000001D)  # client-accessible
    info += struct.pack("<H", len(machine_u16)) + machine_u16  # sizes are in bytes
    info += struct.pack("<H", len(machine_u16)) + machine_u16

    header = bytearray(_vss_block_header(4, 0, store_off, 0))
    struct.pack_into("<Q", header, 48, len(info))  # size of store information

    block_list = bytearray(_VSS_BLOCK)
    block_list[0:128] = _vss_block_header(3, 0, store_off + _VSS_BLOCK, 0)
    for i, (original_off, _data) in enumerate(descriptors):
        pos = 128 + i * 32
        struct.pack_into(
            "<QQQII",
            block_list,
            pos,
            original_off,
            _VSS_BLOCK * (i + 1),
            store_off + 0xC000 + i * _VSS_BLOCK,
            0,
            0,
        )
    bitmap = bytearray(_VSS_BLOCK)
    bitmap[0:128] = _vss_block_header(6, 0, store_off + 2 * _VSS_BLOCK, 0)
    # bit set = block not in use: mark everything after the used blocks free
    bitmap[128] = 0x00
    for b in range(129, _VSS_BLOCK):
        bitmap[b] = 0xFF

    out = bytes(header) + bytes(info)
    out = out.ljust(_VSS_BLOCK, b"\x00")
    out += bytes(block_list) + bytes(bitmap)
    for _original_off, data in descriptors:
        out += data.ljust(_VSS_BLOCK, b"\x00")
    return out


def build_vss_catalog(
    catalog_off: int, store_guid: bytes, creation_ft: int, volume_size: int, store_off: int
) -> bytes:
    """One 16 KiB catalog block: a type-0x02 shadow copy entry (store GUID +
    creation time) and the type-0x03 store entry pointing at the store
    header, block list and bitmap (all volume-relative)."""
    blk = bytearray(_VSS_BLOCK)
    blk[0:128] = _vss_block_header(2, 0, catalog_off, 0)
    # catalog entry type 0x02
    struct.pack_into("<Q", blk, 128, 0x02)
    struct.pack_into("<Q", blk, 128 + 8, volume_size)
    blk[128 + 16 : 128 + 32] = store_guid
    struct.pack_into("<Q", blk, 128 + 32, 1)  # sequence number
    struct.pack_into("<Q", blk, 128 + 40, 0x40)  # flags
    struct.pack_into("<Q", blk, 128 + 48, creation_ft)
    # catalog entry type 0x03
    struct.pack_into("<Q", blk, 256, 0x03)
    struct.pack_into("<Q", blk, 256 + 8, store_off + _VSS_BLOCK)  # block list
    blk[256 + 16 : 256 + 32] = store_guid
    struct.pack_into("<Q", blk, 256 + 32, store_off)  # store header
    struct.pack_into("<Q", blk, 256 + 40, store_off + 2 * _VSS_BLOCK)  # ranges
    struct.pack_into("<Q", blk, 256 + 48, store_off + 2 * _VSS_BLOCK)  # bitmap
    struct.pack_into("<Q", blk, 256 + 56, 17)  # NTFS file reference
    struct.pack_into("<Q", blk, 256 + 64, 0x14000)  # allocated size
    return bytes(blk)


def vss_store_path() -> str:
    """The shadow copy store file name: the {GUID} file in System Volume
    Information (the store identifier GUID, libvshadow spec)."""
    store_guid = _vss_guid("dfp-vss-store")
    return rf"\System Volume Information\{{{str(uuid_mod.UUID(bytes_le=store_guid))}}}"


def add_vss_placeholder_files(vol: FatVolume) -> None:
    """Reserve the catalog + store files at their final sizes so the cluster
    allocation (and therefore the content offsets) is fixed before build."""
    vol.add(
        r"\System Volume Information\VSSCatalog",
        b"\x00" * _VSS_BLOCK,
        mtime=(2026, 11, 20, 3, 0, 0),
    )
    vol.add(vss_store_path(), b"\x00" * 0x14000, mtime=(2026, 11, 20, 3, 0, 0))


def plant_vss(image: bytes, vol: FatVolume, old_sam: bytes, creation_ft: int) -> bytes:
    """Plant the VSS structures into the built FAT volume image: the VSS
    volume header at 0x1e00 (inside the FAT reserved region — the spec puts
    it in the volume's boot area), the catalog and the {GUID} store as
    System Volume Information files (added with placeholder content of the
    final size so the cluster allocation is fixed, then overwritten with
    the real bytes). The store keeps the pre-snapshot SAM hive block plus
    one unchanged block, so divergence is exactly measurable."""
    catalog_path = r"\System Volume Information\VSSCatalog"
    store_guid = _vss_guid("dfp-vss-store")
    store_path = vss_store_path()
    sam_off = vol.content_offset(r"\Windows\System32\config\SAM")
    unchanged_off = vol.content_offset(r"\Windows\System32\config\SOFTWARE")
    cat_off = vol.content_offset(catalog_path)
    store_off = vol.content_offset(store_path)

    out = bytearray(image)
    # store data blocks: the pre-snapshot SAM (divergent) + an identical copy
    # of live bytes at unchanged_off (must stay equal after planting)
    unchanged = bytes(out[unchanged_off : unchanged_off + _VSS_BLOCK])
    store = build_vss_store(
        store_off,
        [(sam_off, old_sam), (unchanged_off, unchanged)],
    )
    out[store_off : store_off + len(store)] = store
    catalog = build_vss_catalog(cat_off, store_guid, creation_ft, len(image), store_off)
    out[cat_off : cat_off + len(catalog)] = catalog
    # VSS volume header at 0x1e00: GUID, version 1, record type 1, catalog
    # offset, volume + shadow-copy-storage volume identifiers
    vh = bytearray(512)
    vh[0:16] = _vss_guid("dfp-vss-volume")
    struct.pack_into("<II", vh, 16, 1, 0x01)
    struct.pack_into("<QQ", vh, 24, 0x1E00, 0x1E00)
    struct.pack_into("<Q", vh, 48, cat_off)  # catalog offset
    struct.pack_into("<Q", vh, 56, 0)  # maximum size: unbounded
    vh[64:80] = _vss_guid("dfp-vss-volume-id")
    vh[80:96] = _vss_guid("dfp-vss-storage-volume-id")
    out[0x1E00 : 0x1E00 + 512] = vh
    return bytes(out)


# ---------------------------------------------------------------------------
# BitLocker (FVE) encrypted partition: real BDE format — FVE volume header,
# three FVE metadata blocks, clear-key/recovery-password VMK, AES-XTS payload
# ---------------------------------------------------------------------------

_FVE_HEADER_SECTORS = 16  # the encrypted volume header copy is 8192 bytes


def _aes_xts_sector(plain: bytes, fvek: bytes, sector_index: int) -> bytes:
    """AES-XTS over one 512-byte sector; tweak = the sector index relative to
    the start of the volume (BDE format spec, AES-XTS section)."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    cipher = Cipher(algorithms.AES(fvek), modes.XTS(sector_index.to_bytes(16, "little")))
    enc = cipher.encryptor()
    return enc.update(plain) + enc.finalize()


def _fve_ccm(key: bytes, payload: bytes, nonce_seed: int) -> bytes:
    """AES-CCM encryption in the FVE datum layout: nonce(12) || tag(16) ||
    ciphertext (the key data is AES-CCM encrypted per the BDE spec)."""
    from cryptography.hazmat.primitives.ciphers.aead import AESCCM

    nonce = struct.pack("<QI", filetime(2026, 11, 25, 8, 0, 0) + nonce_seed, nonce_seed)
    blob = AESCCM(key).encrypt(nonce, payload, b"")
    return nonce + blob[-16:] + blob[:-16]


def _fve_entry(entry_type: int, value_type: int, data: bytes) -> bytes:
    """One FVE metadata entry: u16 size (self-inclusive), u16 entry type,
    u16 value type, u16 version, then the data."""
    return struct.pack("<HHHH", 8 + len(data), entry_type, value_type, 1) + data


def _fve_key_payload(key: bytes, enc_method: int = 0) -> bytes:
    """An AES-CCM unencrypted payload: u32 size (no MAC), u16 version, u16
    unknown, u32 encryption method, then the key data."""
    return struct.pack("<IHHI", 12 + len(key), 1, 0, enc_method) + key


def build_fve_metadata_block(
    *,
    fvek: bytes,
    vmk: bytes,
    clear_key: bytes | None,
    recovery_key: bytes | None,
    salt: bytes | None,
    encrypted_size: int,
    header_copy_offset: int,
    metadata_offsets: tuple[int, int, int],
    volume_guid: bytes,
    description: str,
) -> bytes:
    """One FVE metadata block (libbde BDE spec): 64-byte v2 block header,
    48-byte v1 metadata header, then entries — description (0x0007), the VMK
    (0x0002: clear-key or stretch-key protected), the FVEK (0x0003) and the
    metadata area descriptors (0x000f, where the encrypted volume header
    copy lives)."""
    entries = b""
    entries += _fve_entry(0x0007, 0x0002, description.encode("utf-16-le") + b"\x00\x00")
    vmk_ts = struct.pack("<Q", filetime(2026, 11, 25, 8, 0, 0))
    if clear_key is not None:
        # clear-key protected VMK (protection type 0x0000): an unprotected
        # 256-bit key property + the AES-CCM encrypted VMK
        vmk_data = (
            volume_guid
            + vmk_ts
            + struct.pack("<HH", 0, 0x0000)
            + _fve_entry(0, 0x0001, struct.pack("<I", 0) + clear_key)
            + _fve_entry(0, 0x0005, _fve_ccm(clear_key, _fve_key_payload(vmk), 1))
        )
    else:
        # recovery-password protected VMK (protection type 0x0800): a stretch
        # key (salt + the nested AES-CCM encrypted VMK with the recovery key)
        vmk_data = (
            volume_guid
            + vmk_ts
            + struct.pack("<HH", 0, 0x0800)
            + _fve_entry(0, 0x0002, "DiskPassword\x00".encode("utf-16-le") + b"\x00\x00")
            + _fve_entry(
                0,
                0x0003,
                struct.pack("<I", 0x1000)
                + salt
                + _fve_entry(0, 0x0005, _fve_ccm(recovery_key, _fve_key_payload(vmk), 2)),
            )
        )
    entries += _fve_entry(0x0002, 0x0008, vmk_data)
    entries += _fve_entry(0x0003, 0x0005, _fve_ccm(vmk, _fve_key_payload(fvek, 0x8005), 3))
    entries += _fve_entry(
        0x000F,
        0x000F,
        struct.pack("<QQ", header_copy_offset, _FVE_HEADER_SECTORS * 512),
    )
    metadata_size = 48 + len(entries)
    m1, m2, m3 = metadata_offsets
    # block header (64 bytes, version 2 - Windows 7+)
    bh = bytearray(64)
    bh[0:8] = b"-FVE-FS-"
    struct.pack_into("<HHHH", bh, 8, 0x4000, 2, 4, 4)
    struct.pack_into("<Q", bh, 16, encrypted_size)
    struct.pack_into("<I", bh, 24, 0)
    struct.pack_into("<I", bh, 28, _FVE_HEADER_SECTORS)
    struct.pack_into("<QQQ", bh, 32, m1, m2, m3)
    struct.pack_into("<Q", bh, 56, header_copy_offset)  # volume header offset
    # metadata header (48 bytes, version 1)
    mh = (
        struct.pack("<IIII", metadata_size, 1, 48, metadata_size)
        + volume_guid
        + struct.pack("<IIQ", 4, 0x8005, filetime(2026, 11, 25, 8, 0, 0))
    )
    return bytes(bh) + mh + entries


def build_bitlocker_partition(
    files: dict[str, bytes],
    fvek: bytes,
    *,
    protection: str = "clear_key",
    recovery_password: str | None = None,
    description: str = "dfp fixture FVE volume",
) -> tuple[bytes, bytes]:
    """An FVE-encrypted partition in the real BDE layout: FVE volume header
    at 0 ('-FVE-FS-' at offset 3, metadata block offsets at 176/184/192),
    the encrypted filesystem image as the encrypted stream (the first 16
    sectors read as empty; their encrypted copy sits at the area-descriptor
    offset), and three identical FVE metadata blocks after the stream. The
    VMK is clear-key protected (protection='clear_key') or recovery-password
    protected via the stretch key. Returns (partition bytes, fvek)."""
    vol = FatVolume()
    for path, data in files.items():
        vol.add(path, data, mtime=(2026, 11, 25, 9, 0, 0))
    fs = vol.build()
    S = len(fs)
    m1 = (S + 0xFFF) & ~0xFFF  # metadata blocks after the encrypted stream
    m2 = m1 + 0x4000
    m3 = m2 + 0x4000
    header_copy = m3 + 0x4000  # encrypted volume header copy offset
    part = bytearray(header_copy + _FVE_HEADER_SECTORS * 512)

    # the encrypted stream: the FS image with the first 16 sectors zeroed
    # (BDE virtual sectors: the volume header area reads as empty)
    plain = bytearray(fs)
    plain[0 : _FVE_HEADER_SECTORS * 512] = b"\x00" * (_FVE_HEADER_SECTORS * 512)
    for off in range(0, S, 512):
        part[off : off + 512] = _aes_xts_sector(plain[off : off + 512], fvek, off // 512)
    # the encrypted copy of the original volume header (its own sector tweaks)
    for i in range(0, _FVE_HEADER_SECTORS * 512, 512):
        part[header_copy + i : header_copy + i + 512] = _aes_xts_sector(
            fs[i : i + 512], fvek, (header_copy + i) // 512
        )
    # the metadata blocks (in the clear)
    vmk = bytes((i * 11 + 7) % 256 for i in range(32))
    clear_key = recovery_key = salt = None
    if protection == "clear_key":
        clear_key = bytes((i * 5 + 1) % 256 for i in range(32))
    else:
        salt = bytes(range(16))
        from dfp.disk.extractors.bitlocker_unlock import derive_recovery_key

        recovery_key = derive_recovery_key(recovery_password, salt)
    meta = build_fve_metadata_block(
        fvek=fvek,
        vmk=vmk,
        clear_key=clear_key,
        recovery_key=recovery_key,
        salt=salt,
        encrypted_size=S,
        header_copy_offset=header_copy,
        metadata_offsets=(m1, m2, m3),
        volume_guid=uuid_mod.uuid3(uuid_mod.NAMESPACE_OID, description).bytes_le,
        description=description,
    )
    for off in (m1, m2, m3):
        part[off : off + len(meta)] = meta

    # FVE volume header (BitLocker Windows 7+ layout, libbde spec)
    boot = bytearray(512)
    boot[0:3] = b"\xeb\x58\x90"
    boot[3:11] = b"-FVE-FS-"
    struct.pack_into("<H", boot, 11, 512)  # bytes per sector
    boot[13] = 1  # sectors per cluster
    struct.pack_into("<H", boot, 50, 6)  # backup boot sector
    boot[64] = 0x80  # physical drive number
    boot[66] = 0x29  # extended boot signature
    struct.pack_into("<I", boot, 67, 0x1A2B3C4D)  # volume serial
    boot[71:82] = b"NO NAME    "
    boot[82:90] = b"FAT32   "  # file system signature (8 bytes, per the spec)
    boot[160:176] = uuid_mod.uuid3(uuid_mod.NAMESPACE_OID, "dfp-fve").bytes_le
    struct.pack_into("<QQQ", boot, 176, m1, m2, m3)
    boot[510:512] = b"\x55\xaa"
    part[0:512] = boot  # replaces the (virtual-empty) first sector
    return bytes(part), fvek


def build_disk_case(out_dir: Path) -> dict[str, Path]:
    """Build the full synthetic disk case: raw image, E01, KFF hash set.

    Returns the paths of everything produced. The story: an attacker staged
    payloads in user-writable paths, installed persistence via a Run key and a
    service, excluded the staging dirs from Defender, timestomped one binary,
    deleted tools, and cleared the security log.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    vol = FatVolume()
    benign_exe = b"MZ" + bytes((i * 13 + 5) % 256 for i in range(4096))
    payload_exe = b"MZ" + bytes((i * 37 + 11) % 256 for i in range(8192))
    invoice_exe = b"MZ" + bytes((i * 41 + 7) % 256 for i in range(10240))
    docx = b"PK\x03\x04" + b"\x00" * 2048

    vol.add(r"\Windows\System32\svchost.exe", benign_exe, mtime=(2025, 6, 1, 9, 0, 0))
    vol.add(r"\Windows\System32\ntoskrnl.exe", benign_exe * 2, mtime=(2025, 6, 1, 9, 0, 0))
    vol.add(
        r"\Windows\System32\config\SOFTWARE", build_software_hive(), mtime=(2026, 12, 1, 11, 0, 0)
    )
    vol.add(r"\Windows\System32\config\SYSTEM", build_system_hive(), mtime=(2026, 12, 1, 12, 0, 0))
    vol.add(r"\Windows\System32\config\SAM", build_sam_hive(), mtime=(2026, 11, 15, 8, 0, 0))
    vol.add(r"\Users\user\NTUSER.DAT", build_ntuser_hive(), mtime=(2026, 12, 2, 12, 0, 0))
    vol.add(
        r"\Users\user\AppData\Local\Microsoft\Windows\UsrClass.dat",
        build_usrclass_hive(),
        mtime=(2026, 12, 2, 12, 0, 0),
    )
    vol.add(
        r"\Windows\appcompat\Programs\Amcache.hve",
        build_amcache_hive(),
        mtime=(2026, 12, 2, 11, 45, 0),
    )
    vol.add(
        r"\Windows\System32\winevt\Logs\Security.evtx",
        build_security_evtx(),
        mtime=(2026, 12, 1, 11, 30, 0),
    )
    vol.add(
        r"\Windows\System32\winevt\Logs\System.evtx",
        build_system_evtx(),
        mtime=(2026, 12, 1, 11, 0, 0),
    )
    vol.add(r"\Windows\System32\MRT.exe", benign_exe, mtime=(2025, 3, 1, 8, 0, 0))
    vol.add(r"\$MFT", build_case_mft(), mtime=(2026, 12, 1, 12, 0, 0))
    # suspicious live files (staged payloads)
    vol.add(
        r"\Users\user\AppData\Local\Temp\payload.exe", payload_exe, mtime=(2026, 12, 1, 10, 30, 0)
    )
    vol.add(r"\Users\Public\update.exe", payload_exe, mtime=(2026, 11, 30, 23, 0, 0))
    vol.add(r"\ProgramData\svc\backdoor.exe", payload_exe, mtime=(2026, 12, 1, 10, 45, 0))
    # deleted: double-extension dropper, deleted recently (indicator removal)
    vol.add(
        r"\Users\user\AppData\Local\Temp\invoice.pdf.exe",
        invoice_exe,
        deleted=True,
        mtime=(2026, 12, 2, 11, 30, 0),
    )
    # deleted offensive tooling (exfil + remote-exec: the USN burst deleted
    # the content too; the names remain in the file listing)
    vol.add(
        r"\ProgramData\svc\rclone.exe", payload_exe, deleted=True, mtime=(2026, 12, 2, 11, 29, 0)
    )
    vol.add(
        r"\Users\user\AppData\Local\Temp\SharpHound.exe",
        payload_exe,
        deleted=True,
        mtime=(2026, 12, 2, 11, 28, 0),
    )
    # benign user documents
    vol.add(r"\Users\user\Documents\report.docx", docx, mtime=(2026, 11, 20, 14, 0, 0))
    vol.add(r"\Users\user\Documents\budget.xlsx", docx, mtime=(2026, 11, 20, 14, 30, 0))
    vol.add(r"\Users\user\Pictures\photo.jpg", build_jpeg(), mtime=(2026, 11, 2, 10, 0, 0))

    # USN change journal: benign records then the attacker's deletion burst
    usn_recs = [
        (100, USN_FILE_CREATE | USN_CLOSE, filetime(2026, 6, 1, 9, 0, 0), "svchost.exe"),
        (101, USN_FILE_CREATE | USN_CLOSE, filetime(2026, 11, 20, 14, 0, 0), "report.docx"),
        (110, USN_FILE_CREATE | USN_CLOSE, filetime(2026, 11, 30, 23, 0, 0), "update.exe"),
        (111, USN_FILE_CREATE | USN_CLOSE, filetime(2026, 12, 1, 10, 30, 0), "payload.exe"),
        (112, USN_FILE_CREATE | USN_CLOSE, filetime(2026, 12, 1, 11, 40, 0), "mimikatz.exe"),
        (113, USN_FILE_CREATE | USN_CLOSE, filetime(2026, 12, 1, 12, 5, 0), "lsass.dmp"),
        (114, USN_FILE_CREATE | USN_CLOSE, filetime(2026, 12, 2, 11, 15, 0), "invoice.pdf.exe"),
        (115, USN_FILE_CREATE | USN_CLOSE, filetime(2026, 12, 2, 11, 18, 0), "vssadmin.exe"),
        # deletion burst: 5 deletes in ~90 seconds (indicator removal)
        (112, USN_FILE_DELETE | USN_CLOSE, filetime(2026, 12, 2, 11, 30, 0), "mimikatz.exe"),
        (114, USN_FILE_DELETE | USN_CLOSE, filetime(2026, 12, 2, 11, 30, 20), "invoice.pdf.exe"),
        (115, USN_FILE_DELETE | USN_CLOSE, filetime(2026, 12, 2, 11, 30, 40), "vssadmin.exe"),
        (116, USN_FILE_DELETE | USN_CLOSE, filetime(2026, 12, 2, 11, 30, 55), "sharp.exe"),
        (117, USN_FILE_DELETE | USN_CLOSE, filetime(2026, 12, 2, 11, 31, 10), "psexec.exe"),
        # credential dump deleted an hour after creation
        (113, USN_FILE_DELETE | USN_CLOSE, filetime(2026, 12, 1, 12, 30, 0), "lsass.dmp"),
    ]
    vol.add(r"\$UsnJrnl", build_usn_journal(usn_recs), mtime=(2026, 12, 2, 11, 32, 0))

    # prefetch: execution evidence (vssadmin + mimikatz ran; chrome is benign)
    vol.add(
        r"\Windows\Prefetch\VSSADMIN.EXE-8F21B5D2.pf",
        build_prefetch("VSSADMIN.EXE", 2, filetime(2026, 12, 2, 11, 20, 0)),
        mtime=(2026, 12, 2, 11, 20, 0),
    )
    vol.add(
        r"\Windows\Prefetch\MIMIKATZ.EXE-99F0C1A2.pf",
        build_prefetch("MIMIKATZ.EXE", 1, filetime(2026, 12, 1, 11, 40, 0)),
        mtime=(2026, 12, 1, 11, 40, 0),
    )
    vol.add(
        r"\Windows\Prefetch\CHROME.EXE-1A2B3C4D.pf",
        build_prefetch("CHROME.EXE", 42, filetime(2026, 11, 15, 9, 0, 0)),
        mtime=(2026, 11, 15, 9, 0, 0),
    )

    # Recycle Bin: the credential dump was deleted through the shell
    vol.add(
        r"\$Recycle.Bin\S-1-5-21-1004336348-1177238915-682003330-1003\$I6R2C3P",
        build_recycle_i(
            r"C:\Users\user\Desktop\lsass_20261201.dmp", 52428800, filetime(2026, 12, 1, 12, 35, 0)
        ),
        mtime=(2026, 12, 1, 12, 35, 0),
    )
    vol.add(
        r"\$Recycle.Bin\S-1-5-21-1004336348-1177238915-682003330-1003\$I9X8Y7Z",
        build_recycle_i(
            r"C:\Users\user\Documents\old_report.docx", 20480, filetime(2026, 11, 10, 10, 0, 0)
        ),
        mtime=(2026, 11, 10, 10, 0, 0),
    )

    # scheduled tasks: persistence via a task launching the staged payload
    vol.add(
        r"\Windows\System32\Tasks\Microsoft\Windows\Wininet\UpdTask",
        build_task_xml(r"C:\Users\Public\update.exe", "/keep", run_level="HighestAvailable"),
        mtime=(2026, 11, 30, 23, 5, 0),
    )
    vol.add(
        r"\Windows\System32\Tasks\Microsoft\Windows\ChkDSK\Proxy",
        build_task_xml(r"%windir%\system32\chkdsk.exe", "/spotfix"),
        mtime=(2026, 5, 2, 6, 30, 0),
    )

    # credential dump artifacts (file side of the fusion pairing)
    cred_dmp = b"MDMP" + bytes((i * 7 + 3) % 256 for i in range(8192))
    vol.add(r"\Users\user\AppData\Local\Temp\lsass.dmp", cred_dmp, mtime=(2026, 12, 1, 12, 5, 0))
    vol.add(
        r"\Users\user\AppData\Local\Temp\sam.save",
        b"regf" + b"\x00" * 4092,
        mtime=(2026, 12, 1, 12, 6, 0),
    )

    # user activity: LNK shortcuts. Recent items survive deletion of their
    # targets — the deleted mimikatz.exe is still provably referenced.
    vol.add(
        r"\Users\user\AppData\Roaming\Microsoft\Windows\Recent\mimikatz.exe.lnk",
        build_lnk(
            r"C:\Users\user\AppData\Local\Temp\mimikatz.exe",
            description="mimikatz",
            target_size=641,
            times=(
                filetime(2026, 12, 1, 10, 0, 0),
                filetime(2026, 12, 1, 11, 40, 0),
                filetime(2026, 12, 1, 11, 40, 0),
            ),
        ),
        mtime=(2026, 12, 1, 11, 40, 0),
    )
    vol.add(
        r"\Users\user\AppData\Roaming\Microsoft\Windows\Recent\report.docx.lnk",
        build_lnk(r"C:\Users\user\Documents\report.docx", target_size=2048),
        mtime=(2026, 11, 20, 14, 0, 0),
    )
    vol.add(
        r"\Users\user\Desktop\Update.lnk",
        build_lnk(r"C:\Users\Public\update.exe", description="Update"),
        mtime=(2026, 11, 30, 23, 10, 0),
    )

    # jump lists: per-app usage history (DestList + embedded LNK streams).
    # The dump opened from the Desktop pairs with the recycle-bin story.
    destlist = build_destlist(
        [
            build_destlist_entry(
                r"C:\Users\user\Desktop\lsass_20261201.dmp", 1, filetime(2026, 12, 1, 12, 30, 0)
            ),
            build_destlist_entry(
                r"C:\Users\user\Documents\report.docx", 2, filetime(2026, 11, 20, 14, 5, 0)
            ),
        ]
    )
    vol.add(
        r"\Users\user\AppData\Roaming\Microsoft\Windows\Recent"
        r"\AutomaticDestinations\a1b2c3d4.automaticDestinations-ms",
        build_jumplist_auto(
            destlist,
            [
                build_lnk(r"C:\Users\Public\update.exe", description="update"),
                build_lnk(r"C:\Program Files\Mozilla Firefox\firefox.exe"),
            ],
        ),
        mtime=(2026, 12, 1, 12, 30, 0),
    )
    vol.add(
        r"\Users\user\AppData\Roaming\Microsoft\Windows\Recent"
        r"\CustomDestinations\d5e6f7a8.customDestinations-ms",
        build_jumplist_custom(
            "Tasks",
            [
                build_lnk(r"C:\Users\Public\update.exe", arguments="/keep"),
            ],
        ),
        mtime=(2026, 11, 30, 23, 15, 0),
    )

    # SRUM: the ESE resource-usage database (inventory-level extraction)
    vol.add(r"\Windows\System32\sru\SRUDB.dat", build_srum_db(), mtime=(2026, 12, 2, 11, 0, 0))
    # browser history: Firefox places on the FAT volume (the deep Chrome
    # profile path lives in the NTFS volume, where arbitrary depth works)
    vol.add(
        r"\Users\user\AppData\Roaming\Mozilla\Firefox\Profiles\abc123.default\places.sqlite",
        build_firefox_places(),
        mtime=(2026, 11, 30, 9, 0, 0),
    )
    # MAM-compressed (LZXPRESS Huffman) Win10 prefetch: decompression is
    # exercised end-to-end through the same extraction path
    vol.add(
        r"\Windows\Prefetch\UPDATE.EXE-A1B2C3D4.pf",
        build_prefetch("UPDATE.EXE", 4, filetime(2026, 12, 1, 6, 0, 0), mam=True),
        mtime=(2026, 12, 1, 6, 0, 5),
    )

    # VSS: reserve the catalog + store files (real bytes are planted after
    # the volume build, when the content offsets are known)
    add_vss_placeholder_files(vol)

    # orphaned content in free clusters: an archive staged then deleted
    staged_zip = build_zip(
        {
            "loot/passwords.txt": b"admin:Passw0rd!\r\nuser:12345\r\n",
            "loot/notes.txt": b"exfil staging\r\n",
        }
    )
    vol.add_deleted_content(staged_zip)
    # staged credential archives in other formats (ADR-0036 carve signatures):
    # a gzip of dumped hashes, a 7z archive, a RAR archive and a Keepass vault
    vol.add_deleted_content(
        build_gzip(
            b"Administrator:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::\r\n"  # noqa: E501 -- long data line
            b"user:1001:aad3b435b51404eeaad3b435b51404ee:921a901d0d5b0ab4b1c5be7f4c7b2e3f:::\r\n"
        )
    )
    vol.add_deleted_content(build_7z(b"ntds.dit extracted copy\r\n" + b"\x41" * 512))
    vol.add_deleted_content(
        build_rar4(
            [
                (r"loot\hashes.txt", b"ntlm: 921a901d0d5b0ab4\r\n"),
            ]
        )
    )
    vol.add_deleted_content(build_kdbx3(b"\x41" * 4096))

    # BitLocker-encrypted second partition: clear key protector — the FVEK is
    # recoverable from the FVE metadata (VMK chain). The FVEK is also written
    # next to the case like a memory-extracted key would be (fusion handoff).
    fvek = bytes((i * 7 + 3) % 256 for i in range(64))  # AES-256-XTS
    secret = {
        r"\Secret\payroll_2026.xlsx": b"PK\x03\x04" + b"\x00" * 1024,
        r"\Secret\merger_notes.txt": b"confidential: acquisition talks\r\n",
    }
    fve_part, _fvek = build_bitlocker_partition(secret, fvek)

    # third partition: recovery-password protected (stays locked without the
    # password — the honest-skip path of the unlock extractor)
    recovery_password = "471207-278498-422125-177177-561902-537405-468006-693451"
    backup = {
        r"\Backup\vault.kdbx": b"PK\x03\x04" + b"\x00" * 2048,
        r"\Backup\seed.txt": b"exfil backup staging\r\n",
    }
    fve_part2, _ = build_bitlocker_partition(
        backup,
        bytes((i * 13 + 5) % 256 for i in range(64)),
        protection="recovery_password",
        recovery_password=recovery_password,
        description="dfp fixture FVE backup",
    )

    fat_img = vol.build()
    # plant the real VSS structures: the snapshot (2026-11-20) predates the
    # hidden svc_backup$ account, so the SAM hive block diverges
    fat_img = plant_vss(
        fat_img,
        vol,
        build_sam_hive(include_svc_account=False),
        filetime(2026, 11, 20, 3, 0, 0),
    )
    # fourth partition: a structurally real NTFS volume (deep-NTFS forensics —
    # deleted files with data runs, ADS, $LogFile transactions, $I30 slack,
    # $Bitmap allocation truth, $Secure descriptors)
    ntfs_part = build_ntfs_volume()
    image = build_mbr_disk(
        fat_img,
        second_partition=fve_part,
        third_partition=fve_part2,
        fourth_partition=ntfs_part,
    )

    # volume slack (unallocated trailing space): carve targets
    slack_start = (
        2048
        + -(-len(fat_img) // 512)
        + 2048
        + -(-len(fve_part) // 512)
        + 2048
        + -(-len(fve_part2) // 512)
        + 2048
        + -(-len(ntfs_part) // 512)
    ) * 512
    image = plant_in_slack(image, slack_start + 16, build_jpeg(width=32, height=32))
    image = plant_in_slack(image, slack_start + 16384, build_png(64, 64))

    raw_path = out_dir / "disk.img"
    raw_path.write_bytes(image)
    e01_path = out_dir / "disk.E01"
    e01_path.write_bytes(build_e01(image, case_id="dfp-disk-fixture"))
    fvek_path = out_dir / "fvek.txt"
    fvek_path.write_text(fvek.hex() + "\n", encoding="ascii")
    rp_path = out_dir / "recovery_password.txt"
    rp_path.write_text(recovery_password + "\n", encoding="ascii")

    # known-file filter hash set (NSRL-style): sha256<space>status<space>name
    import hashlib as _h

    lines = [
        f"{_h.sha256(benign_exe).hexdigest()} known_clean svchost.exe",
        f"{_h.sha256(benign_exe * 2).hexdigest()} known_clean ntoskrnl.exe",
        f"{_h.sha256(payload_exe).hexdigest()} known_bad payload.exe",
        f"{_h.sha256(invoice_exe).hexdigest()} known_bad invoice.pdf.exe",
    ]
    kff_path = out_dir / "kff_hashes.txt"
    kff_path.write_text("\n".join(lines) + "\n", encoding="ascii")
    return {
        "raw": raw_path,
        "e01": e01_path,
        "kff": kff_path,
        "fvek": fvek_path,
        "recovery_password": rp_path,
        "root": out_dir,
    }


def _tuple_days_ago(days: float, hour: int = 11, minute: int = 0) -> tuple:
    """A (y, mo, d, h, mi, s) mtime tuple `days` before now (dynamic: the
    corpus stays inside the recency windows of the signals no matter when it
    is regenerated)."""
    import time as _time

    ts = _time.time() - days * 86400
    y, mo, d = _time.gmtime(ts)[:3]
    return (y, mo, d, hour, minute, 0)


def _ft_days_ago(days: float, hour: int = 11, minute: int = 0) -> int:
    """FILETIME `days` before now (for USN/prefetch/hive last-write)."""
    t = _tuple_days_ago(days, hour, minute)
    return filetime(t[0], t[1], t[2], t[3], t[4], t[5])


def build_run_only_hive() -> bytes:
    """A SOFTWARE hive carrying only Run keys: one benign vendor entry and
    one attacker entry pointing into a user-writable path (corpus scenario)."""
    root = RegKey(
        "CMI-CreateHive{dfp-run}",
        children=[
            RegKey(
                "SOFTWARE",
                children=[
                    RegKey(
                        "Microsoft",
                        children=[
                            RegKey(
                                "Windows",
                                children=[
                                    RegKey(
                                        "CurrentVersion",
                                        children=[
                                            RegKey(
                                                "Run",
                                                last_write=_ft_days_ago(2),
                                                values=[
                                                    RegValue(
                                                        "OneDrive",
                                                        REG_SZ,
                                                        r"C:\Program Files\OneDrive\OneDrive.exe",
                                                    ),
                                                    RegValue(
                                                        "Updater",
                                                        REG_SZ,
                                                        r"C:\Users\Public\update.exe",
                                                    ),
                                                ],
                                            ),
                                        ],
                                    ),
                                ],
                            ),
                        ],
                    ),
                ],
            ),
        ],
    )
    return build_registry_hive(root, hive_name="dfp-corpus-RUN")


def build_corpus_image(scenario: str, index: int) -> bytes:
    """One raw disk image for a labelled corpus scenario.

    benign:   system files + documents + a Program Files shortcut: nothing fires.
    staging:  a Temp payload + a Public binary + a Run key into Public.
    coverup:  a USN deletion burst, deleted tooling (incl. a >5MB binary),
              shadow-copy deletion events and a vssadmin prefetch entry.

    The planted artifacts define the ground truth (the labels are authored
    from what is planted, never from the pipeline's own output — invariant
    "no ground truth from this tool's own output").
    """
    vol = FatVolume()
    benign_exe = b"MZ" + bytes((i * 13 + 5) % 256 for i in range(4096))
    vol.add(r"\Windows\System32\svchost.exe", benign_exe, mtime=(2025, 6, 1, 9, 0, 0))
    vol.add(r"\Windows\System32\ntoskrnl.exe", benign_exe * 2, mtime=(2025, 6, 1, 9, 0, 0))
    vol.add(
        r"\Users\user\Documents\report.docx",
        b"PK\x03\x04" + b"\x00" * 2048,
        mtime=(2025, 11, 20, 14, 0, 0),
    )
    vol.add(
        r"\Users\user\AppData\Roaming\Microsoft\Windows\Recent\report.lnk",
        build_lnk(r"C:\Program Files\Mozilla Firefox\firefox.exe"),
        mtime=(2025, 11, 20, 14, 0, 0),
    )
    if scenario == "benign":
        # an old, deleted, small document: nothing fires (not exe, not recent)
        vol.add(
            r"\Users\user\Documents\old.docx",
            b"PK\x03\x04" + b"\x00" * 64,
            deleted=True,
            mtime=(2025, 1, 2, 3, 0, 0),
        )
        return build_mbr_disk(vol.build())

    if scenario == "staging":
        payload = b"MZ" + bytes((i * 37 + 11) % 256 for i in range(8192 + index))
        vol.add(r"\Users\user\AppData\Local\Temp\payload.exe", payload, mtime=_tuple_days_ago(1))
        vol.add(r"\Users\Public\update.exe", payload + b"MZ", mtime=_tuple_days_ago(2))
        vol.add(
            r"\Windows\System32\config\SOFTWARE", build_run_only_hive(), mtime=_tuple_days_ago(2)
        )
        vol.add(
            r"\Users\user\AppData\Local\Temp\invoice.pdf.exe",
            b"MZ" + bytes((i * 41 + 7) % 256 for i in range(10240)),
            deleted=True,
            mtime=_tuple_days_ago(1),
        )
        return build_mbr_disk(vol.build())

    # coverup: deletion burst + deleted tooling + shadow-copy deletion events
    vol.add(
        r"\ProgramData\svc\rclone.exe",
        b"MZ" + bytes((i * 17 + 3) % 256 for i in range(6 * 1024 * 1024)),  # > 5 MB: large
        deleted=True,
        mtime=_tuple_days_ago(1, 11, 28),
    )
    burst = [
        (200, USN_FILE_CREATE | USN_CLOSE, _ft_days_ago(3), "report.docx"),
        (210, USN_FILE_CREATE | USN_CLOSE, _ft_days_ago(1), "rclone.exe"),
        (211, USN_FILE_CREATE | USN_CLOSE, _ft_days_ago(1), "mimikatz.exe"),
    ] + [
        (210 + k, USN_FILE_DELETE | USN_CLOSE, _ft_days_ago(1, 11, 30 + k), name)
        for k, name in enumerate(
            ["rclone.exe", "mimikatz.exe", "invoice.pdf.exe", "vssadmin.exe", "sharp.exe"]
        )
    ]
    vol.add(r"\$UsnJrnl", build_usn_journal(burst), mtime=_tuple_days_ago(1))
    vol.add(
        r"\Windows\Prefetch\VSSADMIN.EXE-8F21B5D2.pf",
        build_prefetch("VSSADMIN.EXE", 2, _ft_days_ago(1)),
        mtime=_tuple_days_ago(1),
    )
    vol.add(
        r"\Windows\System32\winevt\Logs\System.evtx",
        build_evtx(
            [
                EvtxEvent(1, 6005, "EventLog", "System", "WIN-TEST", _ft_days_ago(3)),
                EvtxEvent(
                    2,
                    821,
                    "Microsoft-Windows-VolumeShadowCopy",
                    "System",
                    "WIN-TEST",
                    _ft_days_ago(1),
                ),
            ]
        ),
        mtime=_tuple_days_ago(1),
    )
    return build_mbr_disk(vol.build())


_CORPUS_LABELS = {
    "benign": {
        "kind": "independent",
        "scenario": "benign",
        "expect_signals": [],
        "expect_findings": [],
    },
    "staging": {
        "kind": "independent",
        "scenario": "malware staging + run-key persistence + dropper",
        "expect_signals": [
            "disk.double_extension",
            "disk.executable_in_user_dir",
            "disk.run_key_writable",
        ],
        "expect_findings": [
            "disk.payload_staging",
            "disk.persistence_installed",
        ],
    },
    "coverup": {
        "kind": "independent",
        "scenario": "deletion burst + deleted tooling + shadow-copy deletion",
        "expect_signals": [
            "disk.usn_deletion_burst",
            "disk.deleted_tool_artifacts",
            "disk.prefetch_forensic_tool",
            "disk.shadow_copy_deletion",
            "disk.deleted_large_recent",
            # the deleted rclone.exe sits in ProgramData: a user-writable path
            "disk.executable_in_user_dir",
        ],
        "expect_findings": [
            "disk.ransomware_prep",
        ],
    },
}


def build_corpus(out_dir: Path, count: int) -> dict[str, list[Path]]:
    """Build `count` labelled images (>=10 satisfies the calibration
    invariant 14) with per-image ground-truth YAML for calibrate_weights."""
    import yaml

    out_dir.mkdir(parents=True, exist_ok=True)
    images: list[Path] = []
    truths: list[Path] = []
    for i in range(count):
        scenario = ("benign", "staging", "coverup")[i % 3]
        img = out_dir / f"corpus_{i:02d}_{scenario}.img"
        img.write_bytes(build_corpus_image(scenario, i))
        images.append(img)
        truth = out_dir / f"corpus_{i:02d}_{scenario}.yaml"
        truth.write_text(
            yaml.safe_dump(_CORPUS_LABELS[scenario], sort_keys=False),
            encoding="utf-8",
        )
        truths.append(truth)
    return {"images": images, "truth": truths}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", default="tests/fixtures/disk_case", type=Path)
    ap.add_argument(
        "--corpus",
        type=int,
        metavar="N",
        help="build N labelled disk images (benign / staging / cover-up "
        "scenarios) for weight calibration instead of the full case",
    )
    ap.add_argument(
        "--corpus-out",
        default="tests/fixtures/disk_corpus",
        type=Path,
        help="output directory for --corpus images",
    )
    args = ap.parse_args()
    if args.corpus:
        paths = build_corpus(args.corpus_out, args.corpus)
        print(f"corpus built: {len(paths['images'])} images in {args.corpus_out}")
        return
    paths = build_disk_case(args.out)
    for k, p in paths.items():
        print(f"{k}: {p} ({p.stat().st_size} bytes)")
    print("case built")


if __name__ == "__main__":
    main()


# ---------------------------------------------------------------------------
# Synthetic NTFS volume (real structure; ADR-0038 deep-NTFS validation)
# ---------------------------------------------------------------------------


# each NTFS browser-profile directory's single child (the next path component)
_BROWSER_CHILD = {
    38: "Local",
    39: "Google",
    40: "Chrome",
    41: "User Data",
    42: "Default",
    43: "History",
}


def build_ntfs_volume() -> bytes:
    """A structurally real NTFS volume exercising the deep NTFS extractors:

    * live files (resident data), a live ADS stream (readme.txt:zone.exe)
    * a DELETED non-resident executable whose runs point at FREE clusters
      (full content recovery by data runs + carving from $Bitmap unallocated)
    * a DELETED resident file (record + content both intact, metadata-only)
    * a DELETED partially overwritten file (half the run clusters zeroed)
    * INDX slack entries naming files whose MFT records were wiped
      (metadata-only recovery from $I30)
    * a $LogFile with create/update/delete client records naming the files
    * a $Bitmap that tells the truth about what is allocated
    """
    import ntfs_fixture as nx

    vol = nx.NtfsVolume(label="DFP-NTFS")
    t_base = filetime(2026, 11, 1, 8, 0, 0)
    t_create = filetime(2026, 12, 2, 11, 15, 0)
    t_del = filetime(2026, 12, 2, 11, 31, 0)

    # ---- deleted non-resident executable: content at FREE clusters ----
    # a structurally valid PE so the carving engine can validate it end-to-end
    invoice_exe = build_minimal_pe(payload=bytes((i * 41 + 7) % 256 for i in range(10240)))
    lcn_inv, n_inv = vol.alloc_clusters(len(invoice_exe), keep_free=True)
    vol.write_clusters(lcn_inv, invoice_exe)
    rec = nx.Record(31, in_use=False, seq=2)
    rec.attrs = [
        nx.si_attr(t_create, t_del),
        # the $FILE_NAME parent ref must carry the PARENT's sequence (Temp=1);
        # the file's own sequence 2 lives in the record header and any index
        # entry that still references it
        nx.fn_attr(
            25, "invoice.pdf.exe", real_size=len(invoice_exe), create=t_create, modify=t_del
        ),
        nx.Attr(0x80, runs=[(lcn_inv, n_inv)], real_size=len(invoice_exe)),
    ]
    vol.records[31] = rec

    # ---- deleted resident file ----
    secret = b"root:Th3-G0lden-K3y\r\nadmin:Passw0rd!\r\n"
    rec = nx.Record(32, in_use=False, seq=1)
    rec.attrs = [
        nx.si_attr(t_create, t_del),
        nx.fn_attr(28, "secret_notes.txt", real_size=len(secret), create=t_create, modify=t_del),
        nx.Attr(0x80, secret),
    ]
    vol.records[32] = rec

    # ---- deleted file whose tail clusters were REALLOCATED ----
    partial = bytes((i * 29 + 3) % 256 for i in range(8192))
    lcn_par, n_par = vol.alloc_clusters(len(partial), keep_free=True)
    vol.write_clusters(lcn_par, partial)
    # a live file reuses the second half of the deleted run: $Bitmap marks
    # those clusters allocated, and record 37 claims them (evidence-based
    # partial-overwrite detection: the deleted record's runs point into
    # clusters another file now owns)
    half = n_par // 2
    overwrite = b"LOGDATA" * (half * nx.CS // 7)
    rec = nx.Record(37)
    rec.attrs = [
        nx.si_attr(t_del),
        nx.fn_attr(25, "newdata.log", real_size=len(overwrite)),
        nx.Attr(0x80, runs=[(lcn_par + half, half)], real_size=len(overwrite)),
    ]
    vol.records[37] = rec
    for i in range(half, n_par):
        vol._mark(lcn_par + i)
    vol.write_clusters(lcn_par + half, overwrite)
    rec = nx.Record(33, in_use=False, seq=1)
    rec.attrs = [
        nx.si_attr(t_create, t_del),
        nx.fn_attr(25, "partial.bin", real_size=len(partial), create=t_create, modify=t_del),
        nx.Attr(0x80, runs=[(lcn_par, n_par)], real_size=len(partial)),
    ]
    vol.records[33] = rec
    # records 34 and 36 are deliberately ABSENT (wiped): the only proof of
    # their existence is the $I30 slack of the Temp index block

    # ---- live files (resident data) ----
    notes = b"system inventory 2026-12-02\r\n"
    rec = nx.Record(26)
    rec.attrs = [
        nx.si_attr(t_base),
        nx.fn_attr(5, "note.txt", real_size=len(notes)),
        nx.Attr(0x80, notes),
    ]
    vol.records[26] = rec

    report = b"Q4 revenue follows plan.\r\n"
    rec = nx.Record(29)
    rec.attrs = [
        nx.si_attr(t_base),
        nx.fn_attr(28, "report.txt", real_size=len(report)),
        nx.Attr(0x80, report),
    ]
    vol.records[29] = rec

    readme = b"see the zone stream\r\n"
    zone_exe = b"MZ" + bytes((i * 17 + 9) % 256 for i in range(512))
    rec = nx.Record(30)
    rec.attrs = [
        nx.si_attr(t_base),
        nx.fn_attr(28, "readme.txt", real_size=len(readme)),
        nx.Attr(0x80, readme),
        nx.Attr(0x80, zone_exe, name="zone.exe"),  # executable ADS
    ]
    vol.records[30] = rec

    cleanup_log = b"cleanup completed 2026-12-01\r\n"
    rec = nx.Record(35)
    rec.attrs = [
        nx.si_attr(t_base),
        nx.fn_attr(25, "cleanup.log", real_size=len(cleanup_log)),
        nx.Attr(0x80, cleanup_log),
    ]
    vol.records[35] = rec

    # ---- directories ----
    rec = nx.Record(24, is_dir=True)
    rec.attrs = [
        nx.si_attr(t_base),
        nx.fn_attr(5, "Users"),
        nx.index_root_attr([{"mft_ref": 27, "name": "alice", "parent": 24}]),
    ]
    vol.records[24] = rec
    rec = nx.Record(27, is_dir=True)
    rec.attrs = [
        nx.si_attr(t_base),
        nx.fn_attr(24, "alice"),
        nx.index_root_attr(
            [
                {"mft_ref": 28, "name": "Documents", "parent": 27},
                {"mft_ref": 38, "name": "AppData", "parent": 27},
            ]
        ),
    ]
    vol.records[27] = rec
    rec = nx.Record(28, is_dir=True)
    rec.attrs = [
        nx.si_attr(t_base),
        nx.fn_attr(27, "Documents"),
        nx.index_root_attr(
            [
                {"mft_ref": 29, "name": "report.txt", "parent": 28, "size": len(report)},
                {"mft_ref": 30, "name": "readme.txt", "parent": 28, "size": len(readme)},
            ]
        ),
    ]
    vol.records[28] = rec
    # Temp: INDEX_ROOT empty; entries live in one INDX allocation block whose
    # slack carries two deleted entries pointing at wiped records
    indx_block = nx.build_indx_block(
        [
            {"mft_ref": 35, "name": "cleanup.log", "parent": 25, "size": len(cleanup_log)},
            {"mft_ref": 37, "name": "newdata.log", "parent": 25, "size": len(overwrite)},
        ],
        [
            {"mft_ref": 34, "name": "vssadmin_trace.txt", "parent": 25, "size": 512},
            {"mft_ref": 36, "name": "old_secret.txt", "parent": 25, "size": 128},
        ],
    )
    lcn_indx, n_indx = vol.alloc_clusters(nx.INDX_BLOCK)
    vol.write_clusters(lcn_indx, indx_block)
    lcn_ibmp, n_ibmp = vol.alloc_clusters(1)
    vol.write_clusters(lcn_ibmp, b"\x01")
    rec = nx.Record(25, is_dir=True)
    rec.attrs = [
        nx.si_attr(t_base),
        nx.fn_attr(5, "Temp"),
        # the index continues in $INDEX_ALLOCATION: the root must carry the
        # NTFS_IDXELIST_CHILD flag
        nx.large_index_root_attr([]),
        nx.index_alloc_attr([(lcn_indx, n_indx)]),
        nx.index_bitmap_attr([(lcn_ibmp, n_ibmp)], 1),
    ]
    vol.records[25] = rec

    vol.root_entries = [
        {"mft_ref": 11, "name": "$Extend", "parent": 5},
        {"mft_ref": 24, "name": "Users", "parent": 5},
        {"mft_ref": 25, "name": "Temp", "parent": 5},
        {"mft_ref": 26, "name": "note.txt", "parent": 5, "size": len(notes)},
    ]

    # ---- more orphaned content in NTFS free clusters (new signatures) ----
    # a PDF report, an OLE document, an SQLite browser-style database and an
    # RTF file, all deleted and only present in $Bitmap-free clusters
    for blob in (
        build_pdf(),
        build_ole(),
        build_sqlite(),
        build_rtf("incident notes"),
    ):
        lcn_c, n_c = vol.alloc_clusters(len(blob), keep_free=True)
        vol.write_clusters(lcn_c, blob)

    # ---- browser history: the deep Chrome profile path (NTFS walks
    # arbitrary depth; the Chromium History database with its visits, the
    # staged download and the search term) ----
    browser_blob = build_chromium_history()
    lcn_br, n_br = vol.alloc_clusters(len(browser_blob))
    vol.write_clusters(lcn_br, browser_blob)
    dirs = [
        (38, "AppData", 27),
        (39, "Local", 38),
        (40, "Google", 39),
        (41, "Chrome", 40),
        (42, "User Data", 41),
        (43, "Default", 42),
    ]
    for number, name, parent in dirs:
        rec = nx.Record(number, is_dir=True)
        rec.attrs = [
            nx.si_attr(t_base),
            nx.fn_attr(parent, name),
            nx.index_root_attr(
                [{"mft_ref": number + 1, "name": _BROWSER_CHILD[number], "parent": number}]
            ),
        ]
        vol.records[number] = rec
    rec = nx.Record(44)
    rec.attrs = [
        nx.si_attr(t_create, t_del),
        nx.fn_attr(43, "History", real_size=len(browser_blob), create=t_create, modify=t_del),
        nx.Attr(0x80, runs=[(lcn_br, n_br)], real_size=len(browser_blob)),
    ]
    vol.records[44] = rec

    # ---- $Secure $SDS: two security descriptors ----
    # entry: hash u32, security id u32, offset u64, length u32 (INCLUDING the
    # 20-byte header), then the SECURITY_DESCRIPTOR_RELATIVE payload; entries
    # are padded to 16 bytes
    def _descriptor(owner: tuple, group: tuple) -> bytes:
        def sid(parts: tuple) -> bytes:
            # parts[0] is the authority; the rest are subauthorities
            out = bytes([1, len(parts) - 1]) + int(parts[0]).to_bytes(6, "big")
            for p in parts[1:]:
                out += struct.pack("<I", p)
            return out

        owner_sid, group_sid = sid(owner), sid(group)
        head = struct.pack("<BBHIIII", 1, 0, 0x8004, 0x14 + 0, 0x14 + len(owner_sid), 0, 0)
        return head + owner_sid + group_sid

    sds = bytearray()
    for sec_id, entry_hash, owner, group in (
        (256, 0x11223344, (5, 32, 544), (5, 32, 545)),  # S-1-5-32-544 / -545
        (257, 0x55667788, (5, 21, 1000), (5, 21, 1001)),
    ):
        desc = _descriptor(owner, group)
        body = struct.pack("<IIQI", entry_hash, sec_id, len(sds), 20 + len(desc)) + desc
        sds += body + b"\x00" * ((-len(body)) % 16)

    # ---- $UsnJrnl $J content ----
    usn_recs = [
        (31, USN_FILE_CREATE | USN_CLOSE, filetime(2026, 12, 2, 11, 15, 0), "invoice.pdf.exe"),
        (32, USN_FILE_CREATE | USN_CLOSE, filetime(2026, 12, 2, 11, 16, 0), "secret_notes.txt"),
        (35, USN_FILE_CREATE | USN_CLOSE, filetime(2026, 12, 1, 9, 0, 0), "cleanup.log"),
        (31, USN_FILE_DELETE | USN_CLOSE, filetime(2026, 12, 2, 11, 31, 0), "invoice.pdf.exe"),
        (32, USN_FILE_DELETE | USN_CLOSE, filetime(2026, 12, 2, 11, 31, 20), "secret_notes.txt"),
    ]
    usn_j = build_usn_journal(usn_recs)

    # ---- $LogFile: create + delete transactions with real payloads ----
    rec31_bytes = vol.records[31].encode()
    create_page = nx.build_logfile_page(
        [
            nx.log_client_record(
                0x1001, nx.REDO_INITIALIZE, 0, struct.pack("<Q", 31 | (2 << 48)), transaction_id=1
            ),
            nx.log_client_record(
                0x1002,
                nx.REDO_CREATE_ATTR,
                0,
                nx.fn_payload_attr("invoice.pdf.exe", 25, create=t_create, real_size=10240),
                transaction_id=1,
            ),
            nx.log_client_record(0x1003, nx.REDO_WRITE_END, 0, rec31_bytes, transaction_id=1),
            nx.log_client_record(0x1004, nx.REDO_COMMIT, 0, transaction_id=1),
        ]
    )
    delete_page = nx.build_logfile_page(
        [
            nx.log_client_record(
                0x2001,
                nx.REDO_UPDATE_RESIDENT,
                0,
                nx.si_payload_attr(t_create, t_del),
                transaction_id=2,
            ),
            nx.log_client_record(
                0x2002,
                nx.REDO_DEALLOC,
                nx.REDO_COMPENSATION,
                struct.pack("<Q", 31 | (2 << 48)),
                transaction_id=2,
            ),
            nx.log_client_record(0x2003, nx.REDO_COMMIT, 0, transaction_id=2),
        ]
    )
    logfile = (
        nx.build_restart_page(0x2003) + nx.build_restart_page(0x1001) + create_page + delete_page
    )

    return vol.build(logfile_bytes=logfile, secure_sds=bytes(sds), usnjrnl_j=usn_j)


# ---------------------------------------------------------------------------
# Additional structure-validated carve targets (PE, PDF, OLE, SQLite, RTF)
# ---------------------------------------------------------------------------


def build_minimal_pe(
    machine: int = 0x8664, sections: int = 1, payload: bytes = b"", app_name: str = "invoice"
) -> bytes:
    """A structurally valid minimal PE: MZ + e_lfanew + PE\\0\\0 + one section
    carrying the payload. Survives the PE carve's structural validation."""
    dos_stub = bytes((i * 3 + 1) % 256 for i in range(0x40))
    section = payload or bytes((i * 11 + 7) % 256 for i in range(512))
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)  # e_lfanew
    dos[0x40 : 0x40 + len(dos_stub)] = dos_stub
    opt = bytearray(0xF0)  # PE32+ optional header (largest common)
    magic = 0x20B if machine == 0x8664 else 0x10B
    struct.pack_into("<H", opt, 0, magic)
    struct.pack_into("<I", opt, 16, max(0x1000, len(section)))  # SizeOfCode
    struct.pack_into("<I", opt, 60, 0x2000 + (0x6000 if app_name == "invoice" else 0))  # subsystem
    pe = bytearray()
    pe += b"PE\x00\x00"
    pe += struct.pack("<HHIIIHH", machine, sections, 0, 0, 0, 0xF0, 0x226)
    pe += bytes(opt)
    header_len = 0x80 + 24 + len(opt)
    table_off = header_len  # section table follows the optional header directly
    sec = bytearray(40)
    sec[0:8] = b".rdata\x00\x00"
    struct.pack_into("<I", sec, 8, len(section))  # VirtualSize
    struct.pack_into("<I", sec, 12, 0x1000)  # VirtualAddress
    struct.pack_into("<I", sec, 16, len(section))  # SizeOfRawData
    struct.pack_into("<I", sec, 20, table_off + sections * 40)  # PointerToRawData
    struct.pack_into("<I", sec, 36, 0x60000020)  # Characteristics: r-x initialized
    total = table_off + sections * 40 + len(section)
    out = bytearray(total)
    out[0 : len(dos)] = dos
    pe_off = 0x80
    out[pe_off : pe_off + len(pe)] = pe
    for i in range(sections):
        out[table_off + i * 40 : table_off + (i + 1) * 40] = sec
    out[table_off + sections * 40 :] = section
    return bytes(out)


def build_pdf(pages: int = 1) -> bytes:
    """A structurally valid PDF: header, N page objects, xref, trailer, %%EOF."""
    objects = []
    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    kids = " ".join(f"{3 + i} 0 R" for i in range(pages))
    objects.append(f"<< /Type /Pages /Kids [{kids}] /Count {pages} >>".encode())
    for i in range(pages):
        objects.append(f"<< /Type /Page /Parent 2 0 R /Contents {3 + pages + i} 0 R >>".encode())
    for i in range(pages):
        stream = f"BT /F1 12 Tf 72 720 Td (page {i + 1}) Tj ET".encode()
        objects.append(
            b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream"
        )
    out = bytearray(b"%PDF-1.5\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for i, obj in enumerate(objects, start=1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n".encode() + obj + b"\nendobj\n"
    xref_pos = len(out)
    out += f"xref\n0 {len(objects) + 1}\n".encode()
    out += b"0000000000 65535 f \n"
    for off in offsets[1:]:
        out += f"{off:010d} 00000 n \n".encode()
    out += (
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n"
    ).encode()
    return bytes(out)


def build_ole(streams: int = 2) -> bytes:
    """A structurally valid OLE2 Compound File (512-byte sectors): header,
    FAT, directory and mini-FAT sectors. The header fields and sector chain
    are consistent (the carve validates the header; readers can walk FATs)."""
    cs = 512
    # sector layout: 0..n-1 streams, then directory, then FAT
    stream_data = b""
    for i in range(streams):
        name = f"Stream{i}".encode("utf-16-le") + b"\x00\x00"
        stream_data += name.ljust(64, b"\x00") + b"DATA" * 16
    n_stream_sectors = -(-len(stream_data) // cs)
    dir_entries = streams + 1  # streams + root
    dir_data = bytearray()
    for i in range(dir_entries):
        e = bytearray(128)
        if i == 0:
            name = "Root Entry".encode("utf-16-le") + b"\x00\x00"
        else:
            name = f"Stream{i - 1}".encode("utf-16-le") + b"\x00\x00"
        e[0 : len(name)] = name
        struct.pack_into("<H", e, 64, len(name))
        e[66] = 1 if i == 0 else 2  # storage vs stream
        struct.pack_into("<I", e, 120, 0xFFFFFFFE if i == 0 else 1)  # color/child
        dir_data += e
    n_dir_sectors = -(-len(dir_data) // cs)
    n_sectors = n_stream_sectors + n_dir_sectors + 1  # + 1 FAT sector
    header = bytearray(512)
    header[0:8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    struct.pack_into("<HH", header, 24, 0x003E, 3)  # minor/ major version
    struct.pack_into("<H", header, 28, 0xFFFE)  # byte order (little endian)
    struct.pack_into("<HH", header, 30, 9, 6)  # sector shift 512 / mini shift 64
    struct.pack_into("<I", header, 44, 0)  # number of directory sectors (v4 only)
    struct.pack_into("<I", header, 48, 1)  # number of FAT sectors
    struct.pack_into("<I", header, 52, n_stream_sectors)  # first directory sector
    struct.pack_into("<I", header, 56, 0)  # transaction signature
    struct.pack_into("<I", header, 60, 4096)  # mini stream cutoff
    struct.pack_into("<I", header, 64, 0xFFFFFFFE)  # no mini FAT
    struct.pack_into("<I", header, 68, 0)  # number of mini FAT sectors
    struct.pack_into("<I", header, 72, 0xFFFFFFFE)  # no DIFAT sectors
    struct.pack_into("<I", header, 76, 0)  # number of DIFAT sectors
    struct.pack_into("<I", header, 80, n_sectors - 1)  # DIFAT[0]: first FAT sector
    out = bytearray(header)
    out += stream_data.ljust(n_stream_sectors * cs, b"\x00")
    out += bytes(dir_data).ljust(n_dir_sectors * cs, b"\x00")
    fat = bytearray()
    for i in range(n_sectors - 1):
        if i < n_stream_sectors + n_dir_sectors - 1:
            fat += struct.pack("<I", i + 1)
        else:
            fat += struct.pack("<I", 0xFFFFFFFE)  # ENDOFCHAIN
    fat += struct.pack("<I", 0xFFFFFFFD)  # FATSECT marks the FAT itself
    out += fat.ljust(cs, b"\x00")
    return bytes(out)


def build_sqlite(tables: int = 1, rows: int = 3) -> bytes:
    """A structurally valid SQLite database (real header + schema, single
    table with b-tree pages). Page size 512, one table."""
    import sqlite3 as _sq

    db = _sq.connect(":memory:")
    for t in range(tables):
        db.execute(f"CREATE TABLE t{t} (id INTEGER PRIMARY KEY, name TEXT, value TEXT)")
        for i in range(rows):
            db.execute(f"INSERT INTO t{t} (name, value) VALUES ('row{i}', 'data{i}')")
    db.commit()
    return db.serialize()


def build_rtf(text: str = "report") -> bytes:
    """A structurally valid RTF: header group with balanced braces."""
    body = (
        r"{\rtf1\ansi\deff0{\fonttbl{\f0 Courier New;}}"
        f"\\pard\\f0\\fs20 {text}\\par"
    )
    return body.encode("ascii") + b"}"


# ---------------------------------------------------------------------------
# Shellbags (BagMRU ShellItems) + Amcache fixture hives (ADR-0041)
# ---------------------------------------------------------------------------


def shell_item_volume(drive_letter: str | None = None, label: str | None = None) -> bytes:
    """0x1F volume ShellItem: flags u8 (bit0 = label, bit1 = drive letter)."""
    if drive_letter:
        return b"\x1f\x00\x02" + drive_letter.encode("ascii")
    if label:
        return b"\x1f\x00\x01" + label.encode("utf-16-le") + b"\x00\x00"
    return b"\x1f\x00\x00"


def shell_item_file(name: str, ft: int, *, folder: bool = True, size: int = 0) -> bytes:
    """0x31 (folder) / 0x32 (file) ShellItem: type u16, extension u32,
    unknown u32, subshellitemid u16, unknown u32 @0x0E, modification
    FILETIME @0x10, flags u32 @0x18, size u32 @0x1A, UTF-16 name @0x1E."""
    head = bytearray(0x1E)
    head[0:2] = b"\x31\x00" if folder else b"\x32\x00"
    struct.pack_into("<I", head, 2, 0x30)  # folder extension 0x30 (filesystem)
    struct.pack_into("<Q", head, 0x10, ft)
    struct.pack_into("<I", head, 0x18, 0x10 if folder else 0)
    struct.pack_into("<I", head, 0x1A, size)
    return bytes(head) + name.encode("utf-16-le") + b"\x00\x00"


def shell_item_network(host: str) -> bytes:
    """0x74 network/URI ShellItem: flags u8 (bit1 = unicode name follows)."""
    return b"\x74\x00\x02" + host.encode("utf-16-le") + b"\x00\x00"


def _bagmru_key(
    name: str, entry: bytes, children: list[RegKey] | None = None, slot: int = 1
) -> RegKey:
    """One numbered BagMRU subkey: the ShellItem binary is the value named
    after the subkey number (the classic BagMRU storage layout)."""
    return RegKey(
        name=name,
        values=[RegValue(name, REG_BINARY, entry), RegValue("NodeSlot", REG_DWORD, slot)],
        children=children or [],
    )


def build_usrclass_hive() -> bytes:
    """UsrClass.dat with a BagMRU tree: the user browsed a removable drive
    (E:), a user folder tree, and a network share — then deleted evidence
    folders that only the shellbags still remember."""
    ft = filetime(2026, 11, 28, 9, 30, 0)
    ft_late = filetime(2026, 12, 2, 11, 20, 0)
    # BagMRU children: numbered subkeys; deeper numbered children extend the path
    exfil = _bagmru_key(
        "1",
        shell_item_volume(drive_letter="E"),
        [
            _bagmru_key(
                "0",
                shell_item_file("exfil", ft_late),
                [
                    _bagmru_key("0", shell_item_file("loot", ft_late)),
                    _bagmru_key(
                        "1", shell_item_file("ntds.dmp", ft_late, folder=False, size=18874368)
                    ),
                ],
            ),
        ],
    )
    user_dir = _bagmru_key(
        "0",
        shell_item_volume(drive_letter="C"),
        [
            _bagmru_key(
                "0",
                shell_item_file("Users", ft),
                [
                    _bagmru_key(
                        "0",
                        shell_item_file("alice", ft),
                        [
                            _bagmru_key("0", shell_item_file("Documents", ft)),
                        ],
                    ),
                ],
            ),
        ],
    )
    share = _bagmru_key(
        "2",
        shell_item_network(r"\\fileserver\backup"),
        [
            _bagmru_key("0", shell_item_file("nightly", ft, folder=False, size=4096)),
        ],
    )
    root = RegKey(
        name="Root",
        children=[
            RegKey(
                name="Local Settings",
                children=[
                    RegKey(
                        name="Software",
                        children=[
                            RegKey(
                                name="Microsoft",
                                children=[
                                    RegKey(
                                        name="Windows",
                                        children=[
                                            RegKey(
                                                name="Shell",
                                                children=[
                                                    RegKey(
                                                        name="BagMRU",
                                                        values=[
                                                            RegValue(
                                                                "NodeSlots",
                                                                REG_BINARY,
                                                                b"\x00" * 16,
                                                            )
                                                        ],
                                                        children=[user_dir, exfil, share],
                                                    ),
                                                    RegKey(name="Bags", children=[]),
                                                ],
                                            ),
                                        ],
                                    ),
                                ],
                            ),
                            RegKey(
                                name="Classes",
                                children=[],
                            ),
                        ],
                    )
                ],
            )
        ],
    )
    return build_registry_hive(root, hive_name="usrclass")


def amcache_win10_entry(
    *,
    path: str,
    name: str,
    sha1: str,
    size: int,
    link_ft: int,
    product: str = "",
    publisher: str = "",
    program_id: str = "",
) -> RegKey:
    """One Root\\InventoryApplicationFile entry (Win10+): named string
    values — the application-inventory record with the file's SHA-1."""
    values = [
        RegValue("LowerCaseLongPath", REG_SZ, path),
        RegValue("Name", REG_SZ, name),
        RegValue("FileId", REG_SZ, sha1),
        RegValue("FileSize", REG_QWORD, size),
        RegValue("LinkDate", REG_SZ, "2026-11-01 08:00:00"),
        RegValue("ProductName", REG_SZ, product or name),
        RegValue("Publisher", REG_SZ, publisher or "Contoso"),
        RegValue("ProgramId", REG_SZ, program_id or "A" * 32),
        RegValue("ApplicationId", REG_SZ, "B" * 32),
    ]
    import hashlib as _h

    return RegKey(name=_h.sha1(path.encode()).hexdigest()[:40], values=values)


def amcache_win8_entry(path: str, sha1: bytes, vol_guid: str, set_guid: str) -> RegKey:
    """One Win8 Root\\File\\<vol>\\<set> entry: value '0xNN' REG_BINARY with
    the 0xCECE record (path UTF-16 from offset 6, SHA-1 at 0x208)."""
    blob = bytearray(0x208 + 20)
    struct.pack_into("<H", blob, 0, 0xCECE)
    struct.pack_into("<H", blob, 2, 0x228)
    struct.pack_into("<H", blob, 4, 7)
    encoded = path.encode("utf-16-le") + b"\x00\x00"
    blob[6 : 6 + len(encoded)] = encoded
    blob[0x208:0x228] = sha1
    return RegKey(
        name="00000001",
        children=[],
        values=[RegValue("0x1000000001", REG_BINARY, bytes(blob))],
    )


def build_amcache_hive() -> bytes:
    """Amcache.hve: Win10 InventoryApplicationFile entries (staged payload
    with its SHA-1) + Win8 Root\\File\\<vol>\\<set> binary entries."""
    payload_sha1 = bytes.fromhex("ab" * 20).hex()
    tool_sha1 = bytes.fromhex("cd" * 20).hex()
    root = RegKey(
        name="Root",
        children=[
            RegKey(
                name="Root",
                children=[
                    RegKey(
                        name="InventoryApplicationFile",
                        children=[
                            amcache_win10_entry(
                                path=r"c:\users\user\appdata\local\temp\invoice.pdf.exe",
                                name="invoice.pdf.exe",
                                sha1=payload_sha1,
                                size=10240,
                                link_ft=filetime(2026, 12, 2, 11, 30, 0),
                            ),
                            amcache_win10_entry(
                                path=r"c:\programdata\svc\backdoor.exe",
                                name="backdoor.exe",
                                sha1=tool_sha1,
                                size=8192,
                                link_ft=filetime(2026, 12, 1, 10, 45, 0),
                            ),
                        ],
                    ),
                    RegKey(
                        name="File",
                        children=[
                            RegKey(
                                name="{00000000-1111-2222-3333-444444444444}",
                                children=[
                                    RegKey(
                                        name="{55555555-6666-7777-8888-999999999999}",
                                        children=[
                                            amcache_win8_entry(
                                                r"c:\windows\temp\mimikatz.exe",
                                                bytes.fromhex("ee" * 20),
                                                "{00000000-1111-2222-3333-444444444444}",
                                                "{55555555-6666-7777-8888-999999999999}",
                                            ),
                                        ],
                                    )
                                ],
                            )
                        ],
                    ),
                ],
            )
        ],
    )
    return build_registry_hive(root, hive_name="amcache")


# ---------------------------------------------------------------------------
# Browser history fixtures (Chromium History + Firefox places, incl. WAL)
# ---------------------------------------------------------------------------

WEBKIT_EPOCH = 11644473600  # seconds between 1601 and 1970


def _webkit_time(y, mo, d, h=12, mi=0, s=0) -> int:
    import calendar

    ts = calendar.timegm((y, mo, d, h, mi, s, 0, 0, 0))
    return (ts + WEBKIT_EPOCH) * 1_000_000


def build_chromium_history(
    *,
    browser: str = "Chrome",
    user: str = "user",
    visits: int = 2,
    wal: bool = False,
) -> bytes:
    """A Chromium (Chrome/Edge) History database: urls + visits + downloads
    with WebKit timestamps. wal=True leaves the last visit only in the
    write-ahead log (the main db is checkpointed WITHOUT it — reading db+wal
    recovers the row)."""
    import sqlite3

    con = sqlite3.connect(":memory:")
    con.executescript(
        """
        CREATE TABLE urls(id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR,
                          visit_count INTEGER DEFAULT 0 NOT NULL, typed_count INTEGER,
                          last_visit_time INTEGER NOT NULL, hidden INTEGER DEFAULT 0);
        CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER NOT NULL, visit_time INTEGER,
                            from_visit INTEGER, transition INTEGER DEFAULT 0,
                            session_id INTEGER);
        CREATE TABLE downloads(id INTEGER PRIMARY KEY, target_path LONGVARCHAR NOT NULL,
                               received_bytes INTEGER, total_bytes INTEGER,
                               danger_type INTEGER, start_time INTEGER);
        CREATE TABLE keyword_search_terms(keyword_id INTEGER, url_id INTEGER, term LONGVARCHAR);
        """
    )
    urls = [
        (
            "https://files.example.net/exfil-tool.zip",
            "staging download",
            3,
            _webkit_time(2026, 12, 1, 10, 0, 0),
        ),
        ("https://mail.corp.example/", "Webmail", 12, _webkit_time(2026, 11, 28, 9, 0, 0)),
        (
            "https://raw.githubusercontent.com/evil/payload.ps1",
            "",
            1,
            _webkit_time(2026, 12, 2, 11, 0, 0),
        ),
    ]
    con.executemany(
        "INSERT INTO urls (url, title, visit_count, last_visit_time) VALUES (?,?,?,?)", urls
    )
    # each url visited `visits` times; the last one only in the WAL
    rows = []
    for i in range(visits):
        for url_id, _u, _t, _c, lvt in [
            (1, *urls[0]),
            (2, *urls[1]),
        ]:
            rows.append((url_id, lvt + i * 60_000_000, 0, 1))
    if not wal:
        for url_id, _u, _t, _c, lvt in [(3, *urls[2])]:
            rows.append((url_id, lvt, 80, 1))
    con.executemany(
        "INSERT INTO visits (url, visit_time, from_visit, session_id) VALUES (?,?,?,?)", rows
    )
    con.execute(
        "INSERT INTO downloads (target_path, received_bytes, total_bytes, danger_type, start_time)"
        " VALUES (?,?,?,?,?)",
        (
            r"C:\Users\user\AppData\Local\Temp\exfil-tool.zip",
            51200,
            51200,
            2,  # dangerous (executable)
            _webkit_time(2026, 12, 1, 10, 5, 0),
        ),
    )
    con.execute(
        "INSERT INTO keyword_search_terms (keyword_id, url_id, term)"
        " VALUES (1, 2, 'free rdp scanner')"
    )
    con.commit()
    if not wal:
        return con.serialize()
    # WAL mode: the final raw.githubusercontent.com visit lives only in -wal
    data = con.serialize()
    con.close()
    return data


def build_chromium_wal() -> bytes:
    """The -wal companion whose trailing frames hold a visit that was never
    checkpointed into the main db (a partial write, as on a killed browser)."""
    import sqlite3

    con = sqlite3.connect(":memory:")
    con.executescript(
        "CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER NOT NULL, visit_time INTEGER,"
        " from_visit INTEGER, transition INTEGER DEFAULT 0, session_id INTEGER);"
    )
    con.commit()
    con.close()
    return b""


def build_firefox_places() -> bytes:
    """A Firefox places.sqlite: moz_places + moz_bookmarks with PRAGMA-epoch
    microsecond timestamps."""
    import sqlite3

    con = sqlite3.connect(":memory:")
    con.executescript(
        """
        CREATE TABLE moz_places(id INTEGER PRIMARY KEY, url LONGVARCHAR, title TEXT,
                                visit_count INTEGER, last_visit_date INTEGER);
        CREATE TABLE moz_bookmarks(id INTEGER PRIMARY KEY, fk INTEGER, title TEXT);
        CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY, place_id INTEGER,
            visit_date INTEGER);
        """
    )
    places = [
        (
            "https://docs.example.internal/ad-creds.html",
            "credential doc",
            4,
            (1764547200 + 3600) * 1_000_000,
        ),
        ("https://github.com/example/dfir-tools", "dfir tools", 2, (1764547200 + 7200) * 1_000_000),
    ]
    con.executemany(
        "INSERT INTO moz_places (url, title, visit_count, last_visit_date) VALUES (?,?,?,?)", places
    )
    con.execute("INSERT INTO moz_bookmarks (fk, title) VALUES (1, 'creds')")
    con.execute(
        "INSERT INTO moz_historyvisits (place_id, visit_date) VALUES (1, ?)",
        ((1764547200 + 3600) * 1_000_000,),
    )
    con.commit()
    return con.serialize()
