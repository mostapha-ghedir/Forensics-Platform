"""Synthetic NTFS volume builder for the dfp disk pack (fixture-only code).

Builds a structurally real NTFS volume from scratch in pure Python — no real
evidence, no third-party binaries (invariant 11). Every on-disk structure
follows the documented layouts so both pytsk3 (the reference filesystem
engine) and the pack's own deep parsers can read it back:

  * boot sector with a valid BPB ($MFT/$MFTMirr LCNs, cluster geometry)
  * $MFT with 1024-byte records, USA fixups, sequence numbers, attributes:
    resident + non-resident $DATA with data runs, named $DATA streams (ADS),
    $INDEX_ROOT / $INDEX_ALLOCATION / $INDEX_BITMAP ($I30)
  * $Bitmap: a real allocated/free cluster map (deleted content stays free)
  * $LogFile: two RSTR restart pages + RCRD record pages containing
    InitializeFileRecordSegment / CreateAttribute /
    WriteEndOfFileRecordSegment / CommitTransaction /
    DeallocateFileRecordSegment / CompensationLogRecord client entries
  * $Secure: $SDS entries + $SDH/$SII named index roots
  * $Extend/$UsnJrnl with the $J/$Max named streams
  * an INDX index block carrying deleted entries in its slack (after the
    END marker) that point at zeroed MFT records — metadata-only recovery

The scenario lives in make_disk_fixtures.build_ntfs_volume (this module is
the structural toolkit).
"""

from __future__ import annotations

import calendar
import math
import struct

CS = 512  # bytes per cluster
VOLUME_CLUSTERS = 4096  # 2 MiB volume
MFT_RECORD = 1024
INDX_BLOCK = 4096
CLUSTERS_PER_RECORD = 2  # 2 x 512 = 1024-byte MFT records
CLUSTERS_PER_INDX = 8  # 8 x 512 = 4096-byte index blocks

# volume layout (LCN -> purpose)
LCN_MFT = 16  # 128 records -> LCN 16..271
LCN_MFTMIRR = 272  # 4 KiB (records 0-3 copies)
LCN_LOGFILE = 280  # 16 KiB (2 RSTR + 2 RCRD pages)
LCN_BITMAP = 312  # 512 bytes
LCN_SECURE = 313  # 2 KiB $SDS
LCN_UPCASE = 320  # 128 KiB upcase table
LCN_DATA = 600  # user data area


def _filetime_int(y, mo, d, h=12, mi=0, s=0) -> int:
    ts = calendar.timegm((y, mo, d, h, mi, s, 0, 0, 0))
    return (ts + 11644473600) * 10_000_000


# ---------------------------------------------------------------------------
# attributes
# ---------------------------------------------------------------------------


def encode_runs(runs: list[tuple[int, int]]) -> bytes:
    """[(lcn, clusters)] -> runlist bytes (signed delta offsets, terminated)."""
    out = bytearray()
    prev = 0
    for lcn, count in runs:
        len_b = count.to_bytes(max(1, (count.bit_length() + 7) // 8), "little")
        delta = lcn - prev
        prev = lcn
        off_b = delta.to_bytes(max(1, (delta.bit_length() + 8) // 8), "little", signed=True)
        out += bytes([len(len_b) | (len(off_b) << 4)]) + len_b + off_b
    out += b"\x00"
    return bytes(out)


class Attr:
    """One MFT attribute: resident value or non-resident data runs."""

    def __init__(self, atype, value=None, *, name="", runs=None, real_size=None):
        self.atype = atype
        self.value = value
        self.name = name or ""
        self.runs = runs or []
        self.real_size = real_size

    def encode(self, attr_id: int) -> bytes:
        nb = self.name.encode("utf-16-le")
        if self.runs:
            total_clusters = sum(c for _l, c in self.runs)
            alloc = total_clusters * CS
            real = self.real_size if self.real_size is not None else alloc
            runs = encode_runs(self.runs)
            name_off = 0x40 if nb else 0
            runs_off = (0x40 + len(nb) + 7) // 8 * 8
            head = bytearray(0x40)
            struct.pack_into(
                "<IIBBHHH",
                head,
                0,
                self.atype,
                runs_off + len(runs),
                1,
                len(self.name),
                name_off,
                0,
                attr_id,
            )
            struct.pack_into("<QQ", head, 0x10, 0, total_clusters - 1)  # start/last VCN
            struct.pack_into("<HHI", head, 0x20, runs_off, 0, 0)
            struct.pack_into("<QQQ", head, 0x28, alloc, real, real)
            head[0x40 : 0x40 + len(nb)] = nb
            return bytes(head) + b"\x00" * (runs_off - 0x40 - len(nb)) + runs
        value = self.value or b""
        value_off = (24 + len(nb) + 7) // 8 * 8
        total = value_off + len(value)
        head = bytearray(24)
        struct.pack_into(
            "<IIBBHH", head, 0, self.atype, total, 0, len(self.name), 24 if nb else 0, 0
        )
        struct.pack_into("<H", head, 14, attr_id)
        struct.pack_into("<IHBB", head, 16, len(value), value_off, 0, 0)
        head[24 : 24 + len(nb)] = nb
        return bytes(head) + b"\x00" * (value_off - 24 - len(nb)) + value


def si_attr(create: int, modify: int = 0, security_id: int = 256) -> Attr:
    modify = modify or create
    value = (
        struct.pack("<QQQQ", create, modify, modify, create)
        + struct.pack("<IIII", 0x20, 0, 0, 0)
        + struct.pack("<III", 0, security_id, 0)
        + struct.pack("<QQ", 0, 0)
    )
    return Attr(0x10, value)


def fn_attr(
    parent: int,
    name: str,
    *,
    create: int = 0,
    modify: int = 0,
    real_size: int = 0,
    namespace: int = 1,
    seq: int = 1,
) -> Attr:
    value = (
        struct.pack(
            "<QQQQQQQII",
            parent | (seq << 48),
            create or modify,
            modify,
            modify,
            create or modify,
            real_size,
            real_size,
            0,
            0,
        )
        + struct.pack("<BB", len(name), namespace)
        + name.encode("utf-16-le")
    )
    return Attr(0x30, value)


def index_entry_bytes(e: dict) -> bytes:
    """One INDEX_ENTRY (or the END marker when e['end'] is set).

    Header (16 bytes): file ref u64, entry length u16, key length u16,
    flags u8 + 3 reserved bytes; the $FILE_NAME key follows 8-aligned."""
    if e.get("end"):
        return struct.pack("<QHHB3x", 0, 0x18, 0, 2) + b"\x00" * 0x10
    fn = fn_attr(
        e.get("parent", 5),
        e["name"],
        real_size=e.get("size", 0),
        create=e.get("crtime", 0),
        modify=e.get("mtime", 0),
        seq=e.get("seq", 1),
    ).value
    entry_len = 0x10 + ((len(fn) + 7) // 8) * 8
    return (
        struct.pack("<QHHB3x", e["mft_ref"] | (e.get("seq", 1) << 48), entry_len, len(fn), 0)
        + fn
        + b"\x00" * (entry_len - 0x10 - len(fn))
    )


def index_root_value(entries: list[dict], collation: int = 1, *, children: bool = False) -> bytes:
    """$INDEX_ROOT value: idxelist offsets relative to its 16-byte header.

    children=True marks an index that continues in $INDEX_ALLOCATION
    (NTFS_IDXELIST_CHILD) — a small root-only index must NOT set it."""
    live = b"".join(index_entry_bytes(e) for e in entries)
    end = index_entry_bytes({"end": True})
    return (
        struct.pack("<IIIB3x", 0x30, collation, INDX_BLOCK, CLUSTERS_PER_INDX)
        + struct.pack(
            "<IIII",
            0x10,
            0x10 + len(live),
            0x10 + len(live) + len(end),
            1 if children else 0,
        )
        + live
        + end
    )


def index_root_attr(entries: list[dict], *, name: str = "") -> Attr:
    return Attr(0x90, index_root_value(entries), name=name)


def index_alloc_attr(runs: list[tuple[int, int]], *, name: str = "") -> Attr:
    """$INDEX_ALLOCATION: one INDX block per run of `clusters` clusters."""
    total_clusters = sum(c for _l, c in runs)
    return Attr(0xA0, runs=runs, real_size=total_clusters * CS, name=name)


def large_index_root_attr(entries: list[dict], *, name: str = "") -> Attr:
    """$INDEX_ROOT that continues in $INDEX_ALLOCATION (children exist)."""
    return Attr(0x90, index_root_value(entries, children=True), name=name)


def index_bitmap_attr(runs: list[tuple[int, int]], real_size: int, *, name: str = "") -> Attr:
    return Attr(0xB0, runs=runs, real_size=real_size, name=name)


# ---------------------------------------------------------------------------
# MFT record
# ---------------------------------------------------------------------------


class Record:
    def __init__(self, number: int, *, in_use: bool = True, is_dir: bool = False, seq: int = 1):
        self.number = number
        self.in_use = in_use
        self.is_dir = is_dir
        self.seq = seq
        self.attrs: list[Attr] = []

    def encode(self) -> bytes:
        body = b"".join(a.encode(attr_id=i + 1) for i, a in enumerate(self.attrs))
        body += struct.pack("<I", 0xFFFFFFFF)
        rec = bytearray(MFT_RECORD)
        rec[0:4] = b"FILE"
        struct.pack_into("<HH", rec, 4, 48, MFT_RECORD // 512 + 1)
        struct.pack_into("<HH", rec, 16, self.seq, 1)
        struct.pack_into("<H", rec, 20, 56)
        flags = (1 if self.in_use else 0) | (2 if self.is_dir else 0)
        struct.pack_into("<H", rec, 22, flags)
        struct.pack_into("<II", rec, 24, 56 + len(body), MFT_RECORD)
        struct.pack_into("<Q", rec, 32, 0)  # base record
        struct.pack_into("<H", rec, 40, len(self.attrs) + 1)
        struct.pack_into("<I", rec, 44, self.number)
        if 56 + len(body) > MFT_RECORD:
            raise ValueError(
                f"record {self.number} attributes overflow {MFT_RECORD} bytes "
                f"({56 + len(body)} needed)"
            )
        rec[56 : 56 + len(body)] = body
        # USA fixup: tag at both 512-byte sector ends; originals in the array
        tag = 0x0001 + (self.number % 1000)
        array = struct.pack("<H", tag)
        for pos in (510, 1022):
            array += bytes(rec[pos : pos + 2])
            rec[pos : pos + 2] = struct.pack("<H", tag)
        rec[48 : 48 + len(array)] = array
        return bytes(rec)


# ---------------------------------------------------------------------------
# INDX index block (with USA fixup + slack entries after the END marker)
# ---------------------------------------------------------------------------


def build_indx_block(live_entries: list[dict], slack_entries: list[dict], vcn: int = 0) -> bytes:
    body = b"".join(index_entry_bytes(e) for e in live_entries)
    body += index_entry_bytes({"end": True})
    slack = b"".join(index_entry_bytes(e) for e in slack_entries)
    block = bytearray(INDX_BLOCK)
    block[0:4] = b"INDX"
    struct.pack_into("<HH", block, 4, 0x28, INDX_BLOCK // 512 + 1)
    struct.pack_into("<Q", block, 8, 0)  # $LogFile LSN
    struct.pack_into("<Q", block, 16, vcn)  # VCN of this block
    struct.pack_into("<IIII", block, 0x18, 0x28, len(body), INDX_BLOCK - 0x40, 0)
    block[0x40 : 0x40 + len(body)] = body
    block[0x40 + len(body) : 0x40 + len(body) + len(slack)] = slack
    # USA fixup across all 512-byte sectors
    tag = 0x0001 + ((vcn + 3) % 1000)
    array = struct.pack("<H", tag)
    for i in range(INDX_BLOCK // 512):
        pos = (i + 1) * 512 - 2
        array += bytes(block[pos : pos + 2])
        block[pos : pos + 2] = struct.pack("<H", tag)
    block[0x28 : 0x28 + len(array)] = array
    return bytes(block)


# ---------------------------------------------------------------------------
# $LogFile
# ---------------------------------------------------------------------------

REDO_COMPENSATION = 0x01
REDO_INITIALIZE = 0x02
REDO_DEALLOC = 0x03
REDO_WRITE_END = 0x04
REDO_CREATE_ATTR = 0x05
REDO_UPDATE_RESIDENT = 0x07
REDO_ADD_INDEX_ROOT = 0x0C
REDO_DEL_INDEX_ROOT = 0x0D
REDO_SET_BITS = 0x15
REDO_CLEAR_BITS = 0x16
REDO_COMMIT = 0x1A


def _usa_page(buf: bytearray, magic: bytes, usa_offset: int) -> bytes:
    """Multi-sector fixup: tag at every 512-byte sector end, originals in USA."""
    buf[0:4] = magic
    struct.pack_into("<HH", buf, 4, usa_offset, len(buf) // 512 + 1)
    tag = 0x1000 + usa_offset
    array = struct.pack("<H", tag)
    for i in range(len(buf) // 512):
        pos = (i + 1) * 512 - 2
        array += bytes(buf[pos : pos + 2])
        buf[pos : pos + 2] = struct.pack("<H", tag)
    buf[usa_offset : usa_offset + len(array)] = array
    return bytes(buf)


def build_restart_page(current_lsn: int) -> bytes:
    """One RSTR page: multi-sector header + restart area + one NTFS client."""
    page = bytearray(4096)
    struct.pack_into("<Q", page, 8, 0)  # ChkDskLsn
    struct.pack_into("<II", page, 0x10, 4096, 4096)  # system/log page sizes
    struct.pack_into("<H", page, 0x18, 0x30)  # restart area offset
    struct.pack_into("<hh", page, 0x1A, 1, 3)  # minor/major version
    area = 0x30
    struct.pack_into("<Q", page, area, current_lsn)  # CurrentLsn
    struct.pack_into("<HHHH", page, area + 8, 1, 0xFFFF, 0xFFFF, 0x0002)
    struct.pack_into("<I", page, area + 0x10, 64)  # SeqNumberBits
    # RestartAreaLength (area header + 1 client), ClientArrayOffset right
    # after the 0x2C-byte restart-area header
    struct.pack_into("<HH", page, area + 0x14, 0x2C + 0xA0, 0x2C)
    struct.pack_into("<Q", page, area + 0x18, 16 * 1024)  # FileSize
    struct.pack_into("<IH", page, area + 0x20, 0, 0x30)  # last data len, header len
    struct.pack_into("<H", page, area + 0x26, 0x40)  # log page data offset
    struct.pack_into("<I", page, area + 0x28, 1)  # revision number
    client = area + 0x2C
    struct.pack_into("<QQ", page, client, current_lsn, current_lsn)  # oldest/restart LSN
    struct.pack_into("<HHH", page, client + 0x10, 0xFFFF, 0xFFFF, 1)
    struct.pack_into("<I", page, client + 0x1C, 8)  # ClientNameLength
    page[client + 0x20 : client + 0x24] = b"NTFS"
    return _usa_page(page, b"RSTR", 0x1E)


def log_client_record(
    lsn: int,
    redo_op: int,
    undo_op: int,
    redo: bytes = b"",
    undo: bytes = b"",
    *,
    transaction_id: int = 1,
    client_index: int = 0,
    target_vcn: int = 0,
    lcns: list[int] | None = None,
) -> bytes:
    """One LFS_RECORD (0x30-byte header) + NTFS_LOG_RECORD client payload."""
    lcns = lcns or []
    redo_off = 0x28 + 8 * max(0, len(lcns) - 1)
    redo_off = (redo_off + 7) // 8 * 8
    undo_off = redo_off + len(redo)
    client = bytearray(undo_off + len(undo))
    struct.pack_into(
        "<HHHHHHHHHHHHQ",
        client,
        0,
        redo_op,
        undo_op,
        redo_off,
        len(redo),
        undo_off,
        len(undo),
        0,  # TargetAttributeOffset
        max(len(lcns), 1),  # LcnsToFollow
        0,  # RecordOffset
        0,  # AttributeOffset
        0,  # ClusterBlockOffset
        0,  # Reserved
        target_vcn,
    )
    struct.pack_into("<Q", client, 0x20, lcns[0] if lcns else 0)  # inline LCN[0]
    for i, lcn in enumerate(lcns[1:], start=1):
        struct.pack_into("<Q", client, 0x28 + 8 * (i - 1), lcn)
    client[redo_off : redo_off + len(redo)] = redo
    client[undo_off : undo_off + len(undo)] = undo
    header = struct.pack(
        "<QQQIHHIIH6x",
        lsn,
        0,  # ClientPreviousLsn
        0,  # ClientUndoNextLsn
        len(client),
        1,  # ClientSeqNumber
        client_index,
        1,  # RecordType = client record
        transaction_id,
        0,  # flags
    )
    entry = header + bytes(client)
    return entry + b"\x00" * ((-len(entry)) % 8)


def build_logfile_page(entries: list[bytes]) -> bytes:
    """One RCRD record page holding the given client entries."""
    page = bytearray(4096)
    used = sum(len(e) for e in entries)
    struct.pack_into("<Q", page, 8, 0)  # LastLsnOrFileOffset
    struct.pack_into("<IH", page, 0x10, 0x00000001, 1)  # flags, page count
    struct.pack_into("<H", page, 0x16, 1)  # page position
    struct.pack_into("<H", page, 0x18, 0x40 + used)  # NextRecordOffset
    struct.pack_into("<Q", page, 0x20, 0)  # LastEndLsn
    data_off = 0x40
    for e in entries:
        page[data_off : data_off + len(e)] = e
        data_off += len(e)
    return _usa_page(page, b"RCRD", 0x28)


def attr_header_bytes(attr: Attr, attr_id: int = 1) -> bytes:
    """Encode one attribute as it would sit inside an MFT record — used as
    $LogFile CreateAttribute redo payloads."""
    return attr.encode(attr_id)


def fn_payload_attr(
    name: str, parent: int, *, create: int = 0, modify: int = 0, real_size: int = 0
) -> bytes:
    return attr_header_bytes(
        fn_attr(parent, name, create=create, modify=modify, real_size=real_size)
    )


def si_payload_attr(create: int, modify: int) -> bytes:
    return attr_header_bytes(si_attr(create, modify))


# ---------------------------------------------------------------------------
# the volume
# ---------------------------------------------------------------------------


class NtfsVolume:
    """A small NTFS volume: standard metadata files, live files, deleted
    records (resident + non-resident runs), INDX slack entries, real $Bitmap."""

    def __init__(self, label: str = "DFP-FIXTURE"):
        self.label = label
        self.data = bytearray(CS * VOLUME_CLUSTERS)
        self.bitmap = bytearray(VOLUME_CLUSTERS // 8)
        self.records: dict[int, Record] = {}
        self.next_lcn = LCN_DATA
        self.mft_records_capacity = 128
        self.root_entries: list[dict] = []
        self.extend_entries: list[dict] = []
        self.usn_runs: list[tuple[int, int]] = []
        self._upcase = bytearray(128 * 1024)

    # -- allocation ------------------------------------------------------

    def alloc_clusters(self, size: int, *, keep_free: bool = False) -> tuple[int, int]:
        n = max(1, math.ceil(size / CS))
        lcn = self.next_lcn
        self.next_lcn += n
        if not keep_free:
            for i in range(n):
                self._mark(lcn + i)
        return lcn, n

    def _mark(self, lcn: int) -> None:
        self.bitmap[lcn // 8] |= 1 << (lcn % 8)

    def write_clusters(self, lcn: int, blob: bytes) -> None:
        pos = lcn * CS
        self.data[pos : pos + len(blob)] = blob

    # -- boot sector ------------------------------------------------------

    def _build_boot(self) -> None:
        bs = bytearray(512)
        bs[0:3] = b"\xeb\x52\x90"
        bs[3:11] = b"NTFS    "
        struct.pack_into("<H", bs, 0x0B, CS)
        bs[0x0D] = 1  # sectors per cluster
        bs[0x15] = 0xF8  # media descriptor
        struct.pack_into("<HH", bs, 0x18, 63, 255)  # sectors per track, heads
        struct.pack_into("<I", bs, 0x24, 0x00800080)
        struct.pack_into("<QQ", bs, 0x28, VOLUME_CLUSTERS, LCN_MFT)
        struct.pack_into("<QQ", bs, 0x38, LCN_MFTMIRR, 0)
        struct.pack_into("<i", bs, 0x40, CLUSTERS_PER_RECORD)
        struct.pack_into("<i", bs, 0x44, CLUSTERS_PER_INDX)
        struct.pack_into("<Q", bs, 0x48, 0x1234567890ABCDEF)  # volume serial
        bs[0x1FE:0x200] = b"\x55\xaa"
        self.data[0:512] = bs

    # -- fixed metadata ---------------------------------------------------

    def _init_upcase(self) -> None:
        for i in range(0x10000):
            struct.pack_into("<H", self._upcase, 2 * i, i)
        for c in range(ord("a"), ord("z") + 1):
            struct.pack_into("<H", self._upcase, 2 * c, c - 0x20)

    def _metadata_records(self, logfile_size: int, sds_size: int, usn_size: int) -> None:
        t = _filetime_int(2026, 11, 1, 8, 0, 0)
        mft_size = 1024 * self.mft_records_capacity
        rec = Record(0)
        rec.attrs = [
            si_attr(t, t),
            fn_attr(5, "$MFT", real_size=mft_size),
            Attr(0x80, runs=[(LCN_MFT, mft_size // CS)], real_size=mft_size),
        ]
        self.records[0] = rec
        rec = Record(1)
        rec.attrs = [
            si_attr(t, t),
            fn_attr(5, "$MFTMirr"),
            Attr(0x80, runs=[(LCN_MFTMIRR, 4096 // CS)], real_size=4096),
        ]
        self.records[1] = rec
        rec = Record(2)
        rec.attrs = [
            si_attr(t, t),
            fn_attr(5, "$LogFile"),
            Attr(0x80, runs=[(LCN_LOGFILE, 16 * 1024 // CS)], real_size=16 * 1024),
        ]
        self.records[2] = rec
        rec = Record(3)
        rec.attrs = [
            si_attr(t, t),
            fn_attr(5, "$Volume"),
            Attr(0x80),
            Attr(0x60, self.label.encode("utf-16-le")),  # $VOLUME_NAME
            Attr(0x70, struct.pack("<QBBH", 0, 3, 1, 0)),  # $VOLUME_INFORMATION
        ]
        self.records[3] = rec
        defs = b""
        for name, atype, flags in (
            ("$STANDARD_INFORMATION", 0x10, 0x40),
            ("$FILE_NAME", 0x30, 0x02),
            ("$DATA", 0x80, 0x40),
            ("$INDEX_ROOT", 0x90, 0x02),
        ):
            defs += name.encode("utf-16-le").ljust(128, b"\x00") + struct.pack(
                "<III", atype, 0, flags
            )
        rec = Record(4)
        rec.attrs = [si_attr(t, t), fn_attr(5, "$AttrDef"), Attr(0x80, defs)]
        self.records[4] = rec
        # 5 root "." — root_entries set by the scenario; finalized in build()
        self.records[5] = Record(5, is_dir=True)
        rec = Record(6)
        bitmap_bytes = VOLUME_CLUSTERS // 8
        rec.attrs = [
            si_attr(t, t),
            fn_attr(5, "$Bitmap"),
            Attr(0x80, runs=[(LCN_BITMAP, max(1, bitmap_bytes // CS))], real_size=bitmap_bytes),
        ]
        self.records[6] = rec
        rec = Record(7)
        rec.attrs = [
            si_attr(t, t),
            fn_attr(5, "$Boot"),
            Attr(0x80, runs=[(0, 16)], real_size=8192),
        ]
        self.records[7] = rec
        rec = Record(8)
        rec.attrs = [si_attr(t, t), fn_attr(5, "$BadClus"), Attr(0x80, name="$Bad")]
        self.records[8] = rec
        # 9 $Secure: $SDS + named $SDH/$SII index roots
        rec = Record(9, is_dir=True)
        rec.attrs = [
            si_attr(t, t),
            fn_attr(5, "$Secure"),
            Attr(
                0x80, name="$SDS", runs=[(LCN_SECURE, max(1, sds_size // CS))], real_size=sds_size
            ),
            index_root_attr([], name="$SDH"),
            index_root_attr([], name="$SII"),
        ]
        self.records[9] = rec
        rec = Record(10)
        rec.attrs = [
            si_attr(t, t),
            fn_attr(5, "$UpCase"),
            Attr(0x80, runs=[(LCN_UPCASE, 256)], real_size=128 * 1024),
        ]
        self.records[10] = rec
        rec = Record(11, is_dir=True)
        rec.attrs = [
            si_attr(t, t),
            fn_attr(5, "$Extend"),
            index_root_attr(self.extend_entries),
        ]
        self.records[11] = rec
        # 12 $UsnJrnl (runs set by the scenario through usn_runs)
        t2 = _filetime_int(2026, 12, 2, 11, 32, 0)
        rec = Record(12)
        rec.attrs = [
            si_attr(t2, t2),
            fn_attr(11, "$UsnJrnl"),
            Attr(0x80, name="$J", runs=self.usn_runs, real_size=usn_size),
            Attr(0x80, name="$Max", value=b"\x00" * 32),
        ]
        self.records[12] = rec
        self.extend_entries.append({"mft_ref": 12, "name": "$UsnJrnl", "parent": 11})

    # -- build ------------------------------------------------------------

    def build(
        self,
        *,
        logfile_bytes: bytes,
        secure_sds: bytes,
        usnjrnl_j: bytes,
    ) -> bytes:
        self._init_upcase()
        self._build_boot()
        # fixed metadata regions are allocated
        for lcn, count in (
            (0, 16),
            (LCN_MFT, 256),
            (LCN_MFTMIRR, 8),
            (LCN_LOGFILE, 32),
            (LCN_BITMAP, 1),
            (LCN_SECURE, 4),
            (LCN_UPCASE, 256),
        ):
            for i in range(count):
                self._mark(lcn + i)
        self.write_clusters(LCN_LOGFILE, logfile_bytes)
        self.write_clusters(LCN_SECURE, secure_sds)
        self.write_clusters(LCN_UPCASE, bytes(self._upcase))
        # the USN journal content (allocated: the journal is a live system file)
        usn_lcn, usn_n = self.alloc_clusters(len(usnjrnl_j))
        self.usn_runs = [(usn_lcn, usn_n)]
        self.write_clusters(usn_lcn, usnjrnl_j)
        self._metadata_records(16 * 1024, max(1, len(secure_sds)), max(1, len(usnjrnl_j)))
        # finalize the root directory's $I30 with the scenario's entries
        root = self.records[5]
        root.attrs = [
            si_attr(_filetime_int(2026, 11, 1, 8, 0, 0)),
            fn_attr(5, "."),
            index_root_attr(self.root_entries),
        ]
        # encode every record into the $MFT region
        for number, rec in sorted(self.records.items()):
            if number >= self.mft_records_capacity:
                raise ValueError(f"MFT region too small for record {number}")
            pos = LCN_MFT * CS + number * MFT_RECORD
            self.data[pos : pos + MFT_RECORD] = rec.encode()
        # $MFTMirr: copies of records 0-3
        for number in range(4):
            pos = LCN_MFTMIRR * CS + number * MFT_RECORD
            self.data[pos : pos + MFT_RECORD] = self.records[number].encode()
        self.write_clusters(LCN_BITMAP, bytes(self.bitmap))
        return bytes(self.data)
