"""Structure-aware NTFS parsers: the shared engine behind disk.mft / disk.carve.

Every parser here decodes the on-disk structures per the documented NTFS
layouts (Brian Carrier, File System Forensic Analysis; the linux-ntfs
documentation for $LogFile; libyal/libfsntfs behaviour for $Bitmap/$I30) —
no magic-value scanning. All functions are bounded and defensive: malformed
input yields None / partial results instead of raising, so damaged evidence
never aborts an extraction (untrusted-evidence rule).

Structures covered:
  * MFT record headers: USA fixup, sequence numbers, base/extension records,
    attribute lists, multiple $FILE_NAME attributes (hard links, DOS names)
  * attributes: resident and non-resident (data runs, sparse/compressed
    flags), named attributes (alternate data streams)
  * $Bitmap: allocated/free cluster map, free-run enumeration
  * $LogFile: RSTR restart pages, restart areas/clients, RCRD record pages and
    NTFS_LOG_RECORD client entries (redo/undo operations by name)
  * $I30: INDEX_ROOT / INDEX_ALLOCATION entries, including deleted entries
    recovered from index-block slack after the last-entry marker
  * $Secure: the $SDS stream (security id -> security descriptor relationships)
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from datetime import UTC, datetime

# ---------------------------------------------------------------------------
# basics
# ---------------------------------------------------------------------------


def filetime(ft: int) -> datetime | None:
    """Windows FILETIME (100 ns since 1601-01-01) -> UTC datetime."""
    if not ft or ft >= 0x8000000000000000:
        return None
    try:
        return datetime.fromtimestamp(ft / 10_000_000 - 11644473600, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return None


def apply_usa_fixup(rec: bytearray | bytes, sector_size: int = 512) -> bytearray | None:
    """NTFS multi-sector-header fixup: the last 2 bytes of every sector are
    replaced by the USA tag; the USA array holds the originals."""
    if len(rec) < 48 or rec[:4] not in (b"FILE", b"INDX", b"RSTR", b"RCRD", b"CHKD"):
        return None
    if len(rec) % sector_size:
        return None
    usa_off, usa_count = struct.unpack_from("<HH", rec, 4)
    sectors = len(rec) // sector_size
    if usa_count != sectors + 1 or usa_count < 2:
        return None
    if usa_off + 2 * usa_count > len(rec):
        return None
    out = bytearray(rec)
    tag = struct.unpack_from("<H", out, usa_off)[0]
    for i in range(sectors):
        pos = (i + 1) * sector_size - 2
        if struct.unpack_from("<H", out, pos)[0] != tag:
            return None
        original = struct.unpack_from("<H", out, usa_off + 2 * (i + 1))[0]
        struct.pack_into("<H", out, pos, original)
    return out


# ---------------------------------------------------------------------------
# MFT records
# ---------------------------------------------------------------------------


@dataclass
class MftRecord:
    number: int
    sequence: int = 0
    link_count: int = 0
    in_use: bool = False
    is_dir: bool = False
    bytes_used: int = 0
    bytes_allocated: int = 0
    base_record: int | None = None
    has_attributes: bool = True
    log_lsn: int = 0
    security_id: int | None = None
    usn: int | None = None
    dos_flags: int | None = None
    # $STANDARD_INFORMATION (preferred for tools, settable by users)
    si_crtime: datetime | None = None
    si_mtime: datetime | None = None
    si_atime: datetime | None = None
    si_mfttime: datetime | None = None
    # $FILE_NAME attributes (one row per hard link: first is usually Win32)
    file_names: list[dict] = field(default_factory=list)
    # unnamed $DATA
    data: dict | None = None
    # named $DATA streams (alternate data streams)
    ads: list[dict] = field(default_factory=list)
    # $INDEX_ROOT / $INDEX_ALLOCATION ($I30 for directories)
    index_root: dict | None = None
    index_allocation: dict | None = None
    attribute_list: list[dict] = field(default_factory=list)
    # $REPARSE_POINT (junctions/symlinks: tag + substitute/print names)
    reparse: dict | None = None
    # $OBJECT_ID (object id + birth ids: cross-move file identity)
    object_id: dict | None = None
    fixup_applied: bool = False

    @property
    def best_name(self) -> dict | None:
        """The Win32-namespace $FILE_NAME (falls back to any other)."""
        for fn in self.file_names:
            if fn.get("namespace") in (0, 1, 3):
                return fn
        return self.file_names[0] if self.file_names else None


def parse_mft_record(raw: bytes, number: int, record_size: int = 1024) -> MftRecord | None:
    """Parse one MFT record: fixup, header, attributes (follows attribute
    lists is NOT done here — see NtfsVolume.parse_records)."""
    rec = apply_usa_fixup(raw)
    if rec is None or len(rec) < 48:
        return None
    out = MftRecord(number=number, fixup_applied=True)
    out.log_lsn = struct.unpack_from("<Q", rec, 8)[0]
    out.sequence, out.link_count = struct.unpack_from("<HH", rec, 16)
    attrs_off = struct.unpack_from("<H", rec, 20)[0]
    flags = struct.unpack_from("<H", rec, 22)[0]
    out.in_use = bool(flags & 1)
    out.is_dir = bool(flags & 2)
    out.bytes_used, out.bytes_allocated = struct.unpack_from("<II", rec, 24)
    base = struct.unpack_from("<Q", rec, 32)[0]
    out.base_record = (base & 0xFFFFFFFFFFFF) if base else None
    if attrs_off < 48 or attrs_off >= len(rec):
        out.has_attributes = False
        return out
    # last 8 bytes: fixup zone (already restored) — attributes must end before
    end = len(rec)
    off = attrs_off
    seen_types: set[int] = set()
    while off + 16 <= end:
        atype, alen = struct.unpack_from("<II", rec, off)
        if atype == 0xFFFFFFFF:
            break
        if alen < 24 or off + alen > end:
            break
        try:
            _parse_attribute(rec, off, out)
        except (struct.error, IndexError):
            break
        seen_types.add(atype)
        off += alen
    return out


def _parse_attribute(rec: bytearray, off: int, out: MftRecord) -> None:
    atype, _alen = struct.unpack_from("<II", rec, off)
    non_resident = rec[off + 8]
    name_len = rec[off + 9]
    name_off = struct.unpack_from("<H", rec, off + 10)[0]
    aflags = struct.unpack_from("<H", rec, off + 12)[0]
    name = None
    if name_len and name_off:
        start = off + name_off
        if start + name_len * 2 <= off + _alen:
            name = rec[start : start + name_len * 2].decode("utf-16-le", "replace")
    if non_resident:
        start_vcn, last_vcn = struct.unpack_from("<QQ", rec, off + 16)
        runs_off = struct.unpack_from("<H", rec, off + 32)[0]
        alloc_size, real_size = struct.unpack_from("<QQ", rec, off + 40)
        runs = parse_data_runs(rec, off + runs_off, off + _alen)
        info = {
            "name": name,
            "start_vcn": start_vcn,
            "last_vcn": last_vcn,
            "runs": runs,
            "allocated_size": alloc_size,
            "real_size": real_size,
            "flags": aflags,
            "sparse": bool(aflags & 0x8000),
            "compressed": bool(aflags & 0x0001),
            "encrypted": bool(aflags & 0x4000),
        }
        if atype == 0x80 and not name:
            out.data = info
        elif atype == 0x80:
            out.ads.append(info)
        elif atype == 0xA0:
            out.index_allocation = info
        elif atype == 0x20:
            out.attribute_list.append(info)
        return
    vlen, voff = struct.unpack_from("<IH", rec, off + 16)
    if off + voff + vlen > off + _alen:
        return
    value = bytes(rec[off + voff : off + voff + vlen])
    if atype == 0x10 and vlen >= 72:  # $STANDARD_INFORMATION
        out.si_crtime = filetime(struct.unpack_from("<Q", value, 0)[0])
        out.si_mtime = filetime(struct.unpack_from("<Q", value, 8)[0])
        out.si_mfttime = filetime(struct.unpack_from("<Q", value, 16)[0])
        out.si_atime = filetime(struct.unpack_from("<Q", value, 24)[0])
        out.dos_flags = struct.unpack_from("<I", value, 32)[0]
        out.security_id = struct.unpack_from("<I", value, 40)[0] or None
        out.usn = struct.unpack_from("<Q", value, 56)[0] or None
    elif atype == 0x30 and vlen >= 66:  # $FILE_NAME
        fn = parse_file_name(value)
        if fn is not None:
            out.file_names.append(fn)
    elif atype == 0x80 and not name:  # resident unnamed $DATA
        out.data = {"name": None, "resident": value, "flags": aflags}
    elif atype == 0x80:  # named resident $DATA (ADS)
        out.ads.append({"name": name, "resident": value, "flags": aflags})
    elif atype == 0x90:  # $INDEX_ROOT
        out.index_root = parse_index_root(value)
    elif atype == 0x20 and vlen >= 26:  # $ATTRIBUTE_LIST
        out.attribute_list.append({"name": name, "list": parse_attribute_list(value)})
    elif atype == 0x40:  # $OBJECT_ID
        out.object_id = parse_object_id(value)
    elif atype == 0xC0:  # $REPARSE_POINT
        out.reparse = parse_reparse_point(value)


_REPARSE_TAG_NAMES = {
    0xA0000003: "MOUNT_POINT",
    0xA000000C: "SYMLINK",
}


def _guid(value: bytes) -> str | None:
    import uuid

    if len(value) < 16:
        return None
    return str(uuid.UUID(bytes=value[:16]))


def parse_reparse_point(value: bytes) -> dict | None:
    """$REPARSE_POINT data: tag + the substitute (target) and print names.

    Layout (REPARSE_DATA_BUFFER): Tag u32, DataLength u16, Reserved u16,
    then MountPointReparseBuffer/SymbolicLinkReparseBuffer: SubstituteName-
    Offset/Length u16s, PrintNameOffset/Length u16s (+ u32 Flags for SYMLINK);
    the name offsets are relative to the names area, which starts at 0x10
    (mount point) or 0x14 (symlink). Only the two well-known tags are named;
    every other tag is reported in hex, never guessed."""
    if len(value) < 0x10:
        return None
    tag = struct.unpack_from("<I", value, 0)[0]
    data_len = struct.unpack_from("<H", value, 4)[0]
    if 8 + data_len > len(value):
        return None
    sub_off, sub_len, print_off, print_len = struct.unpack_from("<HHHH", value, 8)
    names_base = 0x14 if tag == 0xA000000C else 0x10

    def name_at(off: int, length: int) -> str | None:
        if length == 0:
            return None
        start = names_base + off
        if start < 0 or start + length > len(value) or length % 2:
            return None
        return value[start : start + length].decode("utf-16-le", "replace")

    return {
        "tag": tag,
        "tag_name": _REPARSE_TAG_NAMES.get(tag),
        "substitute_name": name_at(sub_off, sub_len),
        "print_name": name_at(print_off, print_len),
    }


def parse_object_id(value: bytes) -> dict | None:
    """$OBJECT_ID data: the GUID assigned at creation plus birth identifiers.

    Layout: ObjectId GUID@0x00, BirthVolumeId GUID@0x10, BirthObjectId
    GUID@0x20, BirthFileId u64@0x30 (48-bit birth file reference + sequence),
    DomainId@0x38. Absent fields are all-zero in the attribute and stay
    None — a birth volume id only exists for files that were tracked after
    a move."""
    if len(value) < 0x20:
        return None

    def some_guid(off: int) -> str | None:
        if off + 16 > len(value):
            return None
        blob = value[off : off + 16]
        return _guid(blob) if any(blob) else None

    birth_file = None
    if len(value) >= 0x38:
        raw = struct.unpack_from("<Q", value, 0x30)[0]
        if raw:
            birth_file = f"{raw & 0xFFFFFFFFFFFF:04x}-{raw >> 48:04x}"
    return {
        "object_id": _guid(value[:16]),
        "birth_volume_id": some_guid(0x10),
        "birth_object_id": some_guid(0x20),
        "birth_file_id": birth_file,
    }


def follow_attribute_lists(records: dict[int, MftRecord]) -> list[str]:
    """Merge attributes that an $ATTRIBUTE_LIST spread over extension
    records back into their base record.

    Returns human-readable merge notes (also useful for tests). A record's
    attribute list references other MFT records holding fragments (large
    files, files with many hard links); the fragments' attributes are copied
    into the base record when the base does not already have them. Sequence
    numbers are checked: a fragment from a different sequence is a stale
    reference and is skipped (never merged silently)."""
    notes: list[str] = []
    for num, rec in list(records.items()):
        if not rec.attribute_list:
            continue
        for entry_group in rec.attribute_list:
            for entry in entry_group.get("list") or ():
                frag_num = entry.get("record")
                atype = entry.get("type")
                if frag_num is None or frag_num == num or atype is None:
                    continue
                frag = records.get(frag_num)
                if frag is None or not frag.in_use:
                    continue
                if entry.get("sequence") not in (None, 0, frag.sequence):
                    notes.append(
                        f"record {num}: attribute-list entry points at record "
                        f"{frag_num} sequence {frag.sequence}, expected "
                        f"{entry.get('sequence')} (stale, skipped)"
                    )
                    continue
                if atype == 0x80 and entry.get("name") is None and frag.data and not rec.data:
                    rec.data = frag.data
                elif atype == 0x80 and entry.get("name") and frag.ads:
                    for stream in frag.ads:
                        if stream.get("name") == entry.get("name") and not any(
                            s.get("name") == stream.get("name") for s in rec.ads
                        ):
                            rec.ads.append(stream)
                elif atype == 0xA0 and frag.index_allocation and not rec.index_allocation:
                    rec.index_allocation = frag.index_allocation
                elif atype == 0xC0 and frag.reparse and not rec.reparse:
                    rec.reparse = frag.reparse
                elif atype == 0x40 and frag.object_id and not rec.object_id:
                    rec.object_id = frag.object_id
    return notes


def parse_file_name(value: bytes) -> dict | None:
    """$FILE_NAME attribute value -> dict (parent ref, 4 times, sizes, name)."""
    if len(value) < 66:
        return None
    parent = struct.unpack_from("<Q", value, 0)[0]
    name_len = value[64]
    namespace = value[65]
    if 66 + name_len * 2 > len(value):
        return None
    name = value[66 : 66 + name_len * 2].decode("utf-16-le", "replace")
    alloc_size, real_size = struct.unpack_from("<QQ", value, 40)
    return {
        "parent": parent & 0xFFFFFFFFFFFF,
        "parent_sequence": parent >> 48,
        "crtime": filetime(struct.unpack_from("<Q", value, 8)[0]),
        "mtime": filetime(struct.unpack_from("<Q", value, 16)[0]),
        "mfttime": filetime(struct.unpack_from("<Q", value, 24)[0]),
        "atime": filetime(struct.unpack_from("<Q", value, 32)[0]),
        "allocated_size": alloc_size,
        "real_size": real_size,
        "flags": struct.unpack_from("<I", value, 56)[0],
        "name": name,
        "namespace": namespace,
    }


def parse_data_runs(rec: bytearray | bytes, off: int, end: int) -> list[dict]:
    """Runlist -> [{offset (absolute LCN), length}] with sparse runs kept."""
    runs: list[dict] = []
    lcn = 0
    while off < end:
        head = rec[off]
        if head == 0:
            break
        len_size = head & 0x0F
        off_size = (head >> 4) & 0x0F
        if not len_size or len_size > 8 or off_size > 8:
            break
        off += 1
        if off + len_size + off_size > end:
            break
        length = int.from_bytes(rec[off : off + len_size], "little")
        off += len_size
        if off_size:
            delta = int.from_bytes(rec[off : off + off_size], "little", signed=True)
            off += off_size
            lcn += delta
            if lcn < 0:
                break
            runs.append({"offset": lcn, "length": length, "sparse": False})
        else:
            runs.append({"offset": None, "length": length, "sparse": True})
    return runs


def parse_attribute_list(value: bytes) -> list[dict]:
    """$ATTRIBUTE_LIST entries: attribute fragments living in other records.

    Entry layout: type u32, length u16, name_len u8, name_off u8, min_vcn u64,
    mft_ref u64 (48-bit record + 16-bit sequence), instance u16, name."""
    out = []
    off = 0
    while off + 24 <= len(value):
        atype = struct.unpack_from("<I", value, off)[0]
        length = struct.unpack_from("<H", value, off + 4)[0]
        name_len = value[off + 6]
        name_off = value[off + 7]
        min_vcn = struct.unpack_from("<Q", value, off + 8)[0]
        mft_ref = struct.unpack_from("<Q", value, off + 16)[0]
        if length < 24 or off + length > len(value):
            break
        name = None
        if name_len and name_off + name_len * 2 <= length:
            name = value[off + name_off : off + name_off + name_len * 2].decode(
                "utf-16-le", "replace"
            )
        instance = struct.unpack_from("<H", value, off + 24)[0] if length >= 26 else None
        out.append(
            {
                "type": atype,
                "name": name,
                "min_vcn": min_vcn,
                "record": mft_ref & 0xFFFFFFFFFFFF,
                "sequence": mft_ref >> 48,
                "instance": instance,
            }
        )
        if length == 0:
            break
        off += length
    return out


# ---------------------------------------------------------------------------
# $Bitmap
# ---------------------------------------------------------------------------


class Bitmap:
    """The $Bitmap $DATA stream: cluster allocation map of an NTFS volume."""

    def __init__(self, data: bytes, cluster_count: int) -> None:
        self._data = data
        self.cluster_count = cluster_count

    def is_allocated(self, cluster: int) -> bool | None:
        if cluster < 0 or cluster >= self.cluster_count:
            return None
        byte = self._data[cluster // 8] if cluster // 8 < len(self._data) else 0
        return bool(byte & (1 << (cluster % 8)))

    def free_runs(self, limit: int = 1 << 20) -> list[tuple[int, int]]:
        """Free cluster runs [(first_cluster, run_length)] — NTFS-unallocated
        regions the carving engine can focus on (ADR-0038 gap closed)."""
        out: list[tuple[int, int]] = []
        run_start: int | None = None
        for cluster in range(min(self.cluster_count, limit)):
            if not self.is_allocated(cluster):
                if run_start is None:
                    run_start = cluster
            elif run_start is not None:
                out.append((run_start, cluster - run_start))
                run_start = None
        if run_start is not None:
            out.append((run_start, min(self.cluster_count, limit) - run_start))
        return out

    @property
    def free_cluster_count(self) -> int:
        return sum(length for _start, length in self.free_runs())


# ---------------------------------------------------------------------------
# $LogFile (the linux-ntfs documented layouts)
# ---------------------------------------------------------------------------

LOG_REDO_OPS = {
    0x00: "Noop",
    0x01: "CompensationLogRecord",
    0x02: "InitializeFileRecordSegment",
    0x03: "DeallocateFileRecordSegment",
    0x04: "WriteEndOfFileRecordSegment",
    0x05: "CreateAttribute",
    0x06: "DeleteAttribute",
    0x07: "UpdateResidentAttributeValue",
    0x08: "UpdateNonResidentAttributeValue",
    0x09: "UpdateMappingPairs",
    0x0A: "DeleteDirtyClusters",
    0x0B: "SetNewAttributeSizes",
    0x0C: "AddIndexEntryToRoot",
    0x0D: "DeleteIndexEntryFromRoot",
    0x0E: "AddIndexEntryToAllocationBuffer",
    0x0F: "DeleteIndexEntryFromAllocationBuffer",
    0x10: "WriteEndOfIndexBuffer",
    0x11: "SetIndexEntryVcnInRoot",
    0x12: "SetIndexEntryVcnInAllocationBuffer",
    0x13: "UpdateFileNameInRoot",
    0x14: "UpdateFileNameInAllocationBuffer",
    0x15: "SetBitsInNonResidentBitMap",
    0x16: "ClearBitsInNonResidentBitMap",
    0x17: "HotFix",
    0x18: "EndTopLevelAction",
    0x19: "PrepareTransaction",
    0x1A: "CommitTransaction",
    0x1B: "ForgetTransaction",
    0x1C: "OpenNonResidentAttribute",
    0x1D: "OpenAttributeTableDump",
    0x1E: "AttributeNamesDump",
    0x1F: "DirtyPageTableDump",
    0x20: "TransactionTableDump",
    0x21: "UpdateRecordDataInRoot",
    0x22: "UpdateRecordDataInAllocationBuffer",
}

# payload of a $LogFile client entry record header after the 0x30-byte
# LFS_RECORD header, per linux-ntfs NTFS_LOG_RECORD: 12 x u16 fields, then
# TargetVCN u64, then the first inline LCN u64 (the "LcnsForPage[0]" whose 8
# bytes are part of the header; further LCNs follow at 0x28)
_LOG_CLIENT_HEADER = struct.Struct("<12HQ")


def parse_logfile(blob: bytes, max_records: int = 200_000) -> dict:
    """Parse the $LogFile streams ($R restart + $Log data).

    Returns {"restart": {...}, "records": [ntfs_log_record rows]} — records
    carry the named redo/undo operations; file names are recovered from
    CreateAttribute/UpdateFileName* redo data where present ($FILE_NAME
    attribute payloads). Bounded and failure-tolerant: a damaged page never
    aborts the records already recovered."""
    out: dict = {"restart": None, "records": [], "pages": 0, "damaged_pages": 0}
    # restart pages: two 4 KiB RSTR pages at the start
    for page_no in (0, 1):
        page = blob[page_no * 4096 : (page_no + 1) * 4096]
        if len(page) < 32 or page[:4] != b"RSTR":
            continue
        fixed = apply_usa_fixup(page)
        if fixed is None:
            out["damaged_pages"] += 1
            continue
        system_page_size = struct.unpack_from("<I", fixed, 16)[0]
        log_page_size = struct.unpack_from("<I", fixed, 20)[0]
        restart_offset = struct.unpack_from("<H", fixed, 24)[0]
        if system_page_size not in (4096, 8192, 16384, 32768, 65536):
            continue
        if restart_offset + 40 <= len(fixed):
            area = fixed[restart_offset:]
            if len(area) >= 40:
                current_lsn = struct.unpack_from("<Q", area, 0)[0]
                log_clients = struct.unpack_from("<H", area, 8)[0]
                client_array_off = struct.unpack_from("<H", area, 22)[0]
                clients = []
                for i in range(min(log_clients, 8)):
                    base = client_array_off + i * 0xA0  # LFS_CLIENT_RECORD size
                    if base + 0x28 <= len(area):
                        oldest_lsn, restart_lsn = struct.unpack_from("<QQ", area, base)
                        clients.append(
                            {"index": i, "oldest_lsn": oldest_lsn, "restart_lsn": restart_lsn}
                        )
                # the newest restart page (higher CurrentLsn) wins
                if out["restart"] is None or current_lsn > out["restart"]["current_lsn"]:
                    out["restart"] = {
                        "current_lsn": current_lsn,
                        "log_clients": log_clients,
                        "system_page_size": system_page_size,
                        "log_page_size": log_page_size,
                        "clients": clients,
                    }
    # record pages (RCRD): from 2*system_page_size onward
    system_page_size = (out["restart"] or {}).get("system_page_size", 4096)
    log_page_size = (out["restart"] or {}).get("log_page_size", 4096)
    off = 2 * system_page_size
    while off + 64 <= len(blob) and len(out["records"]) < max_records:
        page = blob[off : off + log_page_size]
        if len(page) < 64:
            break
        out["pages"] += 1
        if page[:4] != b"RCRD":
            off += log_page_size
            continue
        fixed = apply_usa_fixup(page)
        if fixed is None:
            out["damaged_pages"] += 1
            off += log_page_size
            continue
        next_record_offset = struct.unpack_from("<H", fixed, 24)[0]
        # records start after the multi-sector header + USA (8-byte aligned)
        usa_off, usa_count = struct.unpack_from("<HH", fixed, 4)
        data_off = ((usa_off + 2 * usa_count + 7) // 8) * 8
        records = _parse_log_page_records(fixed, data_off, next_record_offset)
        out["records"].extend(records)
        off += log_page_size
    return out


def _redo_bounds_ok(off: int, length: int, size: int) -> bool:
    return 0 <= off and 0 <= length and off + length <= size and off >= 0x28


def _parse_log_page_records(page: bytearray, data_off: int, next_record_offset: int) -> list[dict]:
    """Client entries (LFS_RECORD headers + NTFS_LOG_RECORD payloads) of one
    RCRD page. next_record_offset bounds the used area (free space after it
    may contain older records — read them too, they are historical evidence)."""
    out: list[dict] = []
    off = data_off
    end = len(page)
    while off + 0x30 <= end:
        this_lsn = struct.unpack_from("<Q", page, off)[0]
        client_data_length = struct.unpack_from("<I", page, off + 0x18)[0]
        client_seq, client_index = struct.unpack_from("<HH", page, off + 0x1C)
        record_type = struct.unpack_from("<I", page, off + 0x20)[0]
        transaction_id = struct.unpack_from("<I", page, off + 0x24)[0]
        if not this_lsn or client_data_length > 0x10000:
            break  # free space / garbage: stop this page
        if record_type not in (0, 1, 2):  # 1 = client record, 2 = client restart
            off += 0x30 + client_data_length
            if client_data_length == 0:
                break
            continue
        client = page[off + 0x30 : off + 0x30 + client_data_length]
        if len(client) >= 0x28:
            out.append(
                _parse_ntfs_log_record(
                    client, this_lsn, client_index, client_seq, transaction_id, record_type
                )
            )
        step = 0x30 + client_data_length
        if step <= 0:
            break
        off += ((step + 7) // 8) * 8  # entries are 8-byte aligned
        if next_record_offset and off >= next_record_offset and len(out) >= 1:
            # past the used area: one more scan of historical (overwritten)
            # entries is NOT attempted — free-space records have damaged LFS
            # headers by definition of the wrap-around format
            break
    return out


def _parse_ntfs_log_record(
    client: bytes,
    lsn: int,
    client_index: int,
    client_seq: int,
    transaction_id: int,
    record_type: int,
) -> dict:
    (
        redo_op,
        undo_op,
        redo_off,
        redo_len,
        undo_off,
        undo_len,
        _target_attr,
        lcns_to_follow,
        _record_off,
        _attr_off,
        _cluster_block_off,
        _reserved,
        target_vcn,
    ) = _LOG_CLIENT_HEADER.unpack_from(client, 0)
    # further LCNs (index >= 1) follow the 0x28-byte header
    lcns = []
    for i in range(1, lcns_to_follow):
        pos = 0x28 + 8 * (i - 1)
        if pos + 8 <= len(client):
            lcns.append(struct.unpack_from("<Q", client, pos)[0])
    if not _redo_bounds_ok(redo_off, redo_len, len(client)) or not _redo_bounds_ok(
        undo_off, undo_len, len(client)
    ):
        return {
            "lsn": lsn,
            "record_type": "rcrd_client",
            "page_number": None,
            "client_id": client_index,
            "transaction_id": transaction_id,
            "redo_op": f"0x{redo_op:04x}",
            "undo_op": f"0x{undo_op:04x}",
            "mft_ref": None,
            "mft_parent_ref": None,
            "name": None,
            "timestamp": None,
            "data_len": 0,
            "note": f"malformed client entry (client_seq={client_seq})",
        }
    redo = bytes(client[redo_off : redo_off + redo_len])
    row = {
        "lsn": lsn,
        "record_type": "rcrd_client" if record_type == 1 else "rcrd_client_restart",
        "page_number": None,
        "client_id": client_index,
        "transaction_id": transaction_id,
        "redo_op": LOG_REDO_OPS.get(redo_op, f"0x{redo_op:04x}"),
        "undo_op": LOG_REDO_OPS.get(undo_op, f"0x{undo_op:04x}"),
        "mft_ref": None,
        "mft_parent_ref": None,
        "name": None,
        "timestamp": None,
        "data_len": redo_len + undo_len,
        "note": f"client_seq={client_seq},target_vcn={target_vcn}",
    }
    # recover forensic payload where the op carries one:
    if row["redo_op"] == "WriteEndOfFileRecordSegment" and redo[:4] == b"FILE":
        # payload is the full new MFT record (with fixup): recover its identity
        embedded = parse_mft_record(redo, -1)
        if embedded is not None:
            row["mft_ref"] = embedded.number if embedded.number >= 0 else None
            fn = embedded.best_name
            if fn is not None:
                row["name"] = fn["name"]
                row["mft_parent_ref"] = fn["parent"]
                row["timestamp"] = fn["mtime"] or fn["crtime"] or embedded.si_mtime
    elif row["redo_op"] in ("CreateAttribute", "UpdateFileNameInRoot", "AddIndexEntryToRoot"):
        # redo data is an ATTRIBUTE_RECORD_HEADER (or INDEX_ENTRY key): the
        # $FILE_NAME case yields names, parents and times
        attr_type = struct.unpack_from("<I", redo, 0)[0] if len(redo) >= 24 else 0
        if attr_type == 0x30 and len(redo) >= 24 and not redo[8]:
            vlen, voff = struct.unpack_from("<IH", redo, 16)
            value = redo[voff : voff + vlen]
            fn = parse_file_name(value)
            if fn is not None:
                row["name"] = fn["name"]
                row["mft_parent_ref"] = fn["parent"]
                row["timestamp"] = fn["mtime"] or fn["crtime"]
        elif row["redo_op"] == "AddIndexEntryToRoot" and len(redo) >= 0x10:
            key_len = struct.unpack_from("<H", redo, 10)[0]
            key = redo[0x10 : 0x10 + key_len]
            fn = parse_file_name(key)
            if fn is not None:
                row["name"] = fn["name"]
                row["mft_parent_ref"] = fn["parent"]
    elif (
        row["redo_op"] in ("InitializeFileRecordSegment", "DeallocateFileRecordSegment")
        and len(redo) >= 8
    ):
        # payload starts with the MFT segment reference being initialized/freed
        row["mft_ref"] = struct.unpack_from("<Q", redo, 0)[0] & 0xFFFFFFFFFFFF
    elif row["redo_op"] == "UpdateResidentAttributeValue" and len(redo) >= 24:
        # a resident attribute value change: $STANDARD_INFORMATION payloads
        # carry the four FILETIMEs (timestomp / metadata-change evidence)
        attr_type = struct.unpack_from("<I", redo, 0)[0]
        if attr_type == 0x10 and not redo[8]:
            vlen, voff = struct.unpack_from("<IH", redo, 16)
            value = redo[voff : voff + vlen]
            if len(value) >= 32:
                row["timestamp"] = filetime(struct.unpack_from("<Q", value, 16)[0])
                row["note"] += ",si_attribute_update"
    return row


# ---------------------------------------------------------------------------
# $I30 index structures
# ---------------------------------------------------------------------------


def parse_index_root(value: bytes) -> dict:
    """$INDEX_ROOT value: {entries_offset, index_length, entries: [...]}."""
    if len(value) < 24:
        return {"entries": []}
    _itype, _collation, block_size = struct.unpack_from("<III", value, 0)
    entries_off, index_length, _alloc, _flags = struct.unpack_from("<IIII", value, 16)
    # entries offset is relative to the INDEX_HEADER start (value + 0x10)
    base = 16 + entries_off
    entries = parse_index_entries(value, base, base + index_length)
    return {
        "block_size": block_size,
        "entries": entries,
        "small": True,
    }


def parse_index_block(raw: bytes) -> dict:
    """One $I30 index block (INDX) after fixup: entries incl. slack after the
    last-entry marker (deleted directory entries still present in slack)."""
    fixed = apply_usa_fixup(raw)
    if fixed is None:
        return {"entries": [], "slack": []}
    entries_off = struct.unpack_from("<I", fixed, 24)[0]
    index_length = struct.unpack_from("<I", fixed, 28)[0]
    # entries offset is relative to the end of the page header (block + 0x18)
    base = 0x18 + entries_off
    entries = parse_index_entries(fixed, base, base + index_length)
    # slack: after the last (END) entry until end of block — deleted entries
    slack = parse_index_entries(fixed, base + index_length, len(fixed), slack_mode=True)
    return {"entries": entries, "slack": slack}


def parse_index_entries(
    data: bytes | bytearray, off: int, end: int, *, slack_mode: bool = False
) -> list[dict]:
    """INDEX_ENTRY chain: mft ref, $FILE_NAME key (times + name), sub-node VCN.

    slack_mode: entries after the END marker (deleted) — each is validated
    (sane lengths, printable-ish name) before being trusted."""
    out: list[dict] = []
    while off + 16 <= end:
        mft_ref = struct.unpack_from("<Q", data, off)[0]
        entry_len, key_len = struct.unpack_from("<HH", data, off + 8)
        flags = struct.unpack_from("<I", data, off + 12)[0]
        if entry_len < 0x10 or off + entry_len > end:
            break
        key = bytes(data[off + 0x10 : off + 0x10 + key_len])
        subnode = None
        if flags & 1 and off + entry_len >= 8:
            subnode = struct.unpack_from("<Q", data, off + entry_len - 8)[0]
        fn = parse_file_name(key) if key_len >= 66 else None
        if fn is not None:
            entry = {
                "mft_ref": mft_ref & 0xFFFFFFFFFFFF,
                "sequence": mft_ref >> 48,
                "name": fn["name"],
                "parent": fn["parent"],
                "crtime": fn["crtime"],
                "mtime": fn["mtime"],
                "atime": fn["atime"],
                "mfttime": fn["mfttime"],
                "real_size": fn["real_size"],
                "flags": fn["flags"],
                "subnode": subnode,
                "slack": slack_mode,
                "valid": True,
            }
            if slack_mode:
                # validate a slack entry: name must decode, no impossible sizes
                name_ok = entry["name"] and all(0x20 <= ord(c) < 0xFFFD for c in entry["name"])
                entry["valid"] = bool(name_ok) and 0 < entry_len <= 0x1000 and key_len >= 66
            out.append(entry)
        elif flags & 2 and not slack_mode:
            out.append({"end_marker": True, "slack": False, "valid": True})
            if not slack_mode:
                break
        if flags & 2:
            break
        off += entry_len
    return out


# ---------------------------------------------------------------------------
# $Secure ($SDS stream)
# ---------------------------------------------------------------------------


def parse_sds(blob: bytes, max_entries: int = 4096) -> list[dict]:
    """$SDS: security descriptor entries {hash, security_id, offset, length}."""
    out = []
    off = 0
    while off + 32 <= len(blob) and len(out) < max_entries:
        entry_hash, sec_id, self_off, length = struct.unpack_from("<IIQI", blob, off)
        if not entry_hash or length < 0 or length > 0x100000:
            break
        out.append(
            {
                "hash": f"{entry_hash:08x}",
                "security_id": sec_id,
                "offset": self_off,
                "length": length,
            }
        )
        # entries are padded to 16 bytes
        off += ((length + 15) // 16) * 16
    return out
