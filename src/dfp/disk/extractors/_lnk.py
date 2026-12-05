"""Shared Windows Shortcut (LNK) / jump-list parsing helpers.

Layout follows the libyal liblnk and dtformats jump list format
specifications: a 76-byte ShellLinkHeader, an optional LinkTargetIDList,
optional LinkInfo (location information), StringData (count-prefixed
strings), and a sequence of ExtraData blocks terminated by 4 zero bytes.
The parser is deliberately tolerant: unknown ExtraData blocks are skipped
by their size, and a truncated string ends the parse with what was
recovered so far (evidence value first).
"""

from __future__ import annotations

import struct
from datetime import UTC, datetime

# LinkFlags (liblnk "Data flags")
HAS_TARGET_ID_LIST = 0x00000001
HAS_LINK_INFO = 0x00000002
HAS_NAME = 0x00000004
HAS_RELATIVE_PATH = 0x00000008
HAS_WORKING_DIR = 0x00000010
HAS_ARGUMENTS = 0x00000020
HAS_ICON_LOCATION = 0x00000040
IS_UNICODE = 0x00000080
FORCE_NO_LINK_INFO = 0x00000100

# ExtraData block signatures
_TRACKER_SIG = 0xA0000003

_STRING_ORDER = (
    (HAS_NAME, "description"),
    (HAS_RELATIVE_PATH, "relative_path"),
    (HAS_WORKING_DIR, "working_dir"),
    (HAS_ARGUMENTS, "arguments"),
    (HAS_ICON_LOCATION, "icon_location"),
)

# the LinkCLSID of a Windows shortcut, in on-disk (mixed-endian GUID) form
_LNK_CLSID = struct.pack("<IHH", 0x00021401, 0x0000, 0x0000) + bytes(
    [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46]
)


def _filetime(ft: int) -> datetime | None:
    if not ft:
        return None
    try:
        return datetime.fromtimestamp(ft / 10_000_000 - 11644473600, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return None


def _read_string(blob: bytes, off: int, unicode_: bool) -> tuple[str, int]:
    """One count-prefixed StringData value: u16 character count + the string.
    Returns (value, new offset); the count governs length (trailing NUL kept
    by real files is stripped here)."""
    if off + 2 > len(blob):
        return "", off
    count = struct.unpack_from("<H", blob, off)[0]
    off += 2
    nbytes = count * (2 if unicode_ else 1)
    raw = blob[off : off + nbytes]
    off += len(raw)
    if unicode_:
        value = raw.decode("utf-16-le", "replace")
    else:
        value = raw.decode("cp1252", "replace")
    return value.rstrip("\x00"), off


def _parse_link_info(blob: bytes, off: int) -> tuple[dict, int]:
    """LinkInfo (location information): the local/network target path."""
    out: dict = {"target_path": None}
    if off + 28 > len(blob):
        return out, off
    total, hdr_size, loc_flags = struct.unpack_from("<III", blob, off)
    if total < 28 or off + total > len(blob):
        return out, off
    (vol_off, local_off, net_off, common_off) = struct.unpack_from("<IIII", blob, off + 12)
    base = off  # all LinkInfo offsets are relative to its start

    def _cstr(pos: int, unicode_: bool) -> str | None:
        if not pos or base + pos >= off + total:
            return None
        if unicode_:
            end = blob.find(b"\x00\x00", base + pos, off + total)
            if end < 0:
                return None
            return blob[base + pos : end].decode("utf-16-le", "replace")
        end = blob.find(b"\x00", base + pos, off + total)
        if end < 0:
            return None
        return blob[base + pos : end].decode("cp1252", "replace")

    local = None
    common = None
    if hdr_size > 28:  # Unicode local path offset present
        u_local = struct.unpack_from("<I", blob, off + 28)[0]
        local = _cstr(u_local, True) or _cstr(local_off, False)
    else:
        local = _cstr(local_off, False)
    if hdr_size > 32:  # Unicode common path offset present
        u_common = struct.unpack_from("<I", blob, off + 32)[0]
        common = _cstr(u_common, True) or _cstr(common_off, False)
    else:
        common = _cstr(common_off, False)
    if local or common:
        out["target_path"] = (local or "") + (common or "")
    return out, off + total


def parse_lnk(blob: bytes) -> dict | None:
    """Parse one complete LNK file (the 76-byte header onwards). Returns None
    when the blob is not a shortcut (wrong header size or CLSID)."""
    if len(blob) < 76:
        return None
    hdr_size = struct.unpack_from("<I", blob, 0)[0]
    if hdr_size != 0x4C or blob[4:20] != _LNK_CLSID:
        return None
    flags = struct.unpack_from("<I", blob, 20)[0]
    crtime, mtime, atime = struct.unpack_from("<QQQ", blob, 28)
    size = struct.unpack_from("<I", blob, 52)[0]
    row: dict = {
        "target_path": None,
        "arguments": None,
        "working_dir": None,
        "description": None,
        "icon_location": None,
        "target_size": size,
        "target_crtime": _filetime(crtime),
        "target_mtime": _filetime(mtime),
        "target_atime": _filetime(atime),
        "machine_id": None,
    }
    off = 76
    if flags & HAS_TARGET_ID_LIST:
        if off + 2 > len(blob):
            return row
        idlist_size = struct.unpack_from("<H", blob, off)[0]
        off += 2 + idlist_size
    if flags & HAS_LINK_INFO and not flags & FORCE_NO_LINK_INFO:
        info, off = _parse_link_info(blob, off)
        if info.get("target_path"):
            row["target_path"] = info["target_path"]
    unicode_ = bool(flags & IS_UNICODE)
    for flag, key in _STRING_ORDER:
        if flags & flag and off + 2 <= len(blob):
            value, off = _read_string(blob, off, unicode_)
            row[key] = value or None
    # ExtraData blocks: u32 size (self-inclusive) + u32 signature, until the
    # 4-zero-byte terminal block
    while off + 8 <= len(blob):
        block_size, sig = struct.unpack_from("<II", blob, off)
        if block_size < 8 or off + block_size > len(blob):
            break
        if sig == _TRACKER_SIG and block_size >= 96:
            # tracker block: 16-byte ASCII machine id at block offset 16
            machine = blob[off + 16 : off + 32].split(b"\x00")[0]
            row["machine_id"] = machine.decode("ascii", "replace") or None
        off += block_size
    return row


def parse_destlist(blob: bytes) -> list[dict]:
    """The DestList stream of an automaticDestinations jump list: a 32-byte
    header (version 1 = Windows 7, 3/4 = Windows 10) followed by entries with
    four droid GUIDs, a hostname, an entry number, a FILETIME, pin status and
    a count-prefixed UTF-16 path (dtformats 'Jump lists format' spec)."""
    if len(blob) < 32:
        return []
    version, num_entries = struct.unpack_from("<II", blob, 0)
    if version not in (1, 3, 4):
        return []
    entries: list[dict] = []
    off = 32
    while off + 114 <= len(blob) and len(entries) < num_entries:
        (droid_vol, droid_file, birth_vol, birth_file) = (
            struct.unpack_from("<16s", blob, off + 8)[0],
            struct.unpack_from("<16s", blob, off + 24)[0],
            struct.unpack_from("<16s", blob, off + 40)[0],
            struct.unpack_from("<16s", blob, off + 56)[0],
        )
        hostname = blob[off + 72 : off + 88].split(b"\x00")[0].decode("ascii", "replace")
        entry_number = struct.unpack_from("<I", blob, off + 88)[0]
        last_mod = struct.unpack_from("<Q", blob, off + 100)[0]
        pin = struct.unpack_from("<i", blob, off + 108)[0]
        if version == 1:
            path_size = struct.unpack_from("<H", blob, off + 112)[0]
            path = blob[off + 114 : off + 114 + path_size * 2].decode("utf-16-le", "replace")
            off += 114 + path_size * 2
        else:
            path_size = struct.unpack_from("<H", blob, off + 128)[0]
            path = blob[off + 130 : off + 130 + path_size * 2].decode("utf-16-le", "replace")
            off += 130 + path_size * 2 + 4  # trailing 4-byte alignment padding
        entries.append(
            {
                "droid_volume": droid_vol.hex(),
                "droid_file": droid_file.hex(),
                "birth_droid_volume": birth_vol.hex(),
                "birth_droid_file": birth_file.hex(),
                "hostname": hostname,
                "entry_number": entry_number,
                "last_modified": _filetime(last_mod),
                "pinned": pin >= 0,
                "path": path,
            }
        )
    return entries


def parse_custom_destinations(blob: bytes) -> list[dict]:
    """A *.customDestinations-ms file: u32 version + u32 category count, then
    categories (type 0 custom with a name, 1 known, 2 user tasks), each
    holding shell-object entries (16-byte CLSID + LNK data) and ending with
    the 0xbabffbab footer signature."""
    if len(blob) < 12:
        return []
    version, num_categories = struct.unpack_from("<II", blob, 0)
    if version != 2:
        return []
    out: list[dict] = []
    off = 12
    for _ in range(num_categories):
        if off + 4 > len(blob):
            break
        cat_type = struct.unpack_from("<I", blob, off)[0]
        off += 4
        category = ""
        if cat_type == 0:
            name_chars = struct.unpack_from("<H", blob, off)[0]
            off += 2
            category = blob[off : off + name_chars * 2].decode("utf-16-le", "replace")
            off += name_chars * 2
            count = struct.unpack_from("<I", blob, off)[0]
            off += 4
        elif cat_type == 1:
            cat_id = struct.unpack_from("<I", blob, off)[0]
            off += 4
            category = "frequent" if cat_id == 1 else "recent"
            count = 0
        elif cat_type == 2:
            count = struct.unpack_from("<I", blob, off)[0]
            off += 4
        else:
            break  # unknown category: stop (tolerant parse)
        for _entry in range(count):
            if off + 20 > len(blob):
                break
            clsid = blob[off : off + 16]
            off += 16
            if clsid != _LNK_CLSID:
                break  # not a shortcut entry: skip the rest of the category
            # the LNK that follows is self-describing from its 76-byte header
            lnk = _scan_lnk_at(blob, off)
            if lnk is None:
                break
            out.append({"category": category, "lnk": lnk, "offset": off})
            off = lnk["_end"]
        if off + 4 > len(blob):
            break
        footer = struct.unpack_from("<I", blob, off)[0]
        off += 4
        if footer != 0xBABFFBAB:
            break
    return out


def _scan_lnk_at(blob: bytes, off: int) -> dict | None:
    """Parse an LNK embedded at `off`; the parsed row gets an _end marker with
    the offset just past the shortcut (header + IDList + LinkInfo + strings)."""
    if off + 76 > len(blob):
        return None
    hdr_size = struct.unpack_from("<I", blob, off)[0]
    if hdr_size != 0x4C or blob[off + 4 : off + 20] != _LNK_CLSID:
        return None
    view = blob[off:]
    row = parse_lnk(view)
    if row is None:
        return None
    end = 76
    flags = struct.unpack_from("<I", view, 20)[0]
    if flags & HAS_TARGET_ID_LIST:
        end += 2 + struct.unpack_from("<H", view, 76)[0]
    if flags & HAS_LINK_INFO and not flags & FORCE_NO_LINK_INFO:
        total = struct.unpack_from("<I", view, end)[0] if end + 4 <= len(view) else 0
        end += total
    unicode_ = bool(flags & IS_UNICODE)
    for flag, _key in _STRING_ORDER:
        if flags & flag and end + 2 <= len(view):
            count = struct.unpack_from("<H", view, end)[0]
            end += 2 + count * (2 if unicode_ else 1)
    row["_end"] = off + end
    return row
