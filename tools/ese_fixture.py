"""Fixture-only ESE database writer: builds real EDB files that libesedb
(the reference implementation) and the in-repo _ese reader both parse.

Page numbering follows libesedb: page number N lives at file offset
(N + 1) * page_size; the first page holds the database header, the second
its backup copy. The catalog (MSysObjects) is FDP page 4.
"""

from __future__ import annotations

import struct

PS = 4096

# page flags
F_ROOT = 0x00000001
F_LEAF = 0x00000002
F_PARENT = 0x00000004
F_EMPTY = 0x00000008
F_SPACE_TREE = 0x00000020
F_INDEX = 0x00000040
F_LONG_VALUE = 0x00000080
F_NEW_RECORD = 0x00002000

TAG_FLAG_COMMON = 0x04  # value carries a common key size


def checksum(page: bytearray, page_number: int) -> None:
    """New-record-format page checksum: XOR of the u32 values from offset 8
    to the page end, seeded with the page number."""
    value = page_number & 0xFFFFFFFF
    for off in range(8, len(page), 4):
        value ^= struct.unpack_from("<I", page, off)[0]
    struct.pack_into("<I", page, 0, value)


class _Page:
    def __init__(self, number: int, flags: int, fdp: int):
        self.number = number
        self.flags = flags
        self.fdp = fdp
        self.values: list[bytes] = [b""] * 8  # room for the root header slot
        self._tag_flags: list[int] = [0] * 8
        self.count = 0

    def add(self, value: bytes, tag_flags: int = 0) -> None:
        self.values.append(value)
        # remember per-value page-tag flags (0x04 = common key present)
        self._tag_flags = getattr(self, "_tag_flags", [])
        while len(self._tag_flags) < len(self.values):
            self._tag_flags.append(0)
        self._tag_flags[len(self.values) - 1] = tag_flags

    def render(self) -> bytes:
        page = bytearray(PS)
        # new-record-format page header: checksum @0 (patched), page number
        # @4 — the page checksum seeds on the page number (see checksum())
        struct.pack_into("<II", page, 0, 0, self.number)
        struct.pack_into("<Q", page, 8, 0)  # db time
        struct.pack_into("<II", page, 16, 0, 0)  # prev/next page
        struct.pack_into("<I", page, 24, self.fdp)  # FDP object id
        struct.pack_into("<H", page, 28, 0)  # available data size
        struct.pack_into("<H", page, 30, 0)  # available uncommitted
        value_offset = 40
        tag_bytes = bytearray()
        tag_index = 0
        for i, value in enumerate(self.values):
            if not value:
                continue
            page[value_offset : value_offset + len(value)] = value
            raw_offset = value_offset - 40
            flags = (self._tag_flags[i] if i < len(self._tag_flags) else 0) & 7
            tag = raw_offset | (flags << 13) | (len(value) << 16)
            tag_bytes = struct.pack("<I", tag) + tag_bytes  # tags go backward
            value_offset += len(value)
            tag_index += 1
        struct.pack_into("<H", page, 32, value_offset - 40)  # available offset
        struct.pack_into("<H", page, 34, tag_index)  # available page tag
        struct.pack_into("<I", page, 36, self.flags)
        page[PS - len(tag_bytes) :] = tag_bytes
        checksum(page, self.number)
        return bytes(page)


def _root_page_header(initial_pages: int = 1, parent_fdp: int = 1) -> bytes:
    return struct.pack("<IIII", initial_pages, parent_fdp, 0, 0)


def _leaf_entry(key: bytes, data: bytes, common: bytes | None = None) -> bytes:
    out = bytearray()
    if common is not None:
        out += struct.pack("<H", len(common)) + common
    out += struct.pack("<H", len(key)) + key + data
    return bytes(out)


class EseBuilder:
    """Assemble a small ESE database: the catalog + user tables + long
    value trees."""

    def __init__(self, page_size: int = PS):
        assert page_size == PS
        self.header_revision = 0x11
        self.header_version = 0x620
        self.pages: dict[int, _Page] = {}
        self.next_page = 4  # the catalog (MSysObjects) root is FDP page 4
        self.next_objid = 5

    def _alloc_page(self, flags: int, fdp: int) -> _Page:
        number = self.next_page
        self.next_page += 1
        page = _Page(number, flags, fdp)
        self.pages[number] = page
        return page

    def build(
        self,
        tables: dict[str, dict],
    ) -> bytes:
        """`tables` = {name: {"columns": [(identifier, name, coltype,
        category)], "rows": [{colname: value}], "long_values": {lv_id:
        bytes}}}. Categories: fixed/variable/tagged; fixed column values pack
        in identifier order; tagged values may reference long values."""
        catalog = self._alloc_page(F_ROOT | F_LEAF | F_NEW_RECORD, 2)
        catalog.values[0] = _root_page_header(1, 1)
        for name, spec in tables.items():
            objid = self.next_objid
            self.next_objid += 1
            table_page = self._alloc_page(F_ROOT | F_LEAF | F_NEW_RECORD, objid)
            table_page.values[0] = _root_page_header(1, 2)
            # rows -> leaf entries (keyed by a monotonically growing bookmark)
            for i, row in enumerate(spec.get("rows", [])):
                data = _record(spec["columns"], row, spec.get("long_values", {}))
                table_page.add(_leaf_entry(struct.pack("<Q", i + 1), data))
            # catalog: the table entry
            catalog.add(
                _leaf_entry(
                    _catalog_key(objid, 1),
                    _catalog_record(objid, 1, 0, table_page.number, name),
                    _catalog_common(objid),
                ),
                TAG_FLAG_COMMON,
            )
            # catalog: one column entry per column
            for identifier, colname, coltype, _category in spec["columns"]:
                catalog.add(
                    _leaf_entry(
                        _catalog_key(objid, 2),
                        _catalog_record(objid, 2, identifier, coltype, colname),
                        _catalog_common(objid),
                    ),
                    TAG_FLAG_COMMON,
                )
            # long value tree: the LV entry + the LV data pages
            long_values = spec.get("long_values", {})
            if long_values:
                lv_page = self._alloc_page(F_ROOT | F_LEAF | F_NEW_RECORD | F_LONG_VALUE, objid)
                lv_page.values[0] = _root_page_header(1, objid)
                for lv_id, blob in long_values.items():
                    key = struct.pack("<I", lv_id)[::-1] + struct.pack("<I", 0)
                    lv_page.add(_leaf_entry(key, blob))
                catalog.add(
                    _leaf_entry(
                        _catalog_key(objid, 4),
                        _catalog_record(objid, 4, 0, lv_page.number, ""),
                        _catalog_common(objid),
                    ),
                    TAG_FLAG_COMMON,
                )
        # the header page + backup copy page
        n_pages = self.next_page  # page numbers used: 0..n_pages-1 + header
        header = bytearray(PS)
        struct.pack_into("<I", header, 0, 0)  # checksum
        header[4:8] = b"\xef\xcd\xab\x89"
        struct.pack_into("<II", header, 8, self.header_version, 0)  # version, file type 0
        struct.pack_into("<I", header, 16, n_pages)  # database size in pages
        struct.pack_into("<I", header, 52, 3)  # database state: clean shutdown
        struct.pack_into("<I", header, 232, self.header_revision)
        struct.pack_into("<I", header, 236, PS)
        chk = 0x89ABCDEF
        for off in range(4, 668, 4):
            chk ^= struct.unpack_from("<I", header, off)[0]
        struct.pack_into("<I", header, 0, chk)
        # page 0 = header backup copy page: copy + empty page header at 668
        page0 = bytearray(PS)
        page0[:668] = header[:668]
        struct.pack_into("<I", page0, 668, 0)  # checksum
        struct.pack_into("<I", page0, 676, 0)  # page number 0
        struct.pack_into("<Q", page0, 672 + 8, 0)  # db time
        struct.pack_into("<I", page0, 668 + 16, 0)
        struct.pack_into("<I", page0, 668 + 20, 0)
        struct.pack_into("<I", page0, 668 + 24, 1)  # FDP 1
        struct.pack_into("<H", page0, 668 + 34, 0)  # no tags
        struct.pack_into("<I", page0, 668 + 36, F_EMPTY | F_NEW_RECORD)
        checksum(page0, 0)
        # assemble: header page + copy page (page 0) + pages 1..N
        out = bytearray()
        out += bytes(header)
        out += bytes(page0)
        for number in range(1, 4):
            if number in self.pages:
                out += self.pages[number].render()
            else:
                filler = _Page(number, F_EMPTY | F_NEW_RECORD, 1)
                out += filler.render()
        for number in sorted(self.pages):
            if number >= 4:
                out += self.pages[number].render()
        # the file must be a whole number of pages
        if len(out) % PS:
            out += b"\x00" * (PS - len(out) % PS)
        return bytes(out)


def _catalog_key(objid: int, entry_type: int) -> bytes:
    return struct.pack("<IH", objid, entry_type)[:6]


def _catalog_common(objid: int) -> bytes:
    return struct.pack("<I", objid)


def _catalog_record(
    objid: int, entry_type: int, identifier: int, coltyp_or_fdp: int, name: str
) -> bytes:
    """One MSysObjects record (fixed 1..10 + variable 128 Name)."""
    if entry_type == 2:  # column: ColtypOrPgnoFDP = column type
        pass
    fixed = struct.pack(
        "<IHIIIIIBHI",
        objid,
        entry_type,
        identifier,
        coltyp_or_fdp,
        0,  # SpaceUsage
        0,  # Flags
        0,  # PagesOrLocale
        0,  # RootFlag
        0,  # RecordOffset
        0,  # LCMapFlags
    )
    name_b = name.encode("utf-16-le") if name else b""
    last_variable = 128 if name else 0x7F
    header = struct.pack("<BBH", 10, last_variable, 4 + len(fixed))
    array = struct.pack("<H", len(name_b)) if name else b""
    return header + fixed + array + name_b


_FIXED_SIZES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 4, 7: 8, 8: 8, 14: 4, 15: 8, 16: 16, 17: 2}


def _record(columns: list, row: dict, long_values: dict) -> bytes:
    """One table record from {column name: value}. Fixed columns pack in
    identifier order; variable columns form the cumulative size array; the
    tagged offset array follows (with 0x4000 flag + flags byte per entry)."""
    fixed = bytearray()
    last_fixed = 0
    for identifier, name, coltype, _category in sorted(
        (c for c in columns if c[3] == "fixed"), key=lambda c: c[0]
    ):
        if name not in row or row[name] is None:
            continue
        raw = _encode(coltype, row[name])
        fixed += raw
        last_fixed = identifier
    variable = [c for c in sorted((c for c in columns if c[3] == "variable"), key=lambda c: c[0])]
    var_blobs = []
    last_variable = 0x7F
    for identifier, vname, vcoltype, _cat in variable:
        if vname not in row or row[vname] is None:
            continue
        var_blobs.append((identifier, _encode(vcoltype, row[vname])))
        last_variable = identifier
    # cumulative array covers every variable column up to the last present
    present = {ident: raw for ident, raw in var_blobs}
    array = bytearray()
    cumulative = 0
    for identifier, _name, _coltype, _cat in variable:
        if identifier < 0x80 or identifier > last_variable:
            continue
        raw = present.get(identifier)
        if raw is None:
            array += struct.pack("<H", 0x8000)
        else:
            cumulative += len(raw)
            array += struct.pack("<H", cumulative)
    var_data = b"".join(raw for _i, raw in var_blobs)
    # tagged columns
    tagged = [c for c in sorted((c for c in columns if c[3] == "tagged"), key=lambda c: c[0])]
    tag_blobs = []
    for identifier, name, coltype, _cat in tagged:
        if name not in row or row[name] is None:
            continue
        raw = _encode(coltype, row[name])
        tag_blobs.append((identifier, raw))
    if tag_blobs:
        # tagged offset array (4 bytes per entry, id + offset|0x4000); each
        # value is preceded by a flags byte and the entry offset points AT
        # that flags byte (the reader skips it) — matching the reader's
        # convention exactly
        entries = bytearray()
        data = bytearray()
        cursor = 4 * len(tag_blobs)
        for identifier, raw in tag_blobs:
            entries += struct.pack("<HH", identifier, cursor | 0x4000)
            data += b"\x00" + raw
            cursor += 1 + len(raw)
        tagged_zone = bytes(entries) + bytes(data)
    else:
        tagged_zone = b""
    variable_offset = 4 + len(fixed)
    header = struct.pack("<BBH", last_fixed, last_variable, variable_offset)
    return bytes(header + fixed + array + var_data + tagged_zone)


def _encode(coltype: int, value) -> bytes:
    if coltype == 1:
        return bytes([1 if value else 0])
    if coltype == 2:
        return bytes([value])
    if coltype == 3:
        return struct.pack("<h", value)
    if coltype == 4:
        return struct.pack("<i", value)
    if coltype == 14:
        return struct.pack("<I", value)
    if coltype == 5 or coltype == 15:
        return struct.pack("<q", value)
    if coltype == 8:
        if hasattr(value, "timestamp"):
            import calendar

            ft = int(calendar.timegm(value.utctimetuple()) + 11644473600) * 10_000_000
            return struct.pack("<Q", ft)
        return struct.pack("<Q", int(value))
    if coltype == 17:
        return struct.pack("<H", value)
    if isinstance(value, str):
        return value.encode("utf-16-le")
    return value if isinstance(value, (bytes, bytearray)) else bytes(value)
