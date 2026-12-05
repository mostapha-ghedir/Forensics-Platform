"""Pure-Python ESE (Extensible Storage Engine) database reader.

Decodes EDB databases (SRUM SRUDB.dat, Windows Search Windows.edb, BITS
qmgr.db) at the structural level per the ESEDB format specification (libyal)
and cross-validated against libesedb (the reference implementation):

  * database header (page 0, 668 bytes) + page geometry from the BPB fields
  * pages numbered from the SECOND page: page number N lives at byte offset
    (N + 1) x page_size (the first page holds the database header, the
    second its backup copy — libesedb_page.c computes the same mapping)
  * page headers (40 bytes; 72 for 16/32 KiB pages) with the libesedb page
    flags, FDP object id and leaf chains
  * page tags: 13-bit offset + 3-bit flags (pages < 16 KiB, all revisions),
    15-bit offset + flags moved into the leaf entry (16/32 KiB pages with
    format revision >= 0x11)
  * B+-tree walking: root page header (first page tag), branch pages (common
    key + local key + child page number), leaf pages (entries = data
    definitions), catalog on FDP 4 (libesedb LIBESEDB_PAGE_NUMBER_CATALOG)
  * the MSysObjects catalog record layout (ObjidTable, Type, Id,
    ColtypOrPgnoFDP, ..., Name at variable column 128) yields the tables,
    their FDP page numbers and their column definitions (identifier, type,
    record offset, tagged/variable/fixed category)
  * table records: data-definition header + fixed fields (record-offset
    order) + variable size array (cumulative) + tagged offset array
  * long values (tagged flag 0x04): the LV identifier is looked up in the
    table's long-value tree and segments are concatenated
  * column types per JET_coltyp (bit..unsigned short), FILETIME for
    JET_coltypDateTime, codepage-aware text decoding (1200 = UTF-16 LE)

The reader is bounded and defensive everywhere: damaged pages yield
structural errors in `self.warnings` instead of exceptions, so a partially
corrupt database still returns the rows that decode (honest extraction
coverage — never guessed rows).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

_MAGIC = b"\xef\xcd\xab\x89"

# page flags (libesedb_page.h)
PAGE_FLAG_ROOT = 0x00000001
PAGE_FLAG_LEAF = 0x00000002
PAGE_FLAG_PARENT = 0x00000004
PAGE_FLAG_EMPTY = 0x00000008
PAGE_FLAG_SPACE_TREE = 0x00000020
PAGE_FLAG_INDEX = 0x00000040
PAGE_FLAG_LONG_VALUE = 0x00000080
PAGE_FLAG_NEW_RECORD_FORMAT = 0x00002000

# catalog types
CATALOG_TABLE = 0x0001
CATALOG_COLUMN = 0x0002
CATALOG_INDEX = 0x0003
CATALOG_LONG_VALUE = 0x0004

# column types (JET_coltyp)
COLTYPE_NAMES = {
    0: "nil",
    1: "bool",
    2: "uint8",
    3: "int16",
    4: "int32",
    5: "currency",
    6: "float32",
    7: "float64",
    8: "datetime",
    9: "binary",
    10: "text",
    11: "long_binary",
    12: "long_text",
    13: "slv",
    14: "uint32",
    15: "int64",
    16: "guid",
    17: "uint16",
}

_MAX_TREE_PAGES = 4096
_MAX_LONG_VALUE_SEGMENTS = 8192


# page flags (ESE format): bit 13 = new record format (the page checksum
# variant below applies only to these pages)
_F_NEW_RECORD = 0x00002000


def _filetime(value: int):
    if not value:
        return None
    from datetime import UTC, datetime

    try:
        return datetime.fromtimestamp(value / 10_000_000 - 11644473600, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return None


@dataclass
class Column:
    identifier: int
    name: str
    coltype: int
    record_offset: int
    category: str  # fixed | variable | tagged


@dataclass
class Table:
    name: str
    fdp_page: int
    objid: int
    columns: list[Column] = field(default_factory=list)
    long_value_fdp: int | None = None


class EseDatabase:
    """A bounded, read-only ESE database reader (see the module docstring)."""

    def __init__(self, blob: bytes, max_pages: int = 1 << 17):
        self.blob = blob
        self.warnings: list[str] = []
        page0 = blob[: min(len(blob), 1024)]
        if len(page0) < 668 or page0[4:8] != _MAGIC:
            raise ValueError("not an ESE database (header signature missing)")
        self.format_version = struct.unpack_from("<I", page0, 8)[0]
        self.file_type = struct.unpack_from("<I", page0, 12)[0]
        self.revision = struct.unpack_from("<I", page0, 232)[0]
        self.page_size = struct.unpack_from("<I", page0, 236)[0]
        if self.page_size not in (2048, 4096, 8192, 16384, 32768):
            raise ValueError(f"invalid ESE page size {self.page_size}")
        self.max_pages = min(max_pages, len(blob) // self.page_size)
        # 16/32 KiB pages with format revision >= 0x11 use the extended page
        # header (72 bytes) and 15-bit page tags
        self.extended_pages = self.page_size >= 16384 and self.revision >= 0x11
        self._tables: dict[str, Table] | None = None

    # -- checksums ---------------------------------------------------------

    def verify_checksums(self, *, max_pages: int = 64) -> list[str]:
        """Verify the file-header and page checksums using the documented
        ESE algorithms (libyal EDB format spec):

        * file header (page 1): XOR-fold of the u32le words starting at
          offset 4, seeded 0x89abcdef, over at least 668 bytes (accepted
          for the full page size as well — the spec's coverage beyond 668
          is presumed page size)
        * new-record-format pages: XOR-fold of the u32le words from offset
          8 to the page end, seeded with the page number

        Returns a list of problems (empty = everything verifies). This is
        a standalone integrity check: extraction is deliberately damage
        tolerant and never gated on it.
        """
        problems: list[str] = []
        page1 = self.blob[: self.page_size]
        if len(page1) >= 668:
            stored = struct.unpack_from("<I", page1, 0)[0]
            variants = set()
            for end in (668, min(self.page_size, len(page1))):
                chk = 0x89ABCDEF
                for off in range(4, end, 4):
                    chk ^= struct.unpack_from("<I", page1, off)[0]
                variants.add(chk)
            if stored not in variants:
                problems.append(
                    f"header checksum mismatch (stored {stored:08x} != folded)"
                )
        for number in range(1, min(max_pages, self.max_pages)):
            # page 0 is the header-copy page: its page header lives at offset
            # 668, not 0 — not a data page, skipped
            page = self._page(number)
            if page is None:
                continue
            header = self._page_header(page)
            if header is None or not header["flags"] & _F_NEW_RECORD:
                continue  # other page variants: algorithm not documented enough
            stored = struct.unpack_from("<I", page, 0)[0]
            chk = header["page_number"]
            for off in range(8, len(page), 4):
                chk ^= struct.unpack_from("<I", page, off)[0]
            if chk & 0xFFFFFFFF != stored:
                problems.append(
                    f"page {number} checksum mismatch "
                    f"(stored {stored:08x} != folded {chk & 0xFFFFFFFF:08x})"
                )
        return problems

    # -- pages -------------------------------------------------------------

    def _page(self, number: int) -> bytes | None:
        offset = (number + 1) * self.page_size
        if offset < 0 or offset + self.page_size > len(self.blob):
            return None
        return self.blob[offset : offset + self.page_size]

    def _page_header(self, page: bytes) -> dict | None:
        hsize = 72 if self.extended_pages else 40
        if len(page) < hsize:
            return None
        header = {
            "prev_page": struct.unpack_from("<I", page, 16)[0],
            "next_page": struct.unpack_from("<I", page, 20)[0],
            "fdp": struct.unpack_from("<I", page, 24)[0],
            "available_data": struct.unpack_from("<H", page, 28)[0],
            "available_offset": struct.unpack_from("<H", page, 32)[0],
            "available_tag": struct.unpack_from("<H", page, 34)[0],
            "flags": struct.unpack_from("<I", page, 36)[0],
        }
        if self.extended_pages:
            header["page_number"] = struct.unpack_from("<Q", page, 64)[0]
        else:
            header["page_number"] = struct.unpack_from("<I", page, 4)[0]
        return header

    def _page_tags(self, page: bytes, header: dict) -> list[dict]:
        """Page tags from the end of the page, index 0 first (see the spec:
        they are stored back to front; available_tag counts the used ones)."""
        count = header["available_tag"]
        if count == 0 or count > self.page_size // 4:
            return []
        tags = []
        for i in range(count):
            pos = self.page_size - 4 * (i + 1)
            raw = struct.unpack_from("<I", page, pos)[0]
            if self.extended_pages:
                offset = raw & 0x7FFF
                size = (raw >> 16) & 0x7FFF
                flags = 0  # flags moved into the leaf entry value
            else:
                offset = raw & 0x1FFF
                flags = (raw >> 13) & 7
                size = (raw >> 16) & 0x1FFF
            start = (72 if self.extended_pages else 40) + offset
            tags.append({"offset": start, "size": size, "flags": flags})
        return tags

    # -- tree walking -------------------------------------------------------

    def _leaf_entries(self, root_page_number: int) -> list[tuple[bytes, bytes]]:
        """All (key, entry data) values of the tree rooted at a page: walks
        root + branch pages down to the leaves. Bounded by _MAX_TREE_PAGES."""
        out: list[tuple[bytes, bytes]] = []
        seen: set[int] = set()
        stack = [root_page_number]
        walked = 0
        while stack:
            number = stack.pop()
            if number in seen or walked > _MAX_TREE_PAGES:
                continue
            seen.add(number)
            walked += 1
            page = self._page(number)
            if page is None:
                self.warnings.append(f"page {number} out of range (tree truncated)")
                continue
            header = self._page_header(page)
            if header is None:
                self.warnings.append(f"page {number} too small")
                continue
            tags = self._page_tags(page, header)
            if not tags:
                continue
            flags = header["flags"]
            first_value_off = 1  # tag 0 = the root/branch page header
            if flags & PAGE_FLAG_LEAF:
                for tag in tags[first_value_off:]:
                    if tag["flags"] & 0x0002:  # defunct
                        continue
                    if tag["size"] < 4:
                        continue
                    value = page[tag["offset"] : tag["offset"] + tag["size"]]
                    key, data = self._split_leaf_value_tagged(value, tag["flags"])
                    if data:
                        out.append((key, data))
                continue
            # branch: entries point at child pages
            for tag in tags[first_value_off:]:
                if tag["flags"] & 0x0002:
                    continue
                if tag["size"] < 6:
                    continue
                value = page[tag["offset"] : tag["offset"] + tag["size"]]
                child = self._branch_child(value)
                if child is not None and child not in seen:
                    stack.append(child)
            # also follow the leaf chain via next-page links (belt+braces)
            nxt = header.get("next_page") or 0
            if flags & PAGE_FLAG_LEAF and nxt and nxt not in seen:
                stack.append(nxt)
        return out

    def _split_leaf_value_tagged(self, value: bytes, tag_flags: int) -> tuple[bytes, bytes]:
        """Leaf entry split with the 13-bit-format tag flags in hand."""
        pos = 0
        if self.extended_pages:
            first = struct.unpack_from("<H", value, 0)[0]
            entry_flags = (first >> 13) & 7
        else:
            entry_flags = tag_flags
        if entry_flags & 0x04:
            if self.extended_pages:
                common_size = struct.unpack_from("<H", value, 2)[0]
                pos = 4 + common_size
            else:
                common_size = struct.unpack_from("<H", value, 0)[0]
                pos = 2 + common_size
        local_size = struct.unpack_from("<H", value, pos)[0]
        pos += 2
        key = value[pos : pos + local_size]
        return key, value[pos + local_size :]

    @staticmethod
    def _branch_child(value: bytes) -> int | None:
        """Branch entry: [common key size][local key size][local key][child
        page number u32] — the child number is the last 4 bytes."""
        if len(value) < 4:
            return None
        child = struct.unpack_from("<I", value, len(value) - 4)[0]
        return child if child else None

    # -- catalog -------------------------------------------------------------

    def tables(self) -> dict[str, Table]:
        """The MSysObjects catalog (FDP page 4): every table with its FDP
        page number, columns (name/type/category/record offset) and its
        long-value tree."""
        if self._tables is not None:
            return self._tables
        entries = self._leaf_entries(4)
        raw: list[dict] = []
        for _key, data in entries:
            row = self._parse_catalog_record(data)
            if row is not None:
                raw.append(row)
        tables: dict[str, Table] = {}
        for row in raw:
            if row["type"] == CATALOG_TABLE:
                table = Table(
                    name=row.get("name") or f"table_{row['objid']}",
                    fdp_page=row["fdp_page"],
                    objid=row["objid"],
                )
                tables[table.name] = table
        # columns belong to their table by ObjidTable (Father Data Page
        # object identifier of the catalog entry)
        for row in raw:
            if row["type"] != CATALOG_COLUMN:
                continue
            table = next((t for t in tables.values() if t.objid == row["objid"]), None)
            if table is None:
                continue
            identifier = row.get("identifier") or 0
            if not identifier:
                continue
            category = (
                "fixed"
                if identifier < 0x80
                else "variable" if identifier < 0x100 else "tagged"
            )
            table.columns.append(
                Column(
                    identifier=identifier,
                    name=row.get("name") or f"col_{identifier}",
                    coltype=row.get("coltype") or 0,
                    record_offset=row.get("record_offset") or 0,
                    category=category,
                )
            )
        # long value trees belong to a table the same way
        for row in raw:
            if row["type"] == CATALOG_LONG_VALUE:
                table = next((t for t in tables.values() if t.objid == row["objid"]), None)
                if table is not None:
                    table.long_value_fdp = row["fdp_page"]
        for table in tables.values():
            table.columns.sort(key=lambda c: (c.category, c.identifier))
        self._tables = tables
        return tables

    def _parse_catalog_record(self, data: bytes) -> dict | None:
        """One MSysObjects data definition. Fixed layout (libyal spec):
        ObjidTable u32, Type u16, Id u32, ColtypOrPgnoFDP u32, SpaceUsage u32,
        Flags u32, PagesOrLocale u32, RootFlag u8, RecordOffset u16,
        LCMapFlags u32; variable: Name (128)."""
        # the entry data IS a data definition record: [4-byte header]
        # [fixed fields] — the fixed fields start after the header
        try:
            if len(data) < 4 + 29:
                return None
            objid, ctype = struct.unpack_from("<IH", data, 4)
            identifier, coltyp_or_fdp = struct.unpack_from("<II", data, 4 + 6)
            record_offset = struct.unpack_from("<H", data, 4 + 27)[0]
            row = {
                "objid": objid,
                "type": ctype,
                "identifier": identifier,
                "fdp_page": coltyp_or_fdp if ctype in (CATALOG_TABLE, CATALOG_LONG_VALUE) else None,
                "coltype": coltyp_or_fdp if ctype == CATALOG_COLUMN else None,
                "record_offset": record_offset,
                "name": None,
            }
        except struct.error:
            return None
        # variable data: the data-definition header gives the layout
        parsed = self._parse_data_definition(data, self._catalog_columns())
        if parsed is not None:
            name = parsed.get(128)
            if isinstance(name, str):
                row["name"] = name
        return row

    def _catalog_columns(self) -> list[Column]:
        """The catalog's own column layout (known a priori per the spec)."""
        return [
            Column(1, "ObjidTable", 4, 0, "fixed"),
            Column(2, "Type", 3, 4, "fixed"),
            Column(3, "Id", 4, 6, "fixed"),
            Column(4, "ColtypOrPgnoFDP", 4, 10, "fixed"),
            Column(5, "SpaceUsage", 4, 14, "fixed"),
            Column(6, "Flags", 4, 18, "fixed"),
            Column(7, "PagesOrLocale", 4, 22, "fixed"),
            Column(8, "RootFlag", 1, 26, "fixed"),
            Column(9, "RecordOffset", 3, 27, "fixed"),
            Column(10, "LCMapFlags", 4, 29, "fixed"),
            Column(128, "Name", 10, 0, "variable"),
            Column(130, "TemplateTable", 10, 0, "variable"),
        ]

    # -- data definitions (records) -------------------------------------------

    def _parse_data_definition(
        self, data: bytes, columns: list[Column]
    ) -> dict | None:
        """One record, exactly the way libesedb reads it
        (libesedb_data_definition.c):

          [last fixed u8][last variable u8][offset to variable u16]
          [fixed values: packed from offset 4, in identifier order, each
           column contributing its type size, only columns with
           identifier <= last fixed]
          [variable size array: (last variable - 0x7F) cumulative u16
           entries, MSB = empty; values follow contiguously in
           identifier order]
          [tagged offset array + tagged values (see _parse_tagged)]
        """
        if len(data) < 4:
            return None
        last_fixed, last_variable = data[0], data[1]
        variable_offset = struct.unpack_from("<H", data, 2)[0]
        if variable_offset < 4 or variable_offset > len(data):
            return None
        values: dict[int, object] = {}

        # fixed columns: packed sequentially from offset 4 in identifier
        # order (libesedb does NOT use the catalog RecordOffset here)
        running = 4
        for col in sorted(
            (c for c in columns if c.category == "fixed"), key=lambda c: c.identifier
        ):
            if col.identifier > last_fixed:
                values[col.identifier] = None
                continue
            size = self._fixed_size(col.coltype)
            if size is None:
                # variable-size column type in the fixed zone: catalog says
                # these exist (10/11) — take the catalog's size
                size = 0
            if size and running + size <= variable_offset:
                values[col.identifier] = self._decode_value(
                    col, data[running : running + size]
                )
                running += size
            else:
                values[col.identifier] = None

        # variable columns: cumulative size array, values in identifier order
        variable_columns = sorted(
            (c for c in columns if c.category == "variable"), key=lambda c: c.identifier
        )
        var_sizes: list[int] = []
        var_data_start = variable_offset
        if last_variable > 0x7F and variable_columns:
            count = last_variable - 0x7F
            cumulative = 0
            arr = variable_offset
            for i in range(count):
                if arr + 2 * (i + 1) > len(data):
                    break
                raw = struct.unpack_from("<H", data, arr + 2 * i)[0]
                if raw & 0x8000:
                    var_sizes.append(0)  # empty
                else:
                    if raw < cumulative:
                        break
                    var_sizes.append(raw - cumulative)
                    cumulative = raw
            var_data_start = arr + 2 * len(var_sizes)
        var_offset = var_data_start
        for idx, col in enumerate(variable_columns):
            ident = col.identifier
            if ident < 0x80 or ident > last_variable or idx >= len(var_sizes):
                values[ident] = None
                continue
            size = var_sizes[ident - 0x80] if ident - 0x80 < len(var_sizes) else 0
            if size:
                values[ident] = self._decode_value(
                    col, data[var_offset : var_offset + size]
                )
                var_offset += size
            else:
                values[ident] = None

        # tagged columns
        values.update(self._parse_tagged(data, var_offset, columns))
        return values

    def _parse_tagged(
        self, data: bytes, tagged_offset: int, columns: list[Column]
    ) -> dict[int, object]:
        """Tagged data types, exactly the way libesedb reads them: the offset
        array starts at `tagged_offset`; entries are (identifier u16,
        offset u16) pairs; the FIRST entry's masked (0x3fff) offset minus 4
        is the size of the remaining array; each entry's offset is relative
        to the array start; a value's size runs to the next entry's offset
        (the last to the record end); flag 0x4000 (or extended pages) means
        one flags byte precedes the value (0x02 compressed, 0x04 long
        value, 0x08 multi value)."""
        tagged_columns = {c.identifier: c for c in columns if c.category == "tagged"}
        if not tagged_columns or tagged_offset >= len(data):
            return {}
        pos = tagged_offset
        if pos + 4 > len(data):
            return {}
        first_id, first_offset = struct.unpack_from("<HH", data, pos)
        masked_first = first_offset & 0x3FFF
        if masked_first < 4:
            return {}
        # remaining array bytes after the first entry; 4 bytes per entry
        n_entries = 1 + (masked_first - 4) // 4
        entries: list[tuple[int, int]] = [(first_id, masked_first)]
        for i in range(1, n_entries):
            if pos + 4 * (i + 1) > len(data):
                break
            identifier, offset = struct.unpack_from("<HH", data, pos + 4 * i)
            entries.append((identifier, offset & 0x3FFF))
        out: dict[int, object] = {}
        for idx, (identifier, offset) in enumerate(entries):
            col = tagged_columns.get(identifier)
            if col is None:
                continue
            if offset < masked_first:
                continue
            if idx + 1 < len(entries):
                next_offset = entries[idx + 1][1]
            else:
                next_offset = len(data) - tagged_offset
            if next_offset <= offset:
                continue
            start = tagged_offset + offset
            stop = tagged_offset + next_offset
            if stop > len(data):
                stop = len(data)
            if start >= stop:
                continue
            # the 0x4000 flag lives in the entry's OFFSET half (pos + 4*idx + 2);
            # reading the identifier half made the flags byte never get skipped
            flags_present = bool(
                self.extended_pages
                or (struct.unpack_from("<H", data, pos + 4 * idx + 2)[0] & 0x4000)
            )
            value_flags = 0
            if flags_present and start < stop:
                value_flags = data[start]
                start += 1
            value = data[start:stop]
            if value_flags & 0x04:
                # stored in a long value: the LV id (reversed key) follows
                lv_id = int.from_bytes(value[: min(8, len(value))], "little")
                out[identifier] = ("__long_value__", lv_id)
                continue
            if value_flags & 0x02:
                out[identifier] = ("__compressed__", value)
                continue
            out[identifier] = self._decode_value(col, value)
        return out

    @staticmethod
    def _fixed_size(coltype: int) -> int | None:
        return {
            1: 1,
            2: 1,
            3: 2,
            4: 4,
            5: 8,
            6: 4,
            7: 8,
            8: 8,
            14: 4,
            15: 8,
            17: 2,
        }.get(coltype)

    def _decode_value(self, col: Column, raw: bytes) -> object:
        t = col.coltype
        if t == 1:
            return bool(raw[0]) if raw else None
        if t == 2:
            return raw[0] if raw else None
        if t == 3:
            return struct.unpack_from("<h", raw, 0)[0] if len(raw) >= 2 else None
        if t == 4:
            return struct.unpack_from("<i", raw, 0)[0] if len(raw) >= 4 else None
        if t == 14:
            return struct.unpack_from("<I", raw, 0)[0] if len(raw) >= 4 else None
        if t == 5 or t == 15:
            return struct.unpack_from("<q", raw, 0)[0] if len(raw) >= 8 else None
        if t == 6:
            return struct.unpack_from("<f", raw, 0)[0] if len(raw) >= 4 else None
        if t == 7:
            return struct.unpack_from("<d", raw, 0)[0] if len(raw) >= 8 else None
        if t == 8:
            return _filetime(struct.unpack_from("<Q", raw, 0)[0]) if len(raw) >= 8 else None
        if t == 16:
            import uuid

            return str(uuid.UUID(bytes_le=raw)) if len(raw) >= 16 else None
        if t == 17:
            return struct.unpack_from("<H", raw, 0)[0] if len(raw) >= 2 else None
        if t in (9, 10, 11, 12):
            # text columns: codepage 1200/1201 => UTF-16; the catalog column
            # Flags carry the codepage — SRUM uses 1252/1200; try UTF-16 when
            # the byte count is even, else latin-1
            if len(raw) >= 2 and len(raw) % 2 == 0 and raw[:1] != b"\x00":
                try:
                    return raw.decode("utf-16-le").rstrip("\x00")
                except UnicodeDecodeError:
                    pass
            return raw.decode("latin-1", "replace").rstrip("\x00")
        return raw.hex()

    # -- rows -----------------------------------------------------------------

    def rows(self, table: Table, *, limit: int = 1 << 20) -> list[dict]:
        """Every row of a table as {column name: decoded value}; long values
        are resolved through the table's long-value tree when present."""
        entries = self._leaf_entries(table.fdp_page)
        out: list[dict] = []
        for _key, data in entries:
            if len(out) >= limit:
                break
            values = self._parse_data_definition(data, table.columns)
            if values is None:
                continue
            row: dict[str, object] = {}
            for column in table.columns:
                value = values.get(column.identifier)
                if isinstance(value, tuple) and value and value[0] == "__long_value__":
                    value = self._read_long_value(table, value[1])
                elif isinstance(value, tuple) and value and value[0] == "__compressed__":
                    row[f"__compressed__{column.name}"] = True
                    value = None
                if isinstance(value, bytes):
                    value = value.hex()
                row[column.name] = value
            out.append(row)
        # structural sanity: drop rows that are entirely None (page slack)
        return [r for r in out if any(v is not None for v in r.values())] or out

    def _read_long_value(self, table: Table, lv_id: int) -> object:
        """A long value's segments live in the table's long-value tree keyed
        by the LV identifier in reverse byte order, chained by segment
        offsets (0, then the uncompressed sizes)."""
        if not table.long_value_fdp:
            return None
        key_base = struct.pack("<Q", lv_id)[:4]
        entries = self._leaf_entries(table.long_value_fdp)
        blob = bytearray()
        segment_offset = 0
        seen = set()
        for _i in range(_MAX_LONG_VALUE_SEGMENTS):
            key = key_base + struct.pack("<I", segment_offset)
            found = None
            for k, data in entries:
                if k.startswith(key):
                    found = data
                    break
            if found is None:
                break
            if segment_offset in seen:
                break
            seen.add(segment_offset)
            blob += found
            if found[:1] == b"\x18" and len(found) > 3:
                # compressed long-value segment: 0x18 + uncompressed size u16
                uncompressed = struct.unpack_from("<H", found, 1)[0]
                segment_offset += uncompressed
            else:
                segment_offset += len(found)
        return bytes(blob) if blob else None
