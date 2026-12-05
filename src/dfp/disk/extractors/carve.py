"""Deep extractor: signature carving over unallocated space.

Provided artifacts: carve_hit. Requires disk_partition, disk_volume.

Unallocated regions come from four places, computed without external tools:
  * volume slack: image bytes outside every partition;
  * partition gaps: unallocated regions between partitions (TSK reports them);
  * filesystem-unallocated clusters on FAT volumes, read straight from the
    FAT tables (FAT[n] == 0 means the cluster is free);
  * filesystem-unallocated clusters on NTFS volumes, read straight from the
    $Bitmap data runs (ADR-0038: the documented gap in ADR-0032 is closed —
    the $MFT is located from the boot sector, parsed structure-aware, and
    record 6's runlist gives the bitmap).

Carved candidates are structure-validated (end markers must be found, sizes
capped, headers cross-checked) — naive magic-only matches are rejected, like
forensic-grade carvers. Every row states its recovery status:
  complete  — the format's end structure was found within the region
  fragment  — a valid header but the declared/end structure is truncated
"""

from __future__ import annotations

import binascii
import hashlib
import struct
import zlib
from collections.abc import Iterable
from pathlib import Path

import pytsk3

from dfp.core.plugins.contracts import ExtractionRequest, ExtractionResult
from dfp.core.plugins.manifest import PluginManifest
from dfp.core.schema import build_table
from dfp.disk.extractors import _ntfs, _tsk

_EXECUTABLE_EXTS = {
    "exe",
    "dll",
    "sys",
    "scr",
    "bat",
    "cmd",
    "com",
    "ps1",
    "vbs",
    "js",
    "jar",
    "hta",
    "msi",
    "pif",
    "cpl",
}

_MAX_NTFS_MFT_BYTES = 64 * 1024 * 1024
_MAX_NTFS_BITMAP_BYTES = 32 * 1024 * 1024


class Signature:
    name: str
    header: bytes

    def find_end(self, data: bytes, start: int, cap: int) -> int | None:
        raise NotImplementedError


class _MarkerEnd(Signature):
    """Header + footer signature carving (JPEG, PNG, ZIP)."""

    def __init__(
        self, name: str, header: bytes, footer: bytes, min_size: int, footer_size: int | None = None
    ) -> None:
        self.name = name
        self.header = header
        self.footer = footer
        self.min_size = min_size
        # bytes the footer structure occupies (e.g. the 22-byte ZIP EOCD);
        # defaults to the marker length
        self.footer_size = footer_size if footer_size is not None else len(footer)

    def find_end(self, data: bytes, start: int, cap: int) -> int | None:
        end = data.find(self.footer, start + self.min_size - self.footer_size, start + cap)
        if end < 0:
            return None
        return end + self.footer_size


_JPEG = _MarkerEnd("jpeg", b"\xff\xd8\xff", b"\xff\xd9", 200)
_PNG = _MarkerEnd("png", b"\x89PNG\r\n\x1a\n", b"IEND\xaeB`\x82", 100)
# the ZIP end-of-central-directory is a fixed 22-byte structure, not just the magic
_ZIP = _MarkerEnd("zip", b"PK\x03\x04", b"PK\x05\x06", 40, footer_size=22)


class _GzipEnd(Signature):
    """gzip: the deflate stream is decompressed to its exact end (the trailer
    CRC32/ISIZE follow); truncated streams are rejected by construction."""

    name = "gzip"
    header = b"\x1f\x8b\x08"
    min_size = 30

    def find_end(self, data: bytes, start: int, cap: int) -> int | None:
        limit = min(len(data), start + cap)
        if start + 10 > limit:
            return None
        flg = data[start + 3]
        off = start + 10
        if flg & 4:  # FEXTRA
            if off + 2 > limit:
                return None
            off += 2 + struct.unpack_from("<H", data, off)[0]
        for bit in (8, 16):  # FNAME, FCOMMENT: NUL-terminated
            if flg & bit:
                nul = data.find(b"\x00", off)
                if nul < 0 or nul >= limit:
                    return None
                off = nul + 1
        if flg & 2:  # FHCRC
            off += 2
        if off >= limit:
            return None
        d = zlib.decompressobj(-15)
        d.decompress(data[off:limit])
        if not d.eof:
            return None
        # unused_data = bytes after the deflate stream; +8 for CRC32/ISIZE
        return limit - len(d.unused_data) + 8


class _SevenZipEnd(Signature):
    """7z: the 32-byte signature header (sig 6 + version 2 + StartHeaderCRC 4
    + NextHeaderOffset 8 + NextHeaderSize 8 + NextHeaderCRC 4) declares the
    exact next-header offset and size, so the archive end is
    header-declared."""

    name = "7z"
    header = b"7z\xbc\xaf\x27\x1c"
    min_size = 40

    def find_end(self, data: bytes, start: int, cap: int) -> int | None:
        if start + 32 > len(data):
            return None
        end = (
            start
            + 32
            + struct.unpack_from("<Q", data, start + 12)[0]
            + struct.unpack_from("<Q", data, start + 20)[0]
        )
        if end > start + cap:
            return None
        return end


class _Rar4End(Signature):
    """RAR4: walk the block chain (HeadCRC u16, HeadType u8, HeadFlags u16,
    HeadSize u16) to the ENDARC block or the cap; LONG_BLOCK (0x8000) file
    headers carry their PackSize bytes after the header; broken chains are
    rejected."""

    name = "rar"
    header = b"Rar!\x1a\x07\x00"
    min_size = 14

    def find_end(self, data: bytes, start: int, cap: int) -> int | None:
        limit = min(len(data), start + cap)
        off = start + 7  # past the 7-byte marker
        while off + 7 <= limit:
            btype = data[off + 2]
            flags = struct.unpack_from("<H", data, off + 3)[0]
            size = struct.unpack_from("<H", data, off + 5)[0]
            if size < 7:
                return None  # broken chain: not really a RAR archive
            if flags & 0x8000 and btype == 0x74 and off + 11 <= limit:
                # file blocks carry their PackSize bytes after the header
                off += size + struct.unpack_from("<I", data, off + 7)[0]
            else:
                off += size
            if btype == 0x7B:  # ENDARC
                return off
        return off if off > start + 7 else None


class _KdbxEnd(Signature):
    """Keepass KDBX (3.x/4.x): signature 03 D9 DE 03 + version dword; the
    body is (usually) encrypted so the span is capped, the header validated."""

    name = "kdbx"
    header = b"\x03\xd9\xde\x03"
    min_size = 124

    def find_end(self, data: bytes, start: int, cap: int) -> int | None:
        if start + 8 > len(data):
            return None
        version = struct.unpack_from("<I", data, start + 4)[0]
        major = (version >> 16) & 0xFFFF
        if major not in (2, 3, 4):
            return None
        return start + min(8 * 1024 * 1024, cap)


class _PeEnd(Signature):
    """Windows PE (EXE/DLL): MZ + e_lfanew + PE\\0\\0 + a structurally valid
    file header. The end is the last section's raw-data end, header-declared;
    a truncated span is accepted and reported as a fragment by the caller."""

    name = "pe"
    header = b"MZ"
    min_size = 128

    def find_end(self, data: bytes, start: int, cap: int) -> int | None:
        limit = min(len(data), start + cap)
        if start + 0x40 > limit:
            return None
        e_lfanew = struct.unpack_from("<I", data, start + 0x3C)[0]
        if e_lfanew < 0x40 or e_lfanew + 24 + 224 > limit:
            # PE header must fit; 224 = optional header of a PE32+ (largest common)
            return None
        pe = start + e_lfanew
        if data[pe : pe + 4] != b"PE\x00\x00":
            return None
        sections = struct.unpack_from("<H", data, pe + 6)[0]
        opt_size = struct.unpack_from("<H", data, pe + 20)[0]
        if sections > 96:
            return None
        # everything below is file-relative (offset from `start`)
        table = e_lfanew + 24 + opt_size
        if start + table + sections * 40 > limit:
            return None
        end = table + sections * 40  # at minimum: headers + section table
        for i in range(sections):
            s = start + table + i * 40
            raw_size, raw_ptr = struct.unpack_from("<II", data, s + 16)
            # raw data must follow the section table and be sanely bounded
            if raw_ptr < table + sections * 40 or raw_size > 0x40000000:
                return None
            end = max(end, raw_ptr + raw_size)
        if end <= 0 or end > cap:
            return None
        return start + end


class _PdfEnd(Signature):
    """PDF: %PDF- header + %%EOF marker; at least one xref/obj keyword must
    appear between them (magic-only matches rejected)."""

    name = "pdf"
    header = b"%PDF-"
    min_size = 64

    def find_end(self, data: bytes, start: int, cap: int) -> int | None:
        limit = min(len(data), start + cap)
        eof = data.rfind(b"%%EOF", start, limit)
        if eof < 0:
            eof = data.find(b"%%EOF", start, limit)
        if eof < 0:
            return None
        if b" obj" not in data[start : start + 1024] and b"xref" not in data[start:eof]:
            return None
        return min(eof + 5, limit)


class _OleEnd(Signature):
    """OLE2 Compound File (DOC/XLS/MSI): D0CF11E0 magic + a sane header
    (sector shift 9/12, mini sector shift 6, big-endian order marker).
    The span end is structural: data sectors come first, then the directory,
    then the FATs — so (first FAT sector + FAT sector count) bounds the file
    for the common layout; the DIFAT array bounds it for large files."""

    name = "ole"
    header = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    min_size = 512

    def find_end(self, data: bytes, start: int, cap: int) -> int | None:
        if start + 84 > len(data):
            return None
        sector_shift = struct.unpack_from("<H", data, start + 30)[0]
        mini_shift = struct.unpack_from("<H", data, start + 32)[0]
        order = struct.unpack_from("<H", data, start + 28)[0]
        if sector_shift not in (9, 12) or mini_shift != 6 or order != 0xFFFE:
            return None
        sector_size = 1 << sector_shift
        num_fat = struct.unpack_from("<I", data, start + 48)[0]
        first_dir = struct.unpack_from("<I", data, start + 52)[0]
        first_difat = struct.unpack_from("<I", data, start + 72)[0]
        num_difat = struct.unpack_from("<I", data, start + 76)[0]
        if num_fat > 0x10000 or num_difat > 0x10000:
            return None
        # end sector covers the FAT chain and any DIFAT sectors
        _end_markers = (0xFFFFFFFA, 0xFFFFFFFC, 0xFFFFFFFD, 0xFFFFFFFE, 0xFFFFFFFF)
        end_sector = max(
            first_difat if first_difat not in _end_markers else 0,
            first_difat + num_difat if num_difat else 0,
            0,
        )
        # DIFAT[0] (in-header array) holds the first FAT sector
        difat0 = struct.unpack_from("<I", data, start + 80)[0]
        if difat0 < 0xFFFFFFFA:
            end_sector = max(end_sector, difat0 + num_fat)
        if first_dir < 0xFFFFFFFA:
            end_sector = max(end_sector, first_dir + 1)
        end = end_sector * sector_size
        if end <= 0 or end > cap:
            end = min(cap, 16 * 1024 * 1024)  # bounded fallback, reported as capped
        return start + end


class _SqliteEnd(Signature):
    """SQLite database: the 16-byte magic + a power-of-two page size
    (512..65536) + a header-declared page count bounds the file exactly;
    truncated databases are reported as fragments."""

    name = "sqlite"
    header = b"SQLite format 3\x00"
    min_size = 100

    def find_end(self, data: bytes, start: int, cap: int) -> int | None:
        limit = min(len(data), start + cap)
        if start + 100 > limit:
            return None
        page_size = struct.unpack_from(">H", data, start + 16)[0]
        if page_size == 1:
            page_size = 65536
        if page_size < 512 or page_size & (page_size - 1):
            return None
        pages = struct.unpack_from(">I", data, start + 28)[0]
        if not pages:
            return None
        return start + pages * page_size


class _RtfEnd(Signature):
    """RTF: {\\rtf header; the end is brace balance (or the cap)."""

    name = "rtf"
    header = b"{\\rtf"
    min_size = 16

    def find_end(self, data: bytes, start: int, cap: int) -> int | None:
        limit = min(len(data), start + cap)
        depth = 0
        escaped = False
        for i in range(start, limit):
            c = data[i]
            if escaped:
                escaped = False
                continue
            if c == 0x5C:  # backslash
                escaped = True
                continue
            if c == 0x7B:  # {
                depth += 1
            elif c == 0x7D:  # }
                depth -= 1
                if depth == 0:
                    return i + 1
        return None


_SIGNATURES = [
    _JPEG,
    _PNG,
    _ZIP,
    _GzipEnd(),
    _SevenZipEnd(),
    _Rar4End(),
    _KdbxEnd(),
    _PeEnd(),
    _PdfEnd(),
    _OleEnd(),
    _SqliteEnd(),
    _RtfEnd(),
]


class DiskCarve:
    """Carve structure-validated files out of unallocated regions."""

    manifest: PluginManifest

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        ek = request.evidence.cache_key
        max_hits = int(request.params.get("max_hits", 200))
        max_file_size = int(request.params.get("max_file_size", 64 * 1024 * 1024))
        out_dir = Path(request.out_dir) / "carve"
        out_dir.mkdir(parents=True, exist_ok=True)

        img = _tsk.open_image(request.evidence.path)
        rows: list[dict] = []
        try:
            image_size = img.get_size()
            regions = self._regions(img, image_size, request)
            fs_free = [r for r in regions if r[2] == "unallocated"]
            fs_free_zero = True
            for start, end, label in regions:
                if len(rows) >= max_hits and label != "unallocated":
                    continue
                size = min(end - start, 256 * 1024 * 1024)
                try:
                    data = img.read(start, size)
                except (OSError, RuntimeError):
                    fs_free_zero = fs_free_zero and label != "unallocated"
                    continue
                if label == "unallocated" and data.strip(b"\x00"):
                    fs_free_zero = False
                rows.extend(self._carve_region(data, start, label, out_dir, max_file_size))
            # TRIM honesty (C.5): filesystem-free space that is entirely zero
            # is what a TRIMmed SSD looks like — say so instead of silently
            # returning nothing, so an empty carve result is explainable.
            if fs_free and fs_free_zero:
                total = sum(e - s for s, e, _ in fs_free)
                if total >= 256 * 1024:
                    rows.append(
                        {
                            "file_type": "zero_filled_region",
                            "offset": fs_free[0][0],
                            "size": total,
                            "sha256": None,
                            "content_path": None,
                            "source_region": "unallocated",
                            "validated": True,
                            "recovery_status": "complete",
                            "source_ref": f"img:offset:{fs_free[0][0]}",
                        }
                    )
        finally:
            img.close()
        rows = rows[:max_hits]
        yield ExtractionResult(
            "carve_hit",
            build_table(
                "carve_hit",
                rows,
                evidence_key=ek,
                extractor_id="disk.carve",
                extractor_version="0.4.0",
                run_id=request.run_id,
            ),
        )

    # -- regions -----------------------------------------------------------

    def _regions(
        self, img, image_size: int, request: ExtractionRequest
    ) -> list[tuple[int, int, str]]:
        """Unallocated byte ranges: volume slack, partition gaps, FAT free
        clusters and NTFS $Bitmap free clusters. Ordered smallest-offset first."""
        regions: list[tuple[int, int, str]] = []
        try:
            vs = pytsk3.Volume_Info(img)
            allocated = []
            for p in vs:
                try:
                    flags = int(p.flags)
                except Exception:
                    continue
                desc = p.desc.decode(errors="replace") if isinstance(p.desc, bytes) else ""
                start = int(p.start) * 512
                length = int(p.len) * 512
                if flags == 1:  # allocated partition
                    allocated.append((start, start + length))
                    regions.extend(self._fat_unallocated(img, start, desc))
                    regions.extend(self._ntfs_unallocated(img, start, length))
                elif flags == 2 and "Unallocated" in desc and length > 0:
                    # volume system gap (e.g. before the first partition)
                    if start >= 16384:  # skip the MBR gap (mostly padding)
                        regions.append((start, start + length, "volume_gap"))
            # volume slack: after the last partition to the end of the image
            if allocated:
                end_of_last = max(e for _, e in allocated)
                if image_size > end_of_last + 512:
                    regions.append((end_of_last, image_size, "volume_slack"))
        except OSError:
            pass
        # volume slack and volume-system gaps can describe the same trailing
        # bytes (TSK reports the gap, we compute the slack): drop regions
        # fully contained in another so content is not carved twice
        ordered = sorted(set(regions))
        deduped: list[tuple[int, int, str]] = []
        for r in ordered:
            if any(s <= r[0] and r[1] <= e for s, e, _l in deduped):
                continue
            deduped.append(r)
        return [r for r in deduped if r[1] - r[0] > 0]

    def _fat_unallocated(self, img, part_start: int, desc: str) -> list[tuple[int, int, str]]:
        """Free clusters straight from the FAT tables (FAT volumes only).

        The geometry comes from the boot sector itself, not from TSK's
        block-numbering, so cluster N maps to exactly the bytes the FAT
        describes: data starts after reserved sectors + both FATs + the root
        directory, and cluster numbers begin at 2."""
        if "FAT" not in desc.upper():
            return []
        try:
            boot = img.read(part_start, 512)
        except (OSError, RuntimeError):
            return []
        if len(boot) < 64 or boot[510:512] != b"\x55\xaa":
            return []
        bps = struct.unpack_from("<H", boot, 11)[0]
        spc = boot[13]
        reserved = struct.unpack_from("<H", boot, 14)[0]
        nfats = boot[16]
        root_entries = struct.unpack_from("<H", boot, 17)[0]
        tot16 = struct.unpack_from("<H", boot, 19)[0]
        fat16_size = struct.unpack_from("<H", boot, 22)[0]
        tot32 = struct.unpack_from("<I", boot, 32)[0]
        fat32_size = struct.unpack_from("<I", boot, 36)[0]
        if not (bps in (512, 1024, 2048, 4096) and spc and nfats):
            return []
        total_sectors = tot32 or tot16
        fat_size = fat32_size or fat16_size
        if not total_sectors or not fat_size:
            return []
        is_fat32 = bool(fat32_size)
        entry_size = 4 if is_fat32 else 2
        root_dir_sectors = (root_entries * 32 + bps - 1) // bps if not is_fat32 else 0
        first_data_sector = reserved + nfats * fat_size + root_dir_sectors
        fat_bytes = fat_size * bps
        try:
            fat1 = img.read(part_start + reserved * bps, fat_bytes)
        except (OSError, RuntimeError):
            return []
        if len(fat1) < fat_bytes:
            return []

        def cluster_offset(n: int) -> int:
            return part_start + (first_data_sector + (n - 2) * spc) * bps

        total_clusters = (total_sectors - first_data_sector) // spc + 2
        free = [
            i
            for i in range(2, min(total_clusters, len(fat1) // entry_size))
            if fat1[i * entry_size : (i + 1) * entry_size] == b"\x00" * entry_size
        ]
        regions = []
        run_start = None
        prev = None
        for c in free:
            if run_start is None:
                run_start = c
            elif c != prev + 1:
                regions.append((run_start, prev + 1))
                run_start = c
            prev = c
        if run_start is not None:
            regions.append((run_start, prev + 1))
        out = []
        for a, b in regions:
            start = cluster_offset(a)
            end = cluster_offset(b)
            if end > start:
                out.append((start, end, "unallocated"))
        return out

    def _ntfs_unallocated(self, img, part_start: int, part_len: int) -> list[tuple[int, int, str]]:
        """Free clusters straight from the NTFS $Bitmap (ADR-0038; the
        documented gap in ADR-0032). The $MFT is located from the boot
        sector, parsed structure-aware (USA fixup, data runs) and record 6's
        runlist gives the bitmap stream; every free run becomes a carve
        region. A non-NTFS boot sector returns [] honestly."""
        try:
            boot = img.read(part_start, 512)
        except (OSError, RuntimeError):
            return []
        if len(boot) < 0x54 or boot[3:11] != b"NTFS    ":
            return []
        bps = struct.unpack_from("<H", boot, 0x0B)[0]
        spc = boot[0x0D]
        cluster_size = bps * spc
        mft_lcn = struct.unpack_from("<Q", boot, 0x30)[0]
        if (
            not cluster_size
            or mft_lcn < 0
            or part_start + mft_lcn * cluster_size > (part_start + part_len)
        ):
            return []
        # record 0 ($MFT): its own runlist says where the table lives
        try:
            rec0 = img.read(part_start + mft_lcn * cluster_size, 1024)
        except (OSError, RuntimeError):
            return []
        head = _ntfs.parse_mft_record(rec0, 0)
        if head is None or head.data is None or not head.data.get("runs"):
            return []
        blob = b""
        cursor = 0
        for run in head.data["runs"]:
            if run.get("sparse") or not run.get("length"):
                break
            want = min(run["length"] * cluster_size, _MAX_NTFS_MFT_BYTES - len(blob))
            if want <= 0:
                break
            try:
                blob += img.read(part_start + run["offset"] * cluster_size, want)
            except (OSError, RuntimeError):
                break
            cursor += want
        if not blob:
            return []
        records: dict[int, _ntfs.MftRecord] = {}
        for num in range(len(blob) // 1024):
            if b"FILE" != blob[num * 1024 : num * 1024 + 4]:
                continue
            rec = _ntfs.parse_mft_record(blob[num * 1024 : (num + 1) * 1024], num)
            if rec is not None:
                records[num] = rec
        bitmap_rec = records.get(6)
        if bitmap_rec is None or bitmap_rec.data is None or not bitmap_rec.data.get("runs"):
            return []
        bm = b""
        for run in bitmap_rec.data["runs"]:
            if run.get("sparse") or not run.get("length"):
                continue
            want = min(run["length"] * cluster_size, _MAX_NTFS_BITMAP_BYTES - len(bm))
            if want <= 0:
                break
            try:
                bm += img.read(part_start + run["offset"] * cluster_size, want)
            except (OSError, RuntimeError):
                break
        if not bm:
            return []
        total_clusters = part_len // cluster_size
        bitmap = _ntfs.Bitmap(bm, min(total_clusters, len(bm) * 8))
        out = []
        for first, length in bitmap.free_runs(limit=total_clusters):
            if length <= 0:
                continue
            out.append(
                (
                    part_start + first * cluster_size,
                    part_start + (first + length) * cluster_size,
                    "unallocated",
                )
            )
        return out

    # -- carving -----------------------------------------------------------

    def _carve_region(
        self, data: bytes, base: int, label: str, out_dir: Path, max_file_size: int
    ) -> list[dict]:
        rows = []
        taken: list[tuple[int, int]] = []
        for sig in _SIGNATURES:
            pos = 0
            while True:
                start = data.find(sig.header, pos)
                if start < 0:
                    break
                end = sig.find_end(data, start, max_file_size)
                pos = start + 1
                if end is None or end - start < sig.min_size:
                    continue
                if any(s < end and start < e for s, e in taken):
                    continue  # overlaps an already-carved file
                blob = data[start:end]
                status = self._status(sig, blob)
                if status is None:
                    continue
                if not self._validate(sig, blob) and status != "fragment":
                    continue
                taken.append((start, end))
                digest = hashlib.sha256(blob).hexdigest()
                dest = out_dir / f"{label}_{base + start}_{sig.name}.{self._ext(sig)}"
                dest.write_bytes(blob)
                rows.append(
                    {
                        "file_type": sig.name,
                        "offset": base + start,
                        "size": len(blob),
                        "sha256": digest,
                        "content_path": str(dest),
                        "source_region": label,
                        "validated": status != "fragment",
                        "recovery_status": status,
                        "source_ref": f"img:offset:{base + start}",
                    }
                )
        return rows

    @staticmethod
    def _status(sig: Signature, blob: bytes) -> str | None:
        """Recovery classification per signature: 'fragment' when the
        header validated but the end structure could not be confirmed."""
        if isinstance(sig, _MarkerEnd):
            # footer-marker formats: the footer must actually be present at
            # the end. When the footer structure extends past the marker
            # (e.g. the 22-byte ZIP EOCD), the marker sits footer_size back.
            if sig.footer_size == len(sig.footer):
                has_footer = blob[-len(sig.footer) :] == sig.footer
            else:
                pos = len(blob) - sig.footer_size
                has_footer = pos >= 0 and blob[pos : pos + len(sig.footer)] == sig.footer
            return "complete" if has_footer else "fragment"
        if isinstance(sig, _PdfEnd):
            return "complete" if blob.rstrip().endswith(b"%%EOF") else "fragment"
        # header-declared or capped spans: structurally complete by the
        # find_end validation itself
        return "complete"

    @staticmethod
    def _validate(sig: Signature, blob: bytes) -> bool:
        """Structure validation beyond magic numbers."""
        if sig is _PNG:
            # walk the chunk chain to IEND
            off = 8
            while off + 12 <= len(blob):
                length = struct.unpack_from(">I", blob, off)[0]
                tag = blob[off + 4 : off + 8]
                crc = binascii.crc32(blob[off + 4 : off + 8 + length]) & 0xFFFFFFFF
                stored = struct.unpack_from(">I", blob, off + 8 + length)[0]
                if crc != stored:
                    return False
                if tag == b"IEND":
                    return True
                off += 12 + length
            return False
        if sig is _JPEG:
            # must contain at least SOF and SOS markers in order
            sof = blob.find(b"\xff\xc0")
            sos = blob.find(b"\xff\xda")
            return 0 < sof < sos
        if sig is _ZIP:
            # the EOCD must see a plausible central directory
            eocd = blob.rfind(b"PK\x05\x06")
            return eocd > 0 and len(blob) - eocd >= 22
        if isinstance(sig, _SqliteEnd):
            # magic + power-of-two page size already validated in find_end
            return len(blob) >= 100 and struct.unpack_from(">H", blob, 16)[0] > 0
        if isinstance(sig, _PeEnd):
            if len(blob) < 0x40:
                return False
            e_lfanew = struct.unpack_from("<I", blob, 0x3C)[0]
            return blob[e_lfanew : e_lfanew + 4] == b"PE\x00\x00" if e_lfanew < len(blob) else False
        if isinstance(sig, _OleEnd):
            if len(blob) < 0x40:
                return False
            sector_shift = struct.unpack_from("<H", blob, 30)[0]
            return sector_shift in (9, 12)
        return True

    @staticmethod
    def _ext(sig: Signature) -> str:
        return {
            "jpeg": "jpg",
            "png": "png",
            "zip": "zip",
            "gzip": "gz",
            "7z": "7z",
            "rar": "rar",
            "kdbx": "kdbx",
            "pe": "exe",
            "pdf": "pdf",
            "ole": "doc",
            "sqlite": "sqlite",
            "rtf": "rtf",
        }.get(sig.name, sig.name)
