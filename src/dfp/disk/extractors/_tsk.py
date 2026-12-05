"""Shared pytsk3/pyewf plumbing for the disk extractors.

Evidence is read-only: every function opens the image by path, never writes to
it. E01 (EWF) images are opened through pyewf wrapped in a pytsk3 Img_Info so
the whole Sleuth Kit API works unchanged on both raw and E01 evidence (the pip
pytsk3 wheel bundles libtsk without libewf, so the bridge is required).

Licensing: pyewf/pytsk3 stay in-process (LGPL/IPL, ADR-0032). AGPL engines
(dissect.*) are deliberately NOT imported here.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import pytsk3

_EWF_MAGIC = b"\x45\x56\x46\x09\x0d\x0a\xff\x00"


class EwfImgInfo(pytsk3.Img_Info):
    """pytsk3 Img_Info backed by a pyewf handle (read-only)."""

    def __init__(self, ewf_handle):
        self._ewf_handle = ewf_handle
        super().__init__(url="", type=pytsk3.TSK_IMG_TYPE_EXTERNAL)

    def read(self, offset, size):
        self._ewf_handle.seek(offset)
        return self._ewf_handle.read(size)

    def get_size(self):
        return self._ewf_handle.get_media_size()

    def close(self):
        self._ewf_handle.close()


def open_image(path: str | Path) -> pytsk3.Img_Info:
    """Open raw or E01 evidence read-only. E01 detection is by magic, not
    extension: evidence files are untrusted and renamed files are common."""
    p = Path(path)
    with p.open("rb") as fh:
        magic = fh.read(8)
    if magic == _EWF_MAGIC:
        try:
            import pyewf
        except ImportError as exc:  # optional engine, not a failure (ADR-0032)
            from dfp.core.plugins.contracts import ExtractorSkipped

            raise ExtractorSkipped(
                "E01 (EWF) evidence detected but pyewf is not installed (pip install libewf-python)"
            ) from exc

        handle = pyewf.handle()
        handle.open((str(p),))
        return EwfImgInfo(handle)
    return pytsk3.Img_Info(str(p))


@dataclass(frozen=True)
class Partition:
    slot: int
    start_byte: int
    length_bytes: int
    description: str
    type_code: str
    is_allocated: bool


_FS_TYPE_NAMES = {int(v): k for k, v in vars(pytsk3.TSK_FS_TYPE_ENUM).items() if isinstance(v, int)}


def fs_type_name(fs: pytsk3.FS_Info) -> str:
    return _FS_TYPE_NAMES.get(int(fs.info.ftype), f"unknown({fs.info.ftype})")


def iter_partitions(img: pytsk3.Img_Info) -> list[Partition]:
    """Allocated partitions from the volume system; metadata/unallocated
    entries (TSK 'Primary Table', 'Unallocated', flags 2/4) are skipped."""
    try:
        vs = pytsk3.Volume_Info(img)
    except OSError:
        return []  # raw filesystem image without a partition table
    out = []
    for p in vs:
        try:
            flags = int(p.flags)
        except Exception:
            flags = 0
        if flags != 1:  # TSK_VS_PART_FLAG_ALLOC
            continue
        desc = p.desc.decode(errors="replace") if isinstance(p.desc, bytes) else str(p.desc)
        # "Win95 FAT32 (0x0c)" -> type code in the last bracket
        code = ""
        if "(" in desc and desc.rstrip().endswith(")"):
            code = desc[desc.rindex("(") + 1 : -1]
        out.append(
            Partition(
                slot=int(p.slot_num),
                start_byte=int(p.start) * 512,
                length_bytes=int(p.len) * 512,
                description=desc,
                type_code=code,
                is_allocated=True,
            )
        )
    return out


def open_volume_fs(img: pytsk3.Img_Info, offset_byte: int) -> pytsk3.FS_Info | None:
    """Open the filesystem at a byte offset; None when there is none."""
    try:
        return pytsk3.FS_Info(img, offset=offset_byte)
    except OSError:
        return None


def tsk_time(meta) -> datetime | None:
    """TSK epoch seconds -> tz-aware UTC datetime (FAT precision is 2 s; the
    seconds value is preserved as-is: never rounded by us)."""
    try:
        t = int(meta.mtime)
    except (TypeError, ValueError):
        return None
    if t <= 0:
        return None
    return datetime.fromtimestamp(t, tz=UTC)


def walk_files(
    fs: pytsk3.FS_Info, *, include_deleted: bool = True, max_entries: int = 500_000
) -> list[dict]:
    """Recursive directory walk -> plain file_record row dicts (TSK 'fls -r -p'
    equivalent, minus TSK's path-joined metadata entries). Deleted entries are
    included; LFN names come back from TSK already reconstructed."""
    rows: list[dict] = []
    stack: list[tuple[str, object]] = [("", fs.open_dir("/"))]
    while stack:
        prefix, directory = stack.pop()
        for entry in directory:
            try:
                raw = entry.info.name.name
                name = raw.decode("utf-8", "replace") if raw else ""
            except Exception:
                continue
            if name in (".", "..", ""):
                continue
            try:
                name_flags = int(entry.info.name.flags)
            except Exception:
                name_flags = 1
            deleted = bool(name_flags & 2)  # TSK_FS_NAME_FLAG_UNALLOC
            if deleted and not include_deleted:
                continue
            meta = entry.info.meta
            is_dir = False
            size = 0
            mtime = crtime = atime = None
            meta_addr = None
            if meta is not None:
                try:
                    is_dir = int(meta.type) == int(
                        pytsk3.TSK_FS_META_TYPE_ENUM.TSK_FS_META_TYPE_DIR
                    )
                except Exception:
                    is_dir = False
                size = int(meta.size)
                mtime = tsk_time_of(meta, "mtime")
                crtime = tsk_time_of(meta, "crtime")
                atime = tsk_time_of(meta, "atime")
                try:
                    meta_addr = int(meta.addr)
                except Exception:
                    meta_addr = None
            full = (prefix + "/" + name).lstrip("/")
            # NTFS streams surface as combined names ("readme.txt:Zone.Identifier",
            # "$UsnJrnl:$J"). name/path keep the combined form (TSK open() needs
            # it); ads_name carries the stream alone so ADS signals can read it
            # (ADR-0036). Drive-letter-like and lone colons are not streams.
            ads_name = None
            if name.count(":") == 1:
                base, _, stream = name.partition(":")
                if base and stream:
                    ads_name = stream
            rows.append(
                {
                    "path": "\\" + full.replace("/", "\\"),
                    "name": name,
                    "extension": (
                        ads_name.rsplit(".", 1)[-1].lower()
                        if ads_name and "." in ads_name
                        else name.rsplit(".", 1)[-1].lower()
                        if "." in name
                        else ""
                    ),
                    "size": size,
                    "is_dir": is_dir,
                    "is_deleted": deleted,
                    "meta_addr": meta_addr,
                    "ads_name": ads_name,
                    "mtime": mtime,
                    "crtime": crtime,
                    "atime": atime,
                }
            )
            if len(rows) >= max_entries:
                return rows
            if is_dir and not deleted:
                # descend into every live directory, including $-prefixed ones
                # ($Recycle.Bin, NTFS $Extend/$UsnJrnl: forensic evidence,
                # not metadata noise)
                stack.append((full, fs.open_dir(full)))
    return rows


def tsk_time_of(meta, field: str) -> datetime | None:
    try:
        t = int(getattr(meta, field))
    except (TypeError, ValueError):
        return None
    if t <= 0:
        return None
    return datetime.fromtimestamp(t, tz=UTC)


def read_file_bytes(fs: pytsk3.FS_Info, path: str, max_bytes: int) -> bytes | None:
    """Read a file's content through TSK (works for deleted files whose
    directory entry still carries cluster info). Returns None on failure."""
    try:
        f = fs.open(path)
        size = int(f.info.meta.size)
        if size > max_bytes:
            size = max_bytes
        return f.read_random(0, size)
    except OSError:
        return None


def open_file(fs: pytsk3.FS_Info, path: str):
    """Open a TSK file object (streams, deleted entries); None on failure."""
    try:
        return fs.open(path)
    except OSError:
        return None


def file_size(f) -> int | None:
    """The true logical size of an open TSK file, where meta reports one."""
    try:
        return int(f.info.meta.size)
    except (AttributeError, OSError, TypeError, ValueError):
        return None


def stream_file(f, chunk: int = 4 * 1024 * 1024, max_bytes: int | None = None):
    """Yield the file's content in bounded chunks (streaming hash-friendly;
    never loads more than `chunk` bytes at a time). Stops at EOF or max_bytes."""
    off = 0
    while True:
        want = chunk if max_bytes is None else min(chunk, max_bytes - off)
        if want <= 0:
            return
        try:
            blob = f.read_random(off, want)
        except OSError:
            return
        if not blob:
            return
        yield blob
        off += len(blob)
        if len(blob) < want:
            return


def tsk_path(p: str) -> str:
    """Convert a stored Windows-style path back to the TSK form (/a/b)."""
    return "/" + p.lstrip("/\\").replace("\\", "/")


def windows_path(p: str) -> str:
    """Normalize a TSK path (/a/b) to Windows form (\\a\\b)."""
    return "\\" + p.lstrip("/\\").replace("/", "\\")


def utf16_split(blob: bytes, min_chars: int = 6):
    """UTF-16LE string extractor (used by the strings extractor)."""
    out = []
    start = None
    for i in range(0, len(blob) - 1, 2):
        chars = struct.unpack_from("<H", blob, i)
        c = chars[0]
        printable = 0x20 <= c < 0x7F
        if printable and start is None:
            start = i
        elif not printable and start is not None:
            if (i - start) // 2 >= min_chars:
                out.append((start, blob[start:i].decode("utf-16-le", "replace")))
            start = None
    return out
