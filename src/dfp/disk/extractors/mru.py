"""Deep extractor: typed MRU (most-recently-used) entries from user hives.

Provided artifacts: mru_entry. Requires file_record (to locate hives).

Six decoders, one per well-attested MRU family (all in NTUSER.DAT):
  * RecentDocs  — numbered values are ShellItem lists; MRUListEx gives the
    order. Documents the user opened, surviving deletion of the file.
  * RunMRU      — values a..z hold commands typed into the Run box.
  * TypedPaths  — url1..N paths typed into Explorer's address bar.
  * WordWheelQuery — numbered values: search terms typed in Explorer.
  * ComDlg32 LastVisitedPidlMRU — exe name + last folder per application.
  * ComDlg32 OpenSavePidlMRU\<ext> — last open/save folder per file type.

MRUListEx (REG_BINARY) is a sequence of int32 value indices terminated by
-1: position in that sequence = recency (0 = most recent). ShellItem
decoding reuses the validated in-repo decoder (registry._decode_shell_item)
so RecentDocs items and Shellbags share one implementation. Formats whose
internals are not well attested (Office MRUs) are deliberately not decoded.
"""

from __future__ import annotations

import struct
from collections.abc import Iterable

from dfp.core.plugins.contracts import ExtractionRequest, ExtractionResult, ExtractorSkipped
from dfp.core.plugins.manifest import PluginManifest
from dfp.core.schema import build_table
from dfp.disk.extractors import _tsk
from dfp.disk.extractors.registry import (
    _MAX_HIVE_BYTES,
    _decode_shell_item,
)

_MAX_ENTRIES = 20_000


def _raw(value) -> bytes | None:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, str):
        try:
            return bytes.fromhex(value)
        except ValueError:
            return value.encode("utf-8", "replace")
    return None


def _mru_order(mru_list_ex: bytes | None) -> dict[str, int]:
    """Value-index -> recency ordinal from an MRUListEx blob."""
    order: dict[str, int] = {}
    if not mru_list_ex or len(mru_list_ex) < 4:
        return order
    pos = 0
    for i in range(len(mru_list_ex) // 4):
        idx = struct.unpack_from("<i", mru_list_ex, i * 4)[0]
        if idx < 0:
            break
        order[str(idx)] = pos
        pos += 1
    return order


def _value_map(reg, kp: str) -> dict:
    try:
        return {v.name: v for v in reg.get_key(kp).iter_values(trim_values=False)}
    except Exception:
        return {}


def _text_value(value) -> str | None:
    """REG_SZ-ish value -> text (some builds store REG_BINARY utf-16)."""
    if value is None:
        return None
    if isinstance(value, str):
        return value.rstrip("\x00") or None
    data = _raw(value)
    if data is None:
        return None
    text = data.decode("utf-16-le", "replace").rstrip("\x00")
    return text if text.strip() else None


def _shell_item_list(data: bytes) -> list[dict]:
    """Decode consecutive ShellItems from a binary value (until a zero or
    implausible length)."""
    items = []
    off = 0
    while off + 2 <= len(data) and len(items) < 4:
        size = struct.unpack_from("<H", data, off)[0]
        if size < 4 or off + size > len(data):
            break
        item = data[off + 2 : off + size]
        if not any(item):
            break
        decoded = _decode_shell_item(item)
        if decoded["type"] == "unknown":
            break
        items.append(decoded)
        off += size
    return items


def decode_recentdocs(reg, kp: str, source_path: str) -> list[dict]:
    rows: list[dict] = []
    values = _value_map(reg, kp)
    order = _mru_order(_raw(values.get("MRUListEx").value if "MRUListEx" in values else None))
    for name, v in values.items():
        if name == "MRUListEx" or not name.isdigit():
            continue
        data = _raw(v.value)
        if not data:
            continue
        items = _shell_item_list(data)
        if not items:
            continue
        first = items[0]
        path = first.get("name") or ""
        if not path:
            continue
        rows.append(
            {
                "source_path": source_path,
                "kind": "recentdocs",
                "ordinal": order.get(name),
                "path": path[:512],
                "extension": first.get("extension"),
                "entry_time": first.get("mod_time"),
                "note": (
                    "RecentDocs stores the file name only (not the full path); "
                    "entry_time probed from the shell item where present"
                ),
                "source_ref": f"recentdocs:{kp}+{name}@{source_path}",
            }
        )
    return rows


def decode_runmru(reg, kp: str, source_path: str) -> list[dict]:
    rows: list[dict] = []
    values = _value_map(reg, kp)
    order = _mru_order(_raw(values.get("MRUListEx").value if "MRUListEx" in values else None))
    for name, v in values.items():
        if name == "MRUListEx" or len(name) != 1 or not name.isalpha():
            continue
        text = _text_value(v.value)
        if not text:
            continue
        rows.append(
            {
                "source_path": source_path,
                "kind": "runmru",
                "ordinal": order.get(name),
                "path": text[:512],
                "extension": None,
                "entry_time": None,
                "note": "command typed into the Run dialog (no per-entry time)",
                "source_ref": f"runmru:{kp}+{name}@{source_path}",
            }
        )
    return rows


def decode_typedpaths(reg, kp: str, source_path: str) -> list[dict]:
    rows: list[dict] = []
    for name, v in _value_map(reg, kp).items():
        text = _text_value(v.value)
        if not text or not name.lower().startswith("url"):
            continue
        rows.append(
            {
                "source_path": source_path,
                "kind": "typedpaths",
                "ordinal": None,
                "path": text[:512],
                "extension": None,
                "entry_time": None,
                "note": "path typed into Explorer's address bar",
                "source_ref": f"typedpaths:{kp}+{name}@{source_path}",
            }
        )
    return rows


def decode_wordwheel(reg, kp: str, source_path: str) -> list[dict]:
    rows: list[dict] = []
    values = _value_map(reg, kp)
    order = _mru_order(_raw(values.get("MRUListEx").value if "MRUListEx" in values else None))
    for name, v in values.items():
        if name == "MRUListEx" or not name.isdigit():
            continue
        text = _text_value(v.value)
        if not text:
            continue
        rows.append(
            {
                "source_path": source_path,
                "kind": "wordwheel",
                "ordinal": order.get(name),
                "path": text[:512],
                "extension": None,
                "entry_time": None,
                "note": "search term typed into Explorer",
                "source_ref": f"wordwheel:{kp}+{name}@{source_path}",
            }
        )
    return rows


def decode_lastvisited(reg, kp: str, source_path: str) -> list[dict]:
    """Value layout: u16 exe-name char count, exe name UTF-16, then a
    ShellItem list with the last-used folder."""
    rows: list[dict] = []
    values = _value_map(reg, kp)
    order = _mru_order(_raw(values.get("MRUListEx").value if "MRUListEx" in values else None))
    for name, v in values.items():
        if name == "MRUListEx" or not name.isdigit():
            continue
        data = _raw(v.value)
        if not data or len(data) < 4:
            continue
        count = struct.unpack_from("<H", data, 0)[0]
        if count > 128 or 2 + count * 2 > len(data):
            continue
        exe = data[2 : 2 + count * 2].decode("utf-16-le", "replace")
        rest = data[2 + count * 2 :]
        folder = None
        items = _shell_item_list(rest) if rest else []
        if items:
            folder = (items[0].get("name") or "")[:512]
        rows.append(
            {
                "source_path": source_path,
                "kind": "lastvisited",
                "ordinal": order.get(name),
                "path": (exe + " -> " + folder) if folder else exe,
                "extension": None,
                "entry_time": None,
                "note": "application -> last dialog folder (no per-entry time)",
                "source_ref": f"lastvisited:{kp}+{name}@{source_path}",
            }
        )
    return rows


def decode_opensave(reg, kp: str, source_path: str) -> list[dict]:
    """Per-extension subkeys, each an MRU of ShellItem lists (folders)."""
    rows: list[dict] = []
    try:
        subs = list(reg.get_key(kp).iter_subkeys())
    except Exception:
        return rows
    for sub in subs:
        ext = sub.name
        sub_kp = f"{kp}\\{ext}"
        values = _value_map(reg, sub_kp)
        order = _mru_order(
            _raw(values["MRUListEx"].value) if "MRUListEx" in values else None
        )
        for name, v in values.items():
            if name == "MRUListEx" or not name.isdigit():
                continue
            data = _raw(v.value)
            if not data:
                continue
            items = _shell_item_list(data)
            if not items:
                continue
            rows.append(
                {
                    "source_path": source_path,
                    "kind": "opensave",
                    "ordinal": order.get(name),
                    "path": (items[0].get("name") or "")[:512],
                    "extension": ext,
                    "entry_time": items[0].get("mod_time"),
                    "note": "last open/save dialog folder for this file type",
                    "source_ref": f"opensave:{sub_kp}+{name}@{source_path}",
                }
            )
    return rows


class DiskMru:
    """Decode typed MRU entries from NTUSER.DAT hives in the listing."""

    manifest: PluginManifest

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        files = request.artifacts.get("file_record")
        if files is None or files.num_rows == 0:
            return
        try:
            from regipy.registry import RegistryHive
        except ImportError as exc:
            raise ExtractorSkipped("regipy not installed (pip install regipy)") from exc

        ek = request.evidence.cache_key
        rows: list[dict] = []
        img = _tsk.open_image(request.evidence.path)
        try:
            wanted = []
            for row in files.to_pylist():
                if row.get("snapshot_id"):
                    continue
                path = (row.get("path") or "").lower()
                if r"\ntuser.dat" in path:
                    wanted.append((row["path"], row["volume_offset"]))
            import tempfile
            from pathlib import Path

            with tempfile.TemporaryDirectory() as td:
                for path, offset in wanted:
                    fs = _tsk.open_volume_fs(img, offset)
                    if fs is None:
                        continue
                    blob = _tsk.read_file_bytes(fs, _tsk.tsk_path(path), _MAX_HIVE_BYTES)
                    if not blob or blob[:4] != b"regf":
                        continue
                    hive_file = Path(td) / "ntuser.hive"
                    hive_file.write_bytes(blob)
                    try:
                        reg = RegistryHive(str(hive_file))
                    except Exception:
                        continue
                    for kp in (
                        r"\Software\Microsoft\Windows\CurrentVersion\Explorer"
                        r"\RecentDocs",
                        r"\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU",
                        r"\Software\Microsoft\Windows\CurrentVersion\Explorer"
                        r"\TypedPaths",
                        r"\Software\Microsoft\Windows\CurrentVersion\Explorer"
                        r"\WordWheelQuery",
                        r"\Software\Microsoft\Windows\CurrentVersion\Explorer"
                        r"\ComDlg32\LastVisitedPidlMRU",
                        r"\Software\Microsoft\Windows\CurrentVersion\Explorer"
                        r"\ComDlg32\OpenSavePidlMRU",
                    ):
                        rows.extend(
                            _DECODERS[_tail(kp)](reg, kp, path)
                        )
        finally:
            img.close()
        yield ExtractionResult(
            "mru_entry",
            build_table(
                "mru_entry",
                rows[:_MAX_ENTRIES],
                evidence_key=ek,
                extractor_id="disk.mru",
                extractor_version="0.1.0",
                run_id=request.run_id,
            ),
        )


def _tail(kp: str) -> str:
    return kp.rsplit("\\", 1)[-1].lower()


_DECODERS = {
    "recentdocs": decode_recentdocs,
    "runmru": decode_runmru,
    "typedpaths": decode_typedpaths,
    "wordwheelquery": decode_wordwheel,
    "lastvisitedpidlmru": decode_lastvisited,
    "opensavepidlmru": decode_opensave,
}
