"""Deep extractor: Windows jump lists (user activity per application).

Provided artifacts: jumplist_entry. Requires file_record.

*.automaticDestinations-ms files are OLE Compound File containers holding a
DestList stream (an MRU table: path, hostname, entry number, time) plus
hex-numbered streams that are complete LNK files. *.customDestinations-ms
files are a bare sequence of categories with embedded LNK entries. Both are
parsed per the dtformats jump list specification; the DestList paths and the
embedded LNK targets give per-app file-usage history that often outlives
the files themselves.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from dfp.core.plugins.contracts import (
    ExtractionRequest,
    ExtractionResult,
    ExtractorSkipped,
)
from dfp.core.plugins.manifest import PluginManifest
from dfp.core.schema import build_table
from dfp.disk.extractors import _lnk, _tsk

_MAX_FILE_BYTES = 16 * 1024 * 1024
_MAX_FILES = 2000
_LNK_STREAM = re.compile(r"^[1-9a-f][0-9a-f]*$")


class DiskJumplists:
    """Parse automatic and custom destination jump lists."""

    manifest: PluginManifest

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        files = request.artifacts.get("file_record")
        if files is None or files.num_rows == 0:
            return
        candidates = [
            r
            for r in files.to_pylist()
            if not r.get("is_deleted")
            and not r.get("is_dir")
            and not r.get("snapshot_id")
            and r.get("extension") in ("automaticdestinations-ms", "customdestinations-ms")
        ][:_MAX_FILES]
        if not candidates:
            return
        try:
            import olefile  # noqa: F401
        except ImportError as exc:
            raise ExtractorSkipped(
                "olefile not installed (pip install olefile); OLE compound "
                "file (automaticDestinations) parsing unavailable"
            ) from exc

        ek = request.evidence.cache_key
        rows: list[dict] = []
        img = _tsk.open_image(request.evidence.path)
        try:
            for frow in candidates:
                fs = _tsk.open_volume_fs(img, int(frow.get("volume_offset") or 0))
                if fs is None:
                    continue
                blob = _tsk.read_file_bytes(fs, _tsk.tsk_path(frow["path"]), _MAX_FILE_BYTES)
                if not blob:
                    continue
                app_id = frow.get("name", "").rsplit(".", 1)[0]
                if frow["extension"] == "automaticdestinations-ms":
                    rows += self._automatic(blob, frow["path"], app_id)
                else:
                    rows += self._custom(blob, frow["path"], app_id)
        finally:
            img.close()
        if not rows:
            return
        yield ExtractionResult(
            "jumplist_entry",
            build_table(
                "jumplist_entry",
                rows,
                evidence_key=ek,
                extractor_id="disk.jumplists",
                extractor_version="0.1.0",
                run_id=request.run_id,
            ),
        )

    def _automatic(self, blob: bytes, path: str, app_id: str) -> list[dict]:
        """OLECF: DestList entries + one LNK per numbered stream."""
        import io

        import olefile

        rows: list[dict] = []
        try:
            ole = olefile.OleFileIO(io.BytesIO(blob))
        except OSError:
            return rows  # not a compound file: tolerant skip
        try:
            for name in ole.listdir(streams=True, storages=False):
                stream_name = "/".join(name)
                leaf = name[-1]
                try:
                    data = ole.openstream(name).read()
                except OSError:
                    continue
                if leaf == "DestList":
                    for entry in _lnk.parse_destlist(data):
                        rows.append(
                            {
                                "source_path": path,
                                "app_id": app_id,
                                "entry_kind": "destlist",
                                "category": None,
                                "target_path": entry["path"],
                                "hostname": entry["hostname"],
                                "entry_number": entry["entry_number"],
                                "pinned": entry["pinned"],
                                "last_modified": entry["last_modified"],
                                "source_ref": f"jumplist:DestList@{path}",
                            }
                        )
                elif _LNK_STREAM.match(leaf):
                    parsed = _lnk.parse_lnk(data)
                    if parsed is None:
                        continue
                    rows.append(
                        {
                            "source_path": path,
                            "app_id": app_id,
                            "entry_kind": "lnk_stream",
                            "category": None,
                            "target_path": parsed.get("target_path"),
                            "hostname": parsed.get("machine_id"),
                            "entry_number": None,
                            "pinned": None,
                            "last_modified": parsed.get("target_mtime"),
                            "source_ref": f"jumplist:{stream_name}@{path}",
                        }
                    )
        finally:
            ole.close()
        return rows

    def _custom(self, blob: bytes, path: str, app_id: str) -> list[dict]:
        """Bare category sequence with embedded LNK entries."""
        rows: list[dict] = []
        for entry in _lnk.parse_custom_destinations(blob):
            parsed = entry["lnk"]
            rows.append(
                {
                    "source_path": path,
                    "app_id": app_id,
                    "entry_kind": "lnk_stream",
                    "category": entry["category"],
                    "target_path": parsed.get("target_path"),
                    "hostname": parsed.get("machine_id"),
                    "entry_number": None,
                    "pinned": None,
                    "last_modified": parsed.get("target_mtime"),
                    "source_ref": f"jumplist:custom@{path}",
                }
            )
        return rows
