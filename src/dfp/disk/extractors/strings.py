"""Deep extractor: ASCII/UTF-16LE strings with absolute image offsets.

Provided artifacts: string_hit. Runs on the raw image bytes (allocated and
unallocated alike): the signal layer decides what matters.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from dfp.core.plugins.contracts import ExtractionRequest, ExtractionResult
from dfp.core.plugins.manifest import PluginManifest
from dfp.core.schema import build_table

_ASCII = re.compile(rb"[\x20-\x7e]{8,}")
_UTF16 = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")

_CHUNK = 16 * 1024 * 1024


class DiskStrings:
    """srch_strings -t d equivalent: strings with decimal byte offsets."""

    manifest: PluginManifest

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        ek = request.evidence.cache_key
        max_rows = int(request.params.get("max_rows", 5000))
        img_bytes = self._read_evidence(request)
        rows: list[dict] = []
        if img_bytes is not None:
            for match in _ASCII.finditer(img_bytes):
                if len(rows) >= max_rows:
                    break
                rows.append(
                    {
                        "text": match.group().decode("ascii", "replace"),
                        "offset": match.start(),
                        "encoding": "ascii",
                        "source_ref": f"img:offset:{match.start()}",
                    }
                )
            if len(rows) < max_rows:
                for match in _UTF16.finditer(img_bytes):
                    if len(rows) >= max_rows:
                        break
                    rows.append(
                        {
                            "text": match.group().decode("utf-16-le", "replace"),
                            "offset": match.start(),
                            "encoding": "utf-16le",
                            "source_ref": f"img:offset:{match.start()}",
                        }
                    )
        yield ExtractionResult(
            "string_hit",
            build_table(
                "string_hit",
                rows,
                evidence_key=ek,
                extractor_id="disk.strings",
                extractor_version="0.1.0",
                run_id=request.run_id,
            ),
        )

    @staticmethod
    def _read_evidence(request: ExtractionRequest) -> bytes | None:
        """Whole-image read with cap; E01 goes through pyewf (zlib chunks)."""
        import pyewf

        cap = int(request.params.get("max_image_bytes", 2 * 1024**3))
        p = request.evidence.path
        with open(p, "rb") as fh:
            magic = fh.read(8)
        if magic == b"\x45\x56\x46\x09\x0d\x0a\xff\x00":
            try:
                handle = pyewf.handle()
                handle.open((p,))
                size = handle.get_media_size()
                handle.seek(0)
                data = handle.read(min(size, cap))
                handle.close()
                return data
            except Exception:
                return None
        import os

        if os.path.getsize(p) > cap:
            with open(p, "rb") as fh:
                return fh.read(cap)
        with open(p, "rb") as fh:
            return fh.read()
