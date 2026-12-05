"""Deep extractor: known-file filtering (NSRL-style hash sets).

Provided artifacts: file_data_hash. Requires file_record, carve_hit.

Hashes the content of executable files (and carved files) read from the image
and compares them against a hash set: 'sha256<space>status<space>name' lines,
where status is known_clean or known_bad. Real NSRL sets are imported by
converting them to this format (tools/import_nsrl.py).

Hash completeness is explicit and auditable (ADR-0038): every row says WHAT
was hashed. Complete files are hashed with bounded streaming reads (never
loaded whole); when complete hashing is impossible (file larger than the
budget, or a mid-read failure on a damaged image) the row says so —
hash_complete=false, bytes_hashed < file_size, and the truncation reason — and
the digest is NEVER compared against the hash set: a partial-content hash must
not be presented as a complete-file classification (kff_status stays
'unverifiable_partial').
"""

from __future__ import annotations

import hashlib
import os
from collections.abc import Iterable
from pathlib import Path

from dfp.core.plugins.contracts import ExtractionRequest, ExtractionResult, ExtractorSkipped
from dfp.core.plugins.manifest import PluginManifest
from dfp.core.schema import build_table
from dfp.disk.extractors import _tsk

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
_MAX_HASH_FILES = 500
_MAX_FILE_BYTES = 128 * 1024 * 1024
_CHUNK = 4 * 1024 * 1024


class DiskKff:
    """Hash executables + carved files and classify them against a hash set."""

    manifest: PluginManifest

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        hash_set_file = request.params.get("hash_set_file") or os.environ.get("DFP_KFF_HASHES")
        if not hash_set_file or not Path(hash_set_file).is_file():
            raise ExtractorSkipped(
                "no known-file hash set configured (params.hash_set_file or "
                "DFP_KFF_HASHES); KFF status stays 'unknown'"
            )
        known = {}
        with open(hash_set_file, encoding="ascii") as fh:
            for line in fh:
                parts = line.split(None, 2)
                if len(parts) >= 2:
                    known[parts[0]] = (parts[1], parts[2].strip() if len(parts) > 2 else "")

        ek = request.evidence.cache_key
        rows: list[dict] = []
        img = _tsk.open_image(request.evidence.path)
        try:
            by_volume: dict[int, list[dict]] = {}
            files = request.artifacts.get("file_record")
            if files is not None:
                for r in files.to_pylist():
                    ext = (r.get("extension") or "").lower()
                    if ext not in _EXECUTABLE_EXTS or r.get("is_deleted"):
                        continue
                    if r.get("snapshot_id"):
                        continue  # historical (VSS) rows: not current content
                    by_volume.setdefault(int(r.get("volume_offset") or 0), []).append(r)
            budget = _MAX_HASH_FILES
            for vol, entries in by_volume.items():
                fs = _tsk.open_volume_fs(img, vol)
                if fs is None:
                    continue
                for r in entries:
                    if budget <= 0:
                        break
                    row = self._hash_tsk_file(fs, r, known)
                    if row is not None:
                        rows.append(row)
                        budget -= 1
            # carved content (already extracted to disk by disk.carve / disk.mft)
            carve = request.artifacts.get("carve_hit")
            if carve is not None:
                for r in carve.to_pylist():
                    if budget <= 0:
                        break
                    content = r.get("content_path")
                    if not content or not Path(content).is_file():
                        continue
                    # carved blobs are complete recovered units by construction;
                    # a recovered fragment keeps whatever bytes survived recovery
                    partial = r.get("recovery_status") in ("partial", "fragment")
                    real_size = Path(content).stat().st_size
                    limit = min(real_size, _MAX_FILE_BYTES)
                    digest, hashed = _hash_path(Path(content), limit)
                    complete = real_size <= _MAX_FILE_BYTES
                    rows.append(
                        self._row(
                            f"carve:{r.get('file_type')}@{r.get('offset')}",
                            digest,
                            hashed,
                            real_size,
                            complete,
                            None if complete else "max_bytes",
                            known,
                            partial=partial,
                        )
                    )
                    budget -= 1
        finally:
            img.close()
        yield ExtractionResult(
            "file_data_hash",
            build_table(
                "file_data_hash",
                rows,
                evidence_key=ek,
                extractor_id="disk.kff",
                extractor_version="0.2.0",
                run_id=request.run_id,
            ),
        )

    def _hash_tsk_file(self, fs, r: dict, known: dict) -> dict | None:
        """Stream-hash one file; the row always states hash completeness."""
        f = _tsk.open_file(fs, _tsk.tsk_path(r["path"]))
        if f is None:
            return None
        true_size = _tsk.file_size(f)
        # the listing's size is a second source for the true size
        listed = r.get("size")
        if true_size is None or true_size < 0:
            true_size = listed if isinstance(listed, int) and listed >= 0 else None
        if true_size == 0:
            digest, hashed, complete = hashlib.sha256().hexdigest(), 0, True
        else:
            capped = true_size is not None and true_size <= _MAX_FILE_BYTES
            limit = true_size if capped else _MAX_FILE_BYTES
            digest, hashed, complete = _hash_stream(f, limit, true_size if capped else None)
        if digest is None:
            return None
        reason = None
        if not complete:
            reason = "max_bytes" if hashed == _MAX_FILE_BYTES else "read_error"
        return self._row(r["path"], digest, hashed, true_size, complete, reason, known)

    @staticmethod
    def _row(
        path: str,
        digest: str,
        hashed: int,
        file_size: int | None,
        complete: bool,
        truncation_reason: str | None,
        known: dict,
        *,
        partial: bool = False,
    ) -> dict:
        # A partial-content digest must never masquerade as a complete-file
        # classification: it is not comparable with the hash set (ADR-0038).
        if complete and not partial:
            status, name = known.get(digest, ("unknown", ""))
            hash_set = "custom" if status != "unknown" else None
        else:
            status, hash_set = "unverifiable_partial", None
        return {
            "path": path,
            "sha256": digest,
            "size": hashed,
            "kff_status": status,
            "hash_set": hash_set,
            "hash_algorithm": "sha256",
            "bytes_hashed": hashed,
            "file_size": file_size,
            "hash_complete": complete and not partial,
            "truncation_reason": truncation_reason if not complete or partial else None,
            "source_ref": f"file:{path}",
        }


def _hash_stream(f, limit: int, file_size: int | None):
    """Stream up to `limit` bytes of an open TSK file through sha256.

    Returns (digest, bytes_hashed, complete); complete is True only when the
    whole file was hashed (no budget cap hit, no mid-read failure)."""
    h = hashlib.sha256()
    hashed = 0
    try:
        for blob in _tsk.stream_file(f, chunk=_CHUNK, max_bytes=limit):
            h.update(blob)
            hashed += len(blob)
    except OSError:
        return None, hashed, False
    complete = (file_size is not None and hashed == file_size and file_size <= _MAX_FILE_BYTES) or (
        file_size is None and hashed == limit
    )
    return h.hexdigest(), hashed, complete


def _hash_path(path: Path, limit: int):
    h = hashlib.sha256()
    hashed = 0
    with path.open("rb") as fh:
        while hashed < limit:
            blob = fh.read(min(_CHUNK, limit - hashed))
            if not blob:
                break
            h.update(blob)
            hashed += len(blob)
    return h.hexdigest(), hashed
