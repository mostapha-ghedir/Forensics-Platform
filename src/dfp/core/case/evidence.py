"""Evidence is referenced by path, never copied or uploaded, and only ever opened read-only."""

from __future__ import annotations

import hashlib
from pathlib import Path

from pydantic import BaseModel, Field

EvidenceKind = str  # product surfaces offer "memory" and "disk"; tests may use others

SAMPLE_BYTES = 1024 * 1024
HASH_CHUNK = 8 * 1024 * 1024


class EvidenceChanged(Exception):
    """The evidence file is missing or differs from what was registered."""


class EvidenceRecord(BaseModel):
    fingerprint: str  # quick, available immediately; used for caching/partitioning
    path: str
    kind: str = Field(pattern=r"^[a-z][a-z0-9_-]*$")
    size: int
    mtime_ns: int
    sha256: str | None = None  # authoritative; computed in the background
    registered_at: str
    host_id: str | None = None

    @property
    def cache_key(self) -> str:
        """Short stable key used to partition artifacts. Derived from the fast fingerprint."""
        return self.fingerprint[:32]

    @property
    def evidence_id(self) -> str:
        return f"sha256:{self.sha256}" if self.sha256 else f"fp:{self.cache_key}"


def quick_fingerprint(path: Path, sample: int = SAMPLE_BYTES) -> str:
    """Hash of size + first/middle/last MiB. Fast on huge files; NOT a forensic hash."""
    size = path.stat().st_size
    h = hashlib.sha256()
    h.update(b"dfp-fp-v1|")
    h.update(str(size).encode())
    offsets = sorted({0, max(0, size // 2 - sample // 2), max(0, size - sample)})
    with path.open("rb") as fh:
        for off in offsets:
            fh.seek(off)
            h.update(fh.read(sample))
    return h.hexdigest()


def full_sha256(path: Path, chunk: int = HASH_CHUNK) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while block := fh.read(chunk):
            h.update(block)
    return h.hexdigest()


def check_unchanged(record: EvidenceRecord) -> None:
    p = Path(record.path)
    try:
        st = p.stat()
    except FileNotFoundError as exc:
        raise EvidenceChanged(f"evidence missing: {record.path}") from exc
    if st.st_size != record.size or st.st_mtime_ns != record.mtime_ns:
        raise EvidenceChanged(f"evidence changed since registration: {record.path}")
