"""Immutable Parquet artifacts, keyed so a cache hit never needs re-extraction.

Workers write Parquet only. They never open the DuckDB catalog (single-writer rule, ADR-0004).
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pyarrow as pa
import pyarrow.parquet as pq

from dfp.core.schema import ARTIFACT_SCHEMAS, PROVENANCE_COLUMNS


class ArtifactValidationError(ValueError):
    pass


class ArtifactExistsError(FileExistsError):
    """Artifacts are immutable: use the cached one, or bump extractor_version."""


def params_hash(params: Mapping[str, Any] | None) -> str:
    blob = json.dumps(params or {}, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:12]


@dataclass(frozen=True)
class ArtifactKey:
    evidence_key: str
    artifact_type: str
    extractor_id: str
    extractor_version: str
    params_hash: str
    schema_version: str

    def filename(self) -> str:
        return (
            f"{self.extractor_id}@{self.extractor_version}"
            f"-{self.params_hash}-s{self.schema_version}.parquet"
        )


class ArtifactStore:
    def __init__(self, artifacts_dir: Path) -> None:
        self.root = Path(artifacts_dir)

    def path(self, key: ArtifactKey) -> Path:
        return self.root / key.evidence_key / key.artifact_type / key.filename()

    def exists(self, key: ArtifactKey) -> bool:
        return self.path(key).is_file()

    def write(self, key: ArtifactKey, table: pa.Table) -> Path:
        self._validate(key, table)
        dest = self.path(key)
        if dest.exists():
            raise ArtifactExistsError(str(dest))
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_suffix(".parquet.tmp")
        pq.write_table(table, tmp, compression="zstd")
        os.replace(tmp, dest)  # atomic: readers never see a partial file
        return dest

    def read(self, key: ArtifactKey) -> pa.Table:
        return pq.read_table(self.path(key))

    @staticmethod
    def _validate(key: ArtifactKey, table: pa.Table) -> None:
        missing = [c for c in PROVENANCE_COLUMNS if c not in table.column_names]
        if missing:
            raise ArtifactValidationError(f"missing provenance columns: {missing}")
        factory = ARTIFACT_SCHEMAS.get(key.artifact_type)
        if factory is not None and not table.schema.equals(factory(), check_metadata=False):
            raise ArtifactValidationError(
                f"schema mismatch for artifact type '{key.artifact_type}'"
            )
        keys = set(table.column("evidence_key").to_pylist())
        if keys - {key.evidence_key}:
            raise ArtifactValidationError("rows reference a different evidence_key than the key")
