"""Extractor contract. Engines (Volatility 3, MemProcFS, custom Rust...) live behind it.

An extractor receives evidence + params and returns Arrow tables that already follow the
canonical schema (including provenance columns). Running it in an isolated process and
writing the result through ArtifactStore is the runner's job (see docs/agent/STATE.md).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

import pyarrow as pa

from dfp.core.case.evidence import EvidenceRecord
from dfp.core.plugins.manifest import PluginManifest


class ExtractorSkipped(Exception):
    """An extractor's prerequisite is not configured (e.g. no YARA rules file).

    Not a failure: nothing went wrong, the artifact is simply not produced. The scheduler
    reports it under `skipped` (never under `failures`) and never retries it.
    """


@dataclass(frozen=True)
class ExtractionRequest:
    evidence: EvidenceRecord
    params: Mapping[str, Any]
    out_dir: Path
    run_id: str
    # Already-produced canonical artifacts this extractor declared under requires.artifacts,
    # keyed by artifact type (e.g. {"process": <Arrow table>}). Read-only inputs; missing or
    # empty means the dependency was not available.
    artifacts: Mapping[str, pa.Table] = field(default_factory=dict)


@dataclass(frozen=True)
class ExtractionResult:
    artifact_type: str
    table: pa.Table


class Extractor(Protocol):
    manifest: PluginManifest

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]: ...
