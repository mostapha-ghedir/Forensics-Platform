"""Synthetic memory images: TEST FIXTURES ONLY (never shipped with the product).

The evidence file is a JSON scenario (evidence kind `synthetic`). This lets the whole pipeline run
end to end without real evidence. It is NOT a forensic extractor.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from dfp.core.plugins.contracts import ExtractionRequest, ExtractionResult
from dfp.core.plugins.manifest import PluginManifest
from dfp.core.schema import build_table

FORMAT = "dfp-synthetic-memory-1"


def _load(path: str) -> dict[str, Any]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if data.get("format") != FORMAT:
        raise ValueError(f"not a synthetic scenario (expected format {FORMAT})")
    return data  # type: ignore[no-any-return]


def _pid_map(procs):
    return dict(
        zip(procs.column("pid").to_pylist(), procs.column("entity_id").to_pylist(), strict=True)
    )


def _table(kind: str, rows, request, manifest, process_ids):
    return build_table(
        kind,
        rows,
        evidence_key=request.evidence.cache_key,
        extractor_id=manifest.id,
        extractor_version=manifest.version,
        run_id=request.run_id,
        process_ids=process_ids,
    )


class SyntheticTriage:
    manifest: PluginManifest

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        data = _load(request.evidence.path)
        procs = _table("process", data.get("processes", []), request, self.manifest, None)
        ids = _pid_map(procs)
        yield ExtractionResult("process", procs)
        for kind, key in (
            ("connection", "connections"),
            ("handle", "handles"),
            ("memory_region", "regions"),
        ):
            yield ExtractionResult(
                kind, _table(kind, data.get(key, []), request, self.manifest, ids)
            )


class SyntheticScan:
    """Stands in for a deep content scan (e.g. YARA) that is only run on request."""

    manifest: PluginManifest

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        data = _load(request.evidence.path)
        procs = _table("process", data.get("processes", []), request, self.manifest, None)
        ids = _pid_map(procs)
        hits = data.get("deep", {}).get("scan_hits", [])
        yield ExtractionResult("scan_hit", _table("scan_hit", hits, request, self.manifest, ids))
