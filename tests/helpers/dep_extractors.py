"""Test-only extractors for dependency-artifact passing (spawn-importable module path)."""

from __future__ import annotations

import pyarrow as pa

from dfp.core.plugins.contracts import ExtractionRequest
from dfp.core.plugins.manifest import PluginManifest


class NeedsProcess:
    manifest: PluginManifest

    def run(self, request: ExtractionRequest):
        tbl = request.artifacts.get("process")
        assert isinstance(tbl, pa.Table)
        return []
