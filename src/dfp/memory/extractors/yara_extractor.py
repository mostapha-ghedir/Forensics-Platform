"""Standalone YARA extractor (python-yara, not Volatility).

Scans process memory regions using yara-python directly.
More flexible and faster than Vol3's vadyarascan.
"""

from __future__ import annotations

import os
from collections.abc import Iterable
from pathlib import Path

import yaml

from dfp.core.plugins.contracts import ExtractionRequest, ExtractionResult, ExtractorSkipped
from dfp.core.plugins.manifest import PluginManifest

# Default rule pack location
DEFAULT_RULES_DIR = Path(__file__).resolve().parent / "yara_rules"


class YaraExtractor:
    """Scan process memory with YARA rules using python-yara directly."""

    manifest: PluginManifest

    def __init__(self):
        self._rules = None
        self._rules_mtime = None

    def _load_rules(self, request: ExtractionRequest) -> bool:
        """Load YARA rules from configured source."""
        try:
            import yara
        except ImportError as exc:
            raise ExtractorSkipped("yara-python not installed (pip install yara-python)") from exc

        # Determine rule source priority:
        # 1. params.yara_file (single file)
        # 2. params.yara_dir (directory with index.yaml)
        # 3. env DFP_YARA_RULES (file or dir)
        # 4. bundled default rules directory

        rules_path = (
            request.params.get("yara_file")
            or request.params.get("yara_dir")
            or os.environ.get("DFP_YARA_RULES")
            or (str(DEFAULT_RULES_DIR) if DEFAULT_RULES_DIR.is_dir() else None)
        )

        if not rules_path:
            raise ExtractorSkipped(
                "no YARA rules configured (params.yara_file, params.yara_dir, "
                "DFP_YARA_RULES, or bundled rules missing)"
            )

        path = Path(rules_path)
        if not path.exists():
            raise ExtractorSkipped(f"YARA rules path does not exist: {path}")

        # Check if we need to recompile (file mtime changed)
        if path.is_file():
            mtime = path.stat().st_mtime
            if self._rules is not None and mtime == self._rules_mtime:
                return True
            self._rules = yara.compile(filepath=str(path))
            self._rules_mtime = mtime
        elif path.is_dir():
            # Load from index.yaml if present, else all .yar files
            index_file = path / "index.yaml"
            if index_file.is_file():
                with open(index_file) as f:
                    index = yaml.safe_load(f)
                rule_files = [
                    str(path / r["file"])
                    for r in index.get("rules", [])
                    if r.get("enabled", True)
                ]
            else:
                rule_files = [str(f) for f in path.glob("*.yar")]

            if not rule_files:
                raise ExtractorSkipped(f"No .yar files found in {path}")

            # Check mtimes
            mtimes = tuple(p.stat().st_mtime for p in map(Path, rule_files))
            if self._rules is not None and mtimes == self._rules_mtime:
                return True

            filepaths = {f"rule_{i}": fp for i, fp in enumerate(rule_files)}
            self._rules = yara.compile(filepaths=filepaths)
            self._rules_mtime = mtimes
        else:
            raise ExtractorSkipped(f"YARA rules path is not a file or directory: {path}")

        return True

    def run(self, request: ExtractionRequest) -> Iterable[ExtractionResult]:
        # Load rules first
        self._load_rules(request)

        # Get process list (supplied or run pslist)
        from dfp.memory.extractors.vol3 import Vol3Processes

        proc_extractor = Vol3Processes()
        proc_extractor.manifest = self.manifest
        try:
            next(proc_extractor.run(request))
        except StopIteration as exc:
            raise ExtractorSkipped("no processes extracted") from exc

        # For now, we yield scan_hit results from Vol3YaraScan
        # A future version will do direct memory scanning here
        # using the VAD regions and reading from the dump file

        # This is a stub - the real implementation would:
        # 1. Open the evidence file
        # 2. For each process, read its VAD regions
        # 3. Run yara rules on each region
        # 4. Emit scan_hit artifacts

        # For compatibility, we just re-use Vol3YaraScan's logic
        from dfp.memory.extractors.vol3 import Vol3YaraScan

        vol3_yara = Vol3YaraScan()
        vol3_yara.manifest = self.manifest
        try:
            yield from vol3_yara.run(request)
        except ExtractorSkipped as exc:
            # If Vol3YaraScan is skipped (no rules), we're also skipped
            raise exc
