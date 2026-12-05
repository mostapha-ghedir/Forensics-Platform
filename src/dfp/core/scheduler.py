"""Decide what must run: cache hits are free, misses run in isolated workers, and the control
process (this one) registers the results in the catalog (single DuckDB writer)."""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Any

import pyarrow as pa
import pyarrow.parquet as pq

from dfp.core.case import Case
from dfp.core.case.evidence import EvidenceRecord
from dfp.core.plugins.contracts import ExtractorSkipped
from dfp.core.plugins.manifest import PluginKind
from dfp.core.plugins.registry import PluginEntry, PluginRegistry
from dfp.core.runner import ExtractorFailed, ProducedArtifact, run_extractor
from dfp.core.schema import SCHEMA_VERSION
from dfp.core.store import ArtifactKey, ArtifactStore, Catalog, params_hash


@dataclass
class EnsureReport:
    produced: list[ProducedArtifact] = field(default_factory=list)
    cache_hits: list[str] = field(default_factory=list)
    failures: dict[str, str] = field(default_factory=dict)
    # Extractors that did not run because a prerequisite is not configured (not errors).
    skipped: dict[str, str] = field(default_factory=dict)


class Scheduler:
    def __init__(
        self,
        case: Case,
        catalog: Catalog,
        registry: PluginRegistry,
        *,
        timeout: float = 300,
        memory_limit_mb: int | None = None,
    ) -> None:
        self.case = case
        self.catalog = catalog
        self.registry = registry
        self.store = ArtifactStore(case.artifacts_dir)
        self.timeout = timeout
        # artifact types currently being produced further up the call stack:
        # a provider of X that requires Y, whose provider requires X, must
        # not recurse forever (e.g. bitlocker_unlock provides file_record and
        # requires bitlocker_state, whose providers include bitlocker_unlock)
        self._resolving: set[str] = set()
        self.memory_limit_mb = memory_limit_mb

    def _keys(self, entry: PluginEntry, evidence: EvidenceRecord, params: dict[str, Any]):
        m = entry.manifest
        return [
            ArtifactKey(evidence.cache_key, t, m.id, m.version, params_hash(params), SCHEMA_VERSION)
            for t in m.provides.artifacts
        ]

    def is_cached(self, entry: PluginEntry, evidence: EvidenceRecord, params: dict[str, Any]):
        keys = self._keys(entry, evidence, params)
        return bool(keys) and all(
            self.catalog.is_registered(k) and self.store.exists(k) for k in keys
        )

    def _read_artifact(self, evidence: EvidenceRecord, artifact_type: str) -> pa.Table | None:
        """Read every registered table of one artifact type (several extractors
        may provide the same type, e.g. file_record from tsk_files + mft)."""
        paths = self.catalog.artifact_paths(evidence.cache_key).get(artifact_type) or []
        if not paths:
            return None
        tables = [pq.read_table(p) for p in paths]
        if len(tables) == 1:
            return tables[0]
        return pa.concat_tables(tables, promote_options="default")

    def _resolve_artifacts(
        self, entry: PluginEntry, evidence: EvidenceRecord
    ) -> tuple[dict[str, pa.Table], EnsureReport]:
        report = EnsureReport()
        resolved: dict[str, pa.Table] = {}
        for dep in entry.manifest.requires.artifacts:
            table = self._read_artifact(evidence, dep)
            if table is not None:
                resolved[dep] = table
                continue
            _merge(report, self.request_artifact(dep, evidence))
            table = self._read_artifact(evidence, dep)
            if table is not None:
                resolved[dep] = table
        return resolved, report

    def ensure_extractor(
        self, entry: PluginEntry, evidence: EvidenceRecord, params: dict[str, Any] | None = None
    ) -> EnsureReport:
        params = params or {}
        report = EnsureReport()
        if self.is_cached(entry, evidence, params):
            report.cache_hits.append(entry.manifest.id)
            return report
        resolved, dep_report = self._resolve_artifacts(entry, evidence)
        _merge(report, dep_report)

        # Retry logic: try once, then retry once on failure
        max_attempts = 2
        last_error = None
        last_stderr = ""

        for attempt in range(max_attempts):
            run_id = uuid.uuid4().hex[:12]
            started = time.monotonic()
            try:
                produced, stderr_output = run_extractor(
                    entry.manifest,
                    evidence,
                    params,
                    store_root=self.case.artifacts_dir,
                    out_dir=self.case.root / "work" / run_id,
                    run_id=run_id,
                    timeout=self.timeout,
                    memory_limit_mb=self.memory_limit_mb,
                    artifacts=resolved,
                )
                # Success
                for p in produced:
                    self.catalog.register(p.key, p.path, p.rows)
                self.case.custody.append(
                    "extractor_ran",
                    extractor=entry.manifest.id,
                    version=entry.manifest.version,
                    params_hash=params_hash(params),
                    artifacts={p.key.artifact_type: p.rows for p in produced},
                    seconds=round(time.monotonic() - started, 3),
                    attempt=attempt + 1,
                    stderr=stderr_output[-500:]
                    if stderr_output
                    else "",  # truncate for custody log
                )
                report.produced.extend(produced)
                return report
            except ExtractorSkipped as exc:
                self.case.custody.append(
                    "extractor_skipped", extractor=entry.manifest.id, reason=str(exc)
                )
                report.skipped[entry.manifest.id] = str(exc)
                return report
            except ExtractorFailed as exc:
                last_error = exc
                last_stderr = str(exc)
                # Log failed attempt with stderr
                self.case.custody.append(
                    "extractor_failed",
                    extractor=entry.manifest.id,
                    error=str(exc),
                    attempt=attempt + 1,
                    stderr=last_stderr[-500:] if last_stderr else "",
                )
                # Only transient problems (timeout, crash) are worth a second try: an error the
                # extractor reported itself is deterministic, and retrying doubles the wait.
                if attempt < max_attempts - 1 and exc.transient:
                    time.sleep(0.5)
                    continue
                break

        # All attempts failed
        report.failures[entry.manifest.id] = f"{last_error} (after {attempt + 1} attempt(s))"
        return report

    def triage(self, evidence: EvidenceRecord) -> EnsureReport:
        """Run every triage-tier extractor that applies to this evidence kind."""
        total = EnsureReport()
        for entry in self.registry.by_kind(PluginKind.EXTRACTOR):
            m = entry.manifest
            if m.tier == "triage" and evidence.kind in m.applies_to:
                _merge(total, self.ensure_extractor(entry, evidence))
        return total

    def request_artifact(
        self, artifact_type: str, evidence: EvidenceRecord, params: dict[str, Any] | None = None
    ) -> EnsureReport:
        """Targeted (deep) extraction requested by the reasoner."""
        params = params or {}
        total = EnsureReport()
        # cycle guard: this artifact is already being produced further up the
        # stack; producing it here would recurse (see self._resolving note)
        if artifact_type in self._resolving:
            return total
        self._resolving.add(artifact_type)
        try:
            for entry in self.registry.extractors_for(artifact_type, evidence.kind):
                # Idempotent even when called as a dependency resolver: reuse cached artifacts.
                if self.is_cached(entry, evidence, params):
                    total.cache_hits.append(entry.manifest.id)
                    continue
                _merge(total, self.ensure_extractor(entry, evidence, params))
        finally:
            self._resolving.discard(artifact_type)
        return total


def _merge(a: EnsureReport, b: EnsureReport) -> None:
    a.produced += b.produced
    a.cache_hits += b.cache_hits
    a.failures.update(b.failures)
    a.skipped.update(b.skipped)
