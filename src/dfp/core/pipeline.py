"""End-to-end analysis: triage, graph, signals, reasoner, then targeted verification rounds.

The loop is the 'deep analysis' idea: a weak hypothesis asks for a targeted extraction, the new
artifacts produce new signals, and the reasoner re-evaluates, within a time budget.
"""

from __future__ import annotations

import hashlib
import json
import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any

import pyarrow as pa
import pyarrow.parquet as pq

from dfp.core.analysis_data import _dedupe, empty_tables, load_artifacts
from dfp.core.case import Case
from dfp.core.graph import build_graph_tables, store_graph
from dfp.core.plugins.manifest import PluginKind
from dfp.core.plugins.registry import PluginRegistry
from dfp.core.reasoner import Finding, VerifyRequest, evaluate, load_hypothesis
from dfp.core.reasoner.cluster import cluster_findings
from dfp.core.reasoner.incidents import Incident, correlate
from dfp.core.scheduler import Scheduler
from dfp.core.signals import SignalError, SignalHit, run_signals
from dfp.core.store import Catalog, params_hash


@dataclass
class AnalysisResult:
    evidence_key: str
    findings: list[Finding]
    signals: list[SignalHit]
    rounds: int
    failures: dict[str, str] = field(default_factory=dict)
    skipped: dict[str, str] = field(default_factory=dict)
    verification_log: list[dict[str, Any]] = field(default_factory=list)
    budget_exhausted: bool = False


def _dumps(x: Any) -> str:
    return json.dumps(x, ensure_ascii=False, sort_keys=True)


def store_results(
    catalog: Catalog,
    evidence_key: str,
    run_id: str,
    hits: list[SignalHit],
    findings: list[Finding],
    incidents: list[Incident] | None = None,
) -> None:
    catalog.replace_rows(
        "signals",
        evidence_key,
        [
            {
                "evidence_key": evidence_key,
                "run_id": run_id,
                "signal_id": h.signal_id,
                "signal_version": h.signal_version,
                "entity_id": h.entity_id,
                "summary": h.summary,
                "detail": h.detail,
                "weight": h.weight,
                "grp": h.group,
                "baseline_matches": _dumps(list(h.baseline_matches)),
                "baseline_explanations": _dumps(list(h.baseline_explanations)),
            }
            for h in hits
        ],
    )
    catalog.replace_rows(
        "findings",
        evidence_key,
        [
            {
                "evidence_key": evidence_key,
                "finding_id": f.finding_id,
                "hypothesis_id": f.hypothesis_id,
                "hypothesis_version": f.hypothesis_version,
                "title": f.title,
                "score": f.score,
                "severity": f.severity,
                "entities": _dumps(f.entities),
                "chain": _dumps(f.chain),
                "missing": _dumps(f.missing),
                "benign": _dumps(f.benign),
                "attack": _dumps(f.attack),
                "verification": _dumps(f.verification),
                "note": f.note,
                "baseline_matches": _dumps(f.baseline_matches),
                "baseline_explanations": _dumps(f.baseline_explanations),
            }
            for f in findings
        ],
    )
    if incidents is not None:
        catalog.replace_rows(
            "incidents",
            evidence_key,
            [
                {
                    "evidence_key": evidence_key,
                    "incident_id": i.incident_id,
                    "title": i.title,
                    "score": i.score,
                    "severity": i.severity,
                    "entities": _dumps(i.entities),
                    "finding_ids": _dumps(i.finding_ids),
                    "stages": _dumps(i.stages),
                    "start_time": i.start,
                    "end_time": i.end,
                    "timeline": _dumps(i.timeline),
                    "summary": _dumps(i.summary),
                    "labels": _dumps(i.labels),
                    "note": i.note,
                }
                for i in incidents
            ],
        )


def load_incidents(catalog: Catalog, evidence_key: str) -> list[dict[str, Any]]:
    """Stored incidents, best first. Empty for catalogs written before incidents existed."""
    try:
        rows = catalog.query(
            "SELECT * FROM incidents WHERE evidence_key = ? ORDER BY score DESC, incident_id",
            [evidence_key],
        ).to_pylist()
    except Exception:  # old catalog without the table: no incidents, not an error
        return []
    for r in rows:
        for col in ("entities", "finding_ids", "stages", "timeline", "summary", "labels"):
            r[col] = json.loads(r[col]) if r[col] else None
    return rows


def load_findings(catalog: Catalog, evidence_key: str) -> list[dict[str, Any]]:
    rows = catalog.query(
        "SELECT * FROM findings WHERE evidence_key = ? ORDER BY score DESC, hypothesis_id",
        [evidence_key],
    ).to_pylist()
    for r in rows:
        for col in (
            "entities",
            "chain",
            "missing",
            "benign",
            "attack",
            "verification",
            "baseline_matches",
            "baseline_explanations",
        ):
            r[col] = json.loads(r[col]) if r[col] else None
    return rows


def analyze_fusion(
    case: Case,
    evidence_refs: list[str],
    registry: PluginRegistry,
    *,
    budget_seconds: float = 300,
    max_rounds: int = 2,
    extractor_timeout: float = 300,
) -> AnalysisResult:
    """Cross-evidence analysis: merge the artifacts of several evidences into
    one table view and run the fusion signals/hypotheses over it (ADR-0033).

    Only plugins whose id starts with "fusion." run here: they see every
    canonical artifact table regardless of which pack produced it (SQL-level
    join, no Python-level import between packs). Findings are stored under a
    synthetic "fusion:<hash>" evidence key derived from the member evidences.
    """
    evidences = [case.get_evidence(r) for r in evidence_refs]
    if len(evidences) < 2:
        raise ValueError("analyze_fusion needs at least two evidences")
    fusion_key = (
        "fusion:"
        + hashlib.md5("|".join(sorted(e.cache_key for e in evidences)).encode()).hexdigest()[:16]
    )
    run_id = uuid.uuid4().hex[:12]
    started = time.monotonic()
    case.custody.append(
        "fusion_started",
        evidences=[e.evidence_id for e in evidences],
        run_id=run_id,
    )
    failures: dict[str, str] = {}
    skipped: dict[str, str] = {}
    log: list[dict[str, Any]] = []
    with Catalog(case.catalog_path) as cat:
        tables = empty_tables()
        for e in evidences:
            for artifact_type, paths in cat.artifact_paths(e.cache_key).items():
                if artifact_type not in tables or not paths:
                    continue
                parts = [pq.read_table(p) for p in paths]
                tables[artifact_type] = pa.concat_tables(
                    [tables[artifact_type], *parts], promote_options="default"
                )
        tables = {name: _dedupe(t) for name, t in tables.items()}
        graph = build_graph_tables(tables)
        store_graph(cat, fusion_key, graph)
        signal_entries = [
            e for e in registry.by_kind(PluginKind.SIGNAL) if e.manifest.id.startswith("fusion.")
        ]
        hypotheses = [
            load_hypothesis(e)
            for e in registry.by_kind(PluginKind.HYPOTHESIS)
            if e.manifest.id.startswith("fusion.")
        ]
        hits: list[SignalHit] = []
        findings: list[Finding] = []
        rounds = 0
        try:
            hits = run_signals(tables, graph, signal_entries)
            findings, _requests = evaluate(hypotheses, hits, graph)
            rounds = 1
        except SignalError as exc:
            failures["fusion"] = str(exc)
        store_results(cat, fusion_key, run_id, hits, findings)
        case.custody.append(
            "fusion_finished",
            run_id=run_id,
            findings=[f.finding_id for f in findings],
            signals=len(hits),
            seconds=round(time.monotonic() - started, 3),
        )
    return AnalysisResult(
        evidence_key=fusion_key,
        findings=findings,
        signals=hits,
        rounds=rounds,
        failures=failures,
        skipped=skipped,
        verification_log=log,
    )


def analyze(
    case: Case,
    evidence_ref: str,
    registry: PluginRegistry,
    *,
    budget_seconds: float = 600,
    max_rounds: int = 4,
    extractor_timeout: float = 300,
    memory_limit_mb: int | None = None,
    progress_callback: callable | None = None,
) -> AnalysisResult:
    evidence = case.get_evidence(evidence_ref)
    ek = evidence.cache_key
    run_id = uuid.uuid4().hex[:12]
    started = time.monotonic()
    signal_entries = registry.by_kind(PluginKind.SIGNAL)
    hypotheses = [load_hypothesis(e) for e in registry.by_kind(PluginKind.HYPOTHESIS)]
    case.custody.append(
        "analysis_started",
        evidence=evidence.evidence_id,
        run_id=run_id,
        plugins={e.manifest.id: e.manifest.version for e in registry.all()},
    )
    done: set[tuple[str, str]] = set()
    log: list[dict[str, Any]] = []
    with Catalog(case.catalog_path) as cat:
        sched = Scheduler(
            case, cat, registry, timeout=extractor_timeout, memory_limit_mb=memory_limit_mb
        )
        # Report triage phase start
        if progress_callback:
            progress_callback("triage", "started", "Running triage extractors...")
        triage_report = sched.triage(evidence)
        failures = dict(triage_report.failures)
        skipped = dict(triage_report.skipped)
        if progress_callback:
            progress_callback("triage", "completed", "Triage extractors done")

        rounds, exhausted = 0, False
        while True:
            tables = load_artifacts(cat, ek)
            graph = build_graph_tables(tables)
            store_graph(cat, ek, graph)
            hits = run_signals(tables, graph, signal_entries)
            findings, requests = evaluate(hypotheses, hits, graph)
            findings = cluster_findings(findings)
            incidents = correlate(findings, hits, graph, tables, signal_entries)
            fresh: list[VerifyRequest] = [
                r for r in requests if (r.artifact, params_hash(r.params)) not in done
            ]
            # Cold-start verification (ADR-0034): a cold_start hypothesis whose roles
            # have NO signal hit yet asks for its verify artifacts once. The disk pack
            # needs this: its deep extractors (registry, evtx, MFT, USN, prefetch, ...)
            # produce the very artifacts its signals read, so without a seed request no
            # signal can ever fire and the deepening loop has nothing to react to.
            for h in hypotheses:
                if not h.spec.cold_start or not h.spec.verify:
                    continue
                role_signals = {s.signal for s in h.spec.roles.values()}
                if any(x.signal_id in role_signals for x in hits):
                    continue  # already observable through the normal path
                for v in h.spec.verify:
                    # only ask when an extractor for this artifact exists for
                    # THIS evidence kind (a memory-evidence fusion hypothesis
                    # must not request disk artifacts, and vice versa)
                    if not registry.extractors_for(v.artifact, evidence.kind):
                        continue
                    req = VerifyRequest(h.manifest.id, v.artifact, dict(v.params), ())
                    if (req.artifact, params_hash(req.params)) not in done:
                        fresh.append(req)
            if not fresh:
                break
            if rounds >= max_rounds or time.monotonic() - started > budget_seconds:
                exhausted = True
                break
            rounds += 1
            progressed = False
            for req in fresh:
                done.add((req.artifact, params_hash(req.params)))
                if progress_callback:
                    progress_callback(
                        "deepening",
                        "running",
                        f"Extracting {req.artifact} for {req.hypothesis_id}...",
                    )
                rep = sched.request_artifact(req.artifact, evidence, req.params)
                failures.update(rep.failures)
                skipped.update(rep.skipped)
                progressed = progressed or bool(rep.produced)
                if progress_callback:
                    progress_callback(
                        "deepening",
                        "completed",
                        f"Extracted {req.artifact}: {len(rep.produced)} artifacts",
                    )
                log.append(
                    {
                        "round": rounds,
                        "artifact": req.artifact,
                        "requested_by": req.hypothesis_id,
                        "produced": [asdict(p.key)["artifact_type"] for p in rep.produced],
                        "cache_hits": rep.cache_hits,
                        "failures": rep.failures,
                    }
                )
            if not progressed and not any(r["cache_hits"] for r in log if r["round"] == rounds):
                break
        store_results(cat, ek, run_id, hits, findings, incidents)
    case.custody.append(
        "analysis_completed",
        run_id=run_id,
        findings=[
            {"id": f.hypothesis_id, "score": f.score, "severity": f.severity} for f in findings
        ],
        rounds=rounds,
        budget_exhausted=exhausted,
        failures=failures,
        skipped=skipped,
    )
    return AnalysisResult(ek, findings, hits, rounds, failures, skipped, log, exhausted)
