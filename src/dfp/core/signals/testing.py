"""Data-driven test harness for signals: every plugin ships positive/negative case files.

A case file declares synthetic artifacts (plain rows) and which process PIDs must be flagged.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from dfp.core.analysis_data import empty_tables
from dfp.core.graph import build_graph_tables
from dfp.core.plugins.registry import PluginEntry
from dfp.core.schema import build_table
from dfp.core.signals.engine import SignalHit, run_signals

EVIDENCE_KEY = "testcase"


def load_case(path: Path) -> dict[str, Any]:
    return yaml.safe_load(path.read_text(encoding="utf-8"))  # type: ignore[no-any-return]


def tables_from_case(case: dict[str, Any]):
    tables = empty_tables()
    arts = case.get("artifacts", {})
    proc_rows = arts.get("process", [])
    tables["process"] = build_table(
        "process",
        proc_rows,
        evidence_key=EVIDENCE_KEY,
        extractor_id="test",
        extractor_version="0",
        run_id="t",
    )
    ids = dict(
        zip(
            tables["process"].column("pid").to_pylist(),
            tables["process"].column("entity_id").to_pylist(),
            strict=True,
        )
    )
    for kind, rows in arts.items():
        if kind == "process":
            continue
        tables[kind] = build_table(
            kind,
            rows,
            evidence_key=EVIDENCE_KEY,
            extractor_id="test",
            extractor_version="0",
            run_id="t",
            process_ids=ids,
        )
    return tables, ids


def prior_hits_from_case(case: dict[str, Any], ids: dict[int, str]):
    """Hand-written lower-level hits for testing a meta-signal (level >= 2).

    case['hits']: [{signal_id, pid, weight, group, summary?, tactics: [..]}]"""
    hits: list[SignalHit] = []
    tactics: dict[str, list[str]] = {}
    for h in case.get("hits", []) or []:
        hits.append(
            SignalHit(
                signal_id=h["signal_id"],
                signal_version="0",
                entity_id=ids[h["pid"]],
                summary=h.get("summary", h["signal_id"]),
                detail="",
                weight=float(h.get("weight", 1.0)),
                group=h.get("group", "g"),
                level=int(h.get("level", 1)),
                baseline_matches=("test.benign",) if h.get("benign") else (),
            )
        )
        if h.get("tactics"):
            tactics.setdefault(h["signal_id"], [])
            tactics[h["signal_id"]] = sorted(set(tactics[h["signal_id"]]) | set(h["tactics"]))
    return hits, tactics


def flagged_pids(hits: list[SignalHit], ids: dict[int, str]) -> list[int]:
    by_entity = {v: k for k, v in ids.items()}
    return sorted({by_entity[h.entity_id] for h in hits if h.entity_id in by_entity})


def check_signal_cases(entry: PluginEntry) -> list[str]:
    """Return a list of failures (empty = all declared cases pass).

    Cases may declare either ``expect.pids`` (process-linked signals) or
    ``expect.any_hits: true/false`` (signals whose entity_id is not a process,
    e.g. userassist, shimcache standalone).  A positive case must produce at
    least one hit either way.
    """
    failures: list[str] = []
    m = entry.manifest
    for label, refs in (("positive", m.tests.positive), ("negative", m.tests.negative)):
        for ref in refs:
            path = entry.directory / ref
            if not path.is_file():
                failures.append(f"{m.id}: declared {label} case missing: {ref}")
                continue
            case = load_case(path)
            tables, ids = tables_from_case(case)
            graph = build_graph_tables(tables)
            prior, tac = prior_hits_from_case(case, ids)
            hits = run_signals(tables, graph, [entry], prior_hits=prior, tactic_overrides=tac)
            expect = case["expect"]
            # any_hits mode: check presence/absence of hits regardless of entity type
            if "any_hits" in expect:
                has_hits = len(hits) > 0
                if label == "positive" and not has_hits:
                    failures.append(f"{m.id}: {ref}: expected hits but got none")
                if label == "negative" and has_hits:
                    failures.append(f"{m.id}: {ref}: expected no hits but got {len(hits)}")
                continue
            # default pid mode
            got = flagged_pids(hits, ids)
            want = sorted(expect["pids"])
            if got != want:
                failures.append(f"{m.id}: {ref}: flagged {got}, expected {want}")
            if label == "positive" and not want:
                failures.append(f"{m.id}: {ref}: a positive case must flag something")
            if label == "negative" and want:
                failures.append(f"{m.id}: {ref}: a negative case must flag nothing")
    return failures
