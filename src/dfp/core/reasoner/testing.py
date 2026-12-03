"""Case-file harness for hypotheses (mirror of dfp.core.signals.testing)."""

from __future__ import annotations

from dfp.core.graph import build_graph_tables
from dfp.core.plugins.registry import PluginEntry
from dfp.core.reasoner.engine import evaluate
from dfp.core.reasoner.hypothesis import load_hypothesis
from dfp.core.signals import run_signals
from dfp.core.signals.testing import load_case, tables_from_case


def check_hypothesis_cases(entry: PluginEntry, signal_entries: list[PluginEntry]) -> list[str]:
    failures: list[str] = []
    m = entry.manifest
    hyp = load_hypothesis(entry)
    for label, refs in (("positive", m.tests.positive), ("negative", m.tests.negative)):
        for ref in refs:
            path = entry.directory / ref
            if not path.is_file():
                failures.append(f"{m.id}: declared {label} case missing: {ref}")
                continue
            case = load_case(path)
            tables, _ = tables_from_case(case)
            graph = build_graph_tables(tables)
            findings, _ = evaluate([hyp], run_signals(tables, graph, signal_entries), graph)
            got = sorted({f.hypothesis_id for f in findings})
            want = sorted(case["expect"]["findings"])
            if got != want:
                failures.append(f"{m.id}: {ref}: reported {got}, expected {want}")
            if label == "positive" and not want:
                failures.append(f"{m.id}: {ref}: a positive case must report the hypothesis")
            if label == "negative" and want:
                failures.append(f"{m.id}: {ref}: a negative case must report nothing")
    return failures
