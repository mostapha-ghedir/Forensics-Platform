#!/usr/bin/env python3
"""Trace the whole pipeline, stage by stage, on ONE evidence file, printing what each stage sees.

It deliberately mirrors src/dfp/core/pipeline.py:analyze so you can read both side by side, and it
also shows hypotheses that scored BELOW the reporting threshold (the normal pipeline hides them).

  python tools/trace_pipeline.py PATH_TO_EVIDENCE [--kind memory] [--keep] [--no-deep]

To trace a test fixture (no real image needed):
  DFP_PLUGIN_DIRS=tests/fixtures/plugins PYTHONPATH=. \\
    python tools/trace_pipeline.py tests/fixtures/synthetic/injected_confirmed.json --kind synthetic
"""

from __future__ import annotations

import argparse
import sys
import tempfile
from pathlib import Path

from dfp.core.analysis_data import load_artifacts
from dfp.core.case import Case
from dfp.core.graph import build_graph_tables, process_tree
from dfp.core.plugins import PluginKind, PluginRegistry, discover_packs
from dfp.core.reasoner import evaluate, load_hypothesis
from dfp.core.scheduler import Scheduler
from dfp.core.signals import run_signals
from dfp.core.store import Catalog


def title(n: int, text: str) -> None:
    print(f"\n{'=' * 78}\n[{n}] {text}\n{'=' * 78}")


def show_rows(table, cols, limit=6) -> None:
    rows = table.select([c for c in cols if c in table.column_names]).to_pylist()
    for r in rows[:limit]:
        print("   ", {k: (str(v)[:48] if v is not None else None) for k, v in r.items()})
    if len(rows) > limit:
        print(f"    ... {len(rows) - limit} more rows")
    if not rows:
        print("    (no rows)")


def print_tree(nodes, depth=0) -> None:
    for n in nodes:
        print("    " + "  " * depth + f"{n['pid']} {n['name']}")
        print_tree(n["children"], depth + 1)


def reasoner_stage(hyps, hits, graph) -> tuple[list, list]:
    findings, requests = evaluate(hyps, hits, graph, include_below=True)
    for f in findings:
        v = f.verification
        parts = [f"prior {v['prior']:+.1f}"]
        parts += [f"{o['weight']:+.1f} [{g}:{o['role']}]" for g, o in v["groups"].items()]
        parts.append(f"{v['synergy_total']:+.1f} [relations x{v['relations_satisfied']}]")
        status = "REPORTED" if f.severity != "below" else "below threshold (hidden)"
        print(f"  {f.hypothesis_id}")
        print(f"      {' '.join(parts)} = {f.score}   -> {f.severity.upper()} / {status}")
        if f.missing:
            print(f"      not observed: {f.missing}")
    if not findings:
        print("  (no hypothesis has any matching signal)")
    reqs = sorted({(r.hypothesis_id, r.artifact) for r in requests})
    print(f"  verification requested: {reqs or 'none'}")
    return findings, requests


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser()
    ap.add_argument("evidence")
    ap.add_argument("--kind", default="memory")
    ap.add_argument("--keep", action="store_true", help="keep the temporary case folder")
    ap.add_argument("--no-deep", action="store_true", help="stop after triage")
    ap.add_argument("--timeout", type=float, default=3600)
    args = ap.parse_args()

    tmp = tempfile.mkdtemp(prefix="dfp-trace-")
    case = Case.init(Path(tmp) / "case", "trace")
    reg = PluginRegistry.from_packs(discover_packs())
    sig_entries = reg.by_kind(PluginKind.SIGNAL)
    hyps = [load_hypothesis(e) for e in reg.by_kind(PluginKind.HYPOTHESIS)]

    title(1, "Evidence is registered BY PATH (never copied); custody log starts")
    ev = case.register_evidence(args.evidence, args.kind, background=False)
    print(f"  path={ev.path}\n  size={ev.size} bytes\n  quick fingerprint={ev.cache_key}")
    print(f"  sha256={ev.sha256}")
    print(
        f"  plugins loaded: {len(reg.all())}  (signals={len(sig_entries)}, hypotheses={len(hyps)})"
    )

    with Catalog(case.catalog_path) as cat:
        sched = Scheduler(case, cat, reg, timeout=args.timeout)
        title(2, "Triage extractors run in ISOLATED processes and write Parquet artifacts")
        rep = sched.triage(ev)
        for p in rep.produced:
            print(f"  produced {p.key.artifact_type:<14} rows={p.rows:<6} by {p.key.extractor_id}")
        for k, v in rep.failures.items():
            print(f"  !! FAILED {k}: {v}")
        if not rep.produced:
            print("  nothing was produced: an empty result would NOT mean the evidence is clean")

        title(3, "Artifacts = canonical tables, every row carries provenance")
        tables = load_artifacts(cat, ev.cache_key)
        show_rows(tables["process"], ["pid", "ppid", "name", "image_path", "create_time"])
        for name in ("connection", "handle", "memory_region", "scan_hit"):
            print(f"  {name}: {tables[name].num_rows} rows")
            show_rows(
                tables[name],
                [
                    "owner_pid",
                    "remote_addr",
                    "remote_port",
                    "handle_type",
                    "target_name",
                    "protection",
                    "is_private",
                    "rule",
                ],
                limit=3,
            )

        title(4, "Graph (derived from the tables, rebuildable)")
        graph = build_graph_tables(tables)
        kinds: dict[str, int] = {}
        for e in graph.edges.to_pylist():
            kinds[e["kind"]] = kinds.get(e["kind"], 0) + 1
        print(f"  nodes={graph.nodes.num_rows} edges={kinds}")
        print("  process tree:")
        print_tree(process_tree(tables, graph))

        title(5, "Signals: small honest observations (SQL), each with weight and group")
        hits = run_signals(tables, graph, sig_entries)
        for h in hits:
            print(f"  {h.signal_id:<40} w={h.weight:<4} group={h.group:<20} {h.summary[:60]}")
        if not hits:
            print("  (no signals fired)")

        title(6, "Reasoner: score = prior + strongest weight per group + synergy x relations")
        findings, requests = reasoner_stage(hyps, hits, graph)

        if requests and not args.no_deep:
            title(7, "Targeted verification: ask for a deeper extraction, then re-evaluate")
            done = set()
            for r in requests:
                if (r.artifact, str(sorted(r.params.items()))) in done:
                    continue
                done.add((r.artifact, str(sorted(r.params.items()))))
                rep2 = sched.request_artifact(r.artifact, ev, r.params)
                print(
                    f"  {r.hypothesis_id} asked for '{r.artifact}': produced="
                    f"{[(p.key.artifact_type, p.rows) for p in rep2.produced]} "
                    f"failures={rep2.failures}"
                )
            tables = load_artifacts(cat, ev.cache_key)
            hits = run_signals(tables, graph, sig_entries)
            print("  signals now:", sorted({h.signal_id for h in hits}))
            title(8, "Re-evaluation after verification")
            findings, _ = reasoner_stage(hyps, hits, graph)
        else:
            print("\n(no verification stage: nothing requested, or --no-deep)")

        title(9, "Final findings (what the product would report) with evidence chains")
        reported = [f for f in findings if f.severity != "below"]
        for f in reported:
            print(f"  [{f.severity.upper()}] {f.score}  {f.title}  ({f.hypothesis_id})")
            for c in f.chain:
                print(
                    f"      {c['role']:<9} {c['signal_id']} w={c['weight']} counted={c['counted']}"
                )
                print(f"                {c['label']}: {c['summary'][:70]}")
            print(
                f"      ATT&CK: {[(a['technique'], 'v' + a['attack_version']) for a in f.attack]}"
            )
        if not reported:
            print("  nothing reported")

    title(10, "Chain-of-custody log (append-only, hash-chained)")
    for e in case.custody.entries():
        print(f"  {e['seq']:>3} {e['action']:<20} {str(e['details'])[:70]}")
    print(
        f"\ncase folder: {case.root}"
        + ("" if args.keep else "   (temporary; use --keep to inspect)")
    )
    case.close()
    if not args.keep:
        import shutil

        shutil.rmtree(tmp, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
