"""DFP evaluation harness: measure the pipeline against labelled corpora.

Usage:
    python eval/run_eval.py --corpus DIR --truth DIR --kind KIND [--manifest M]
                            [--json OUT] [--min-independent N]

Semantics (invariant: ground truth never comes from the tool itself):
  * every corpus item is analyzed by the FULL dfp pipeline (same extractors,
    signals, reasoner as production);
  * ground truth files state what SHOULD be found (expect_findings /
    expect_signals). A truth file that is not `kind: independent` (or lacks
    labelled_by / source) is SKIPPED, never scored — self-derived or
    unlabeled truth must not leak into calibration numbers;
  * per-hypothesis and per-signal precision / recall / tp / fp / fn are
    computed from the pipeline output vs. the labels;
  * `peak_memory_kb` and `seconds` are measured per item (resource.getrusage,
    wall clock) — perf observations, not forensic results;
  * items with a sha256 mismatch or missing files are skipped with a reason,
    never silently dropped.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import resource
import sys
import tempfile
import time
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _register_fixtures() -> None:
    """The synthetic scenario plugins (tests/fixtures/plugins) power the
    synthetic corpus; load them unless the caller set their own set."""
    fixtures = ROOT / "tests" / "fixtures" / "plugins"
    if fixtures.is_dir() and not os.environ.get("DFP_PLUGIN_DIRS"):
        os.environ["DFP_PLUGIN_DIRS"] = str(fixtures)


def _load_truth(path: Path) -> dict | None:
    try:
        return yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return None


def _analyze_item(item_path: Path, kind: str) -> tuple[dict, int, float]:
    """Run the full pipeline on one image; returns (result, peak_kb, secs)."""
    from dfp.core.case import Case
    from dfp.core.pipeline import analyze
    from dfp.core.plugins import PluginRegistry, discover_packs

    registry = PluginRegistry.from_packs(discover_packs())
    with tempfile.TemporaryDirectory() as tmp:
        case = Case.init(Path(tmp) / "case", name="eval")
        rec = case.register_evidence(str(item_path), kind, background=False)
        started = time.monotonic()
        result = analyze(case, rec.fingerprint, registry, budget_seconds=300, extractor_timeout=180)
        secs = time.monotonic() - started
    peak_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return result, peak_kb, secs


def _score(result, truth: dict) -> tuple[dict, dict, bool]:
    """Compare pipeline output with the labels: per-hypothesis and
    per-signal tp/fp/fn (+ a signal_ok health flag)."""
    expected_findings = set(truth.get("expect_findings") or [])
    expected_signals = set(truth.get("expect_signals") or [])
    # only findings at reporting severity count: below-threshold candidates
    # are what a real report would never show (matching render_report)
    got_findings = {f.hypothesis_id for f in result.findings if f.severity != "below"}
    got_signals = {s.signal_id for s in result.signals}

    def metrics_one_vs_rest(expected: bool, got: bool) -> dict:
        """Per-id binary scoring: did this hypothesis/signal fire when labelled?"""
        return {
            "precision": 1.0 if not got or expected else 0.0,
            "recall": 1.0 if expected and got else 0.0 if expected else 1.0,
            "tp": 1 if expected and got else 0,
            "fp": 1 if got and not expected else 0,
            "fn": 1 if expected and not got else 0,
        }

    # Corpus labels list EXPECTED hits; ids that fired without a label are
    # reported as unlabelled_hits (the corpus may be incompletely labelled —
    # an unlabelled hit is NOT counted as a false positive, but it is never
    # hidden either)
    unlabelled_findings = sorted(got_findings - expected_findings)
    unlabelled_signals = sorted(got_signals - expected_signals)
    per_hypothesis = {
        h: metrics_one_vs_rest(h in expected_findings, h in got_findings)
        for h in sorted(expected_findings)
    }
    per_signal = {
        s: metrics_one_vs_rest(s in expected_signals, s in got_signals)
        for s in sorted(expected_signals)
    }
    signal_ok = not getattr(result, "failures", [])
    extras = {
        "unlabelled_findings": unlabelled_findings,
        "unlabelled_signals": unlabelled_signals,
    }
    return per_hypothesis, per_signal, signal_ok, extras


def _overall(per: dict) -> dict:
    """Micro-averaged precision/recall/F1 over all scored ids."""
    tp = sum(m["tp"] for m in per.values())
    fp = sum(m["fp"] for m in per.values())
    fn = sum(m["fn"] for m in per.values())
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    return {"precision": precision, "recall": recall, "f1": f1}


def run(corpus: Path, truth_dir: Path, kind: str, manifest: Path | None = None) -> dict:
    """Analyze a labelled corpus. Returns the result dict (items, skipped,
    per_hypothesis, per_signal, overall)."""
    _register_fixtures()
    entries: list[dict] = []
    if manifest is not None:
        loaded = yaml.safe_load(manifest.read_text(encoding="utf-8")) or {}
        # manifests use "entries"; some older ones "items"
        for entry in loaded.get("entries") or loaded.get("items") or []:
            entries.append(entry)
    else:
        for item in sorted(corpus.iterdir()):
            if item.is_file() and item.suffix in (".json", ".raw", ".img", ".e01", ".bin", ".mem"):
                entries.append(
                    {
                        "name": item.name,
                        "sha256": None,
                        "ground_truth_file": str(truth_dir / (item.stem + ".yaml")),
                    }
                )
    items: list[dict] = []
    skipped: list[dict] = []
    unlabelled_hits: dict[str, dict] = {}
    per_hypothesis_acc: dict[str, dict] = {}
    per_signal_acc: dict[str, dict] = {}

    def accumulate(acc: dict, per: dict) -> None:
        for key, m in per.items():
            cur = acc.setdefault(key, {"tp": 0, "fp": 0, "fn": 0, "precision": 0.0, "recall": 0.0})
            for field in ("tp", "fp", "fn"):
                cur[field] += m[field]

    independent_count = 0
    for entry in entries:
        name = entry["name"]
        item_path = corpus / name
        if not item_path.is_file():
            skipped.append({"item": name, "reason": "not present locally"})
            continue
        declared = entry.get("sha256")
        if declared:
            digest = hashlib.sha256(item_path.read_bytes()).hexdigest()
            if digest != declared:
                skipped.append({"item": name, "reason": "sha256 mismatch"})
                continue
        truth_path = Path(
            entry.get("ground_truth_file") or (truth_dir / (Path(name).stem + ".yaml"))
        )
        truth = _load_truth(truth_path)
        if truth is None:
            skipped.append({"item": name, "reason": "no ground-truth file"})
            continue
        # the ground-truth guard: on REAL evidence kinds (memory, disk) only
        # independently labelled truth scores — self-derived, regression-only
        # or unlabelled truth never enters calibration numbers. Synthetic
        # corpora (authored scenario fixtures with authored labels) score.
        truth_kind = truth.get("kind")
        if kind != "synthetic":
            if truth_kind != "independent":
                skipped.append(
                    {
                        "item": name,
                        "reason": f"ground truth kind {truth_kind!r} is not 'independent'",
                    }
                )
                continue
            if not truth.get("labelled_by"):
                skipped.append(
                    {
                        "item": name,
                        "reason": "independent truth must name its labeller (labelled_by)",
                    }
                )
                continue
            if not truth.get("source"):
                skipped.append(
                    {"item": name, "reason": "independent truth must name its source (source)"}
                )
                continue
            independent_count += 1
        result, peak_kb, secs = _analyze_item(item_path, kind)
        per_h, per_sig, signal_ok, extras = _score(result, truth)
        accumulate(per_hypothesis_acc, per_h)
        accumulate(per_signal_acc, per_sig)
        unlabelled_hits.setdefault(name, {}).update(extras)
        items.append(
            {
                "item": name,
                "seconds": round(secs, 3),
                "peak_memory_kb": int(peak_kb),
                "signal_ok": signal_ok,
                "findings": len(result.findings),
                "signals": len(result.signals),
            }
        )
    for acc in (per_hypothesis_acc, per_signal_acc):
        for m in acc.values():
            tp, fp, fn = m["tp"], m["fp"], m["fn"]
            m["precision"] = tp / (tp + fp) if (tp + fp) else 0.0
            m["recall"] = tp / (tp + fn) if (tp + fn) else 1.0
    return {
        "items": items,
        "skipped": skipped,
        "unlabelled_hits": unlabelled_hits,
        "independent_items": independent_count,
        "per_hypothesis": per_hypothesis_acc,
        "per_signal": per_signal_acc,
        "overall": {
            **_overall(per_hypothesis_acc),
            "signal_f1": _overall(per_signal_acc)["f1"],
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="DFP evaluation harness")
    parser.add_argument("--corpus", required=True, type=Path)
    parser.add_argument("--truth", required=True, type=Path)
    parser.add_argument("--kind", required=True, help="evidence kind: memory, disk, synthetic")
    parser.add_argument("--manifest", type=Path, default=None)
    parser.add_argument("--json", type=Path, default=None, help="write the result JSON here")
    args = parser.parse_args()
    result = run(args.corpus, args.truth, args.kind, manifest=args.manifest)
    # the >=10 independently labelled REAL images bar (invariant 14) gates
    # CALIBRATION (tools/calibrate_weights.py), not evaluation itself: the
    # report always states how many scored items exist
    if args.json:
        args.json.write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
    print(
        json.dumps(
            {
                "items": len(result["items"]),
                "skipped": len(result["skipped"]),
                "overall": result["overall"],
            },
            default=str,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
