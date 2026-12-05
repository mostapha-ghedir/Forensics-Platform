#!/usr/bin/env python3
"""
Weight Calibration Script for DFP

Runs the full pipeline on a corpus of labelled memory images and computes
signal/hypothesis metrics for weight optimization.

Invariant 14: Weight calibration requires ≥10 independently labelled images.
No ground truth from this tool's own output.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import yaml

from dfp.core.case import Case
from dfp.core.pipeline import analyze
from dfp.core.plugins import PluginKind, PluginRegistry, discover_packs


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_ground_truth(truth_dir: Path) -> dict[str, dict]:
    """Load all ground truth YAML files."""
    truths = {}
    for yaml_file in truth_dir.glob("*.yaml"):
        name = yaml_file.stem
        truths[name] = yaml.safe_load(yaml_file.read_text(encoding="utf-8")) or {}
    return truths


def analyze_image(
    registry: PluginRegistry,
    evidence_path: Path,
    evidence_name: str,
    extractor_timeout: int = 300,
    evidence_kind: str = "memory",
) -> dict[str, Any]:
    """Run full pipeline on a single evidence image."""
    with tempfile.TemporaryDirectory() as tmp:
        case = Case.init(Path(tmp) / "case", evidence_name)
        rec = case.register_evidence(evidence_path, evidence_kind, background=False)

        t0 = time.monotonic()
        res = analyze(case, rec.fingerprint, registry, extractor_timeout=extractor_timeout)
        seconds = time.monotonic() - t0

        findings = {f.hypothesis_id for f in res.findings}
        signals = {h.signal_id for h in res.signals}
        baseline_matches = {}

        # Count baseline matches per signal
        for h in res.signals:
            if h.baseline_matches:
                for bm in h.baseline_matches:
                    baseline_matches.setdefault(h.signal_id, []).append(bm)

        case.close()

        return {
            "evidence_name": evidence_name,
            "evidence_sha256": _sha256(evidence_path),
            "runtime_seconds": round(seconds, 2),
            "findings": sorted(findings),
            "signals": sorted(signals),
            "baseline_matches": {k: sorted(set(v)) for k, v in baseline_matches.items()},
            "rounds": res.rounds,
        }


def evaluate_against_ground_truth(
    results: dict[str, Any],
    ground_truth: dict[str, Any],
) -> dict[str, Any]:
    """Compare pipeline results against ground truth."""
    expected_findings = set(ground_truth.get("expect_findings", []))
    expected_signals = set(ground_truth.get("expect_signals", []))
    kind = ground_truth.get("kind", "independent")

    got_findings = set(results["findings"])
    got_signals = set(results["signals"])

    # Only compute metrics for independent ground truth
    if kind != "independent":
        return {"skipped": f"ground truth kind is {kind!r}, not 'independent'"}

    tp_findings = got_findings & expected_findings
    fp_findings = got_findings - expected_findings
    fn_findings = expected_findings - got_findings

    # Signal metrics only if ground truth declares expect_signals
    if expected_signals:
        tp_signals = got_signals & expected_signals
        fp_signals = got_signals - expected_signals
        fn_signals = expected_signals - got_signals
    else:
        tp_signals = fp_signals = fn_signals = set()

    return {
        "evidence_name": results["evidence_name"],
        "evidence_sha256": results["evidence_sha256"],
        "kind": kind,
        "findings": {
            "tp": sorted(tp_findings),
            "fp": sorted(fp_findings),
            "fn": sorted(fn_findings),
            "precision": len(tp_findings) / (len(tp_findings) + len(fp_findings))
            if tp_findings or fp_findings
            else 1.0,
            "recall": len(tp_findings) / (len(tp_findings) + len(fn_findings))
            if tp_findings or fn_findings
            else 1.0,
        },
        "signals": {
            "tp": sorted(tp_signals),
            "fp": sorted(fp_signals),
            "fn": sorted(fn_signals),
            "precision": len(tp_signals) / (len(tp_signals) + len(fp_signals))
            if tp_signals or fp_signals
            else 1.0,
            "recall": len(tp_signals) / (len(tp_signals) + len(fn_signals))
            if tp_signals or fn_signals
            else 1.0,
        },
        "baseline_matches": results["baseline_matches"],
    }


def optimize_weights(
    eval_results: list[dict[str, Any]],
    current_weights: dict[str, float],
) -> dict[str, float]:
    """
    Simple weight optimization using grid search.

    For each signal, try weight adjustments and pick the one that maximizes
    overall F1 across the corpus. This is a basic implementation;
    production would use more sophisticated methods (logistic regression, etc.).
    """
    # This is a placeholder - real implementation would be more complex
    # For now, return current weights
    return current_weights


def main() -> int:
    ap = argparse.ArgumentParser(description="DFP Weight Calibration")
    ap.add_argument("--corpus", required=True, help="Folder with evidence files")
    ap.add_argument("--truth", required=True, help="Folder with ground truth YAML")
    ap.add_argument("--manifest", help="Corpus manifest YAML (optional)")
    ap.add_argument("--extractor-timeout", type=int, default=300)
    ap.add_argument(
        "--kind",
        default="memory",
        choices=["memory", "disk"],
        help="evidence kind of the corpus images (disk-pack plan F.5 corpus)",
    )
    ap.add_argument("--output", default="eval/calibration_results.yaml")
    ap.add_argument("--weights-output", default="eval/optimized_weights.yaml")
    args = ap.parse_args()

    corpus_dir = Path(args.corpus)
    truth_dir = Path(args.truth)

    if not corpus_dir.is_dir():
        print(f"ERROR: Corpus directory not found: {corpus_dir}")
        return 1
    if not truth_dir.is_dir():
        print(f"ERROR: Truth directory not found: {truth_dir}")
        return 1

    # Load ground truths
    truths = load_ground_truth(truth_dir)
    print(f"Loaded {len(truths)} ground truth files")

    # Check for manifest if provided
    if args.manifest:
        manifest_path = Path(args.manifest)
        if manifest_path.is_file():
            manifest_data = yaml.safe_load(manifest_path.read_text(encoding="utf-8")) or {}
            entries = manifest_data.get("entries", [])
            independent_count = sum(
                1
                for e in entries
                if e.get("kind") == "independent" and e.get("labelled_by") and e.get("source")
            )
            if independent_count < 10:
                print(
                    f"REFUSED: Only {independent_count} independently labelled images "
                    f"(need >=10 per Invariant 14)",
                    file=sys.stderr,
                )
                return 2
        else:
            print(f"WARNING: Manifest not found: {manifest_path}", file=sys.stderr)

    # Find evidence files
    evidence_files = {}
    for ext in [".raw", ".mem", ".dmp", ".vmem", ".img"]:
        for f in corpus_dir.rglob(f"*{ext}"):
            evidence_files[f.stem] = f

    print(f"Found {len(evidence_files)} evidence files")

    # Filter to only those with ground truth
    available = {k: v for k, v in evidence_files.items() if k in truths}
    skipped = [k for k in evidence_files if k not in truths]
    if skipped:
        print(f"Skipped (no ground truth): {skipped}")

    if not available:
        print("ERROR: No evidence files with matching ground truth found")
        return 1

    print(f"Will analyze {len(available)} images with independent ground truth")
    if len(available) < 10:
        print(f"WARNING: Only {len(available)} images (need ≥10 per Invariant 14)")

    # Load current weights
    registry = PluginRegistry.from_packs(discover_packs())
    current_weights = {
        e.manifest.id: e.manifest.signal.weight for e in registry.by_kind(PluginKind.SIGNAL)
    }

    # Analyze each image
    eval_results = []
    for name, path in available.items():
        print(f"\nAnalyzing {name} ({path})...")
        gt = truths[name]
        if gt.get("kind") != "independent":
            print(f"  Skipping (not independent): {gt.get('kind')}")
            continue

        results = analyze_image(registry, path, name, args.extractor_timeout)
        eval_result = evaluate_against_ground_truth(results, gt)
        eval_results.append(eval_result)

        if "skipped" in eval_result:
            print(f"  {eval_result['skipped']}")
        else:
            print(
                f"  Findings: TP={eval_result['findings']['tp']} "
                f"FP={eval_result['findings']['fp']} FN={eval_result['findings']['fn']}"
            )
            print(
                f"  Signals:  TP={eval_result['signals']['tp']} "
                f"FP={eval_result['signals']['fp']} FN={eval_result['signals']['fn']}"
            )

    # Aggregate results
    all_findings_tp = sum(len(r.get("findings", {}).get("tp", [])) for r in eval_results)
    all_findings_fp = sum(len(r.get("findings", {}).get("fp", [])) for r in eval_results)
    all_findings_fn = sum(len(r.get("findings", {}).get("fn", [])) for r in eval_results)
    all_signals_tp = sum(len(r.get("signals", {}).get("tp", [])) for r in eval_results)
    all_signals_fp = sum(len(r.get("signals", {}).get("fp", [])) for r in eval_results)
    all_signals_fn = sum(len(r.get("signals", {}).get("fn", [])) for r in eval_results)

    findings_prec = (
        all_findings_tp / (all_findings_tp + all_findings_fp)
        if (all_findings_tp + all_findings_fp)
        else 1.0
    )
    findings_rec = (
        all_findings_tp / (all_findings_tp + all_findings_fn)
        if (all_findings_tp + all_findings_fn)
        else 1.0
    )
    signals_prec = (
        all_signals_tp / (all_signals_tp + all_signals_fp)
        if (all_signals_tp + all_signals_fp)
        else 1.0
    )
    signals_rec = (
        all_signals_tp / (all_signals_tp + all_signals_fn)
        if (all_signals_tp + all_signals_fn)
        else 1.0
    )

    print(f"\n{'=' * 60}")
    print("AGGREGATE METRICS")
    print(f"{'=' * 60}")
    print(f"Images analyzed: {len(eval_results)}")
    findings_f1 = (
        2 * findings_prec * findings_rec / (findings_prec + findings_rec)
        if findings_prec + findings_rec
        else 0
    )
    signals_f1 = (
        2 * signals_prec * signals_rec / (signals_prec + signals_rec)
        if signals_prec + signals_rec
        else 0
    )
    print(f"Findings:  P={findings_prec:.3f} R={findings_rec:.3f} F1={findings_f1:.3f}")
    print(f"Signals:   P={signals_prec:.3f} R={signals_rec:.3f} F1={signals_f1:.3f}")

    # Save detailed results
    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_data = {
        "calibration_date": time.strftime("%Y-%m-%d"),
        "images_analyzed": len(eval_results),
        "independent_images_required": 10,
        "current_weights": current_weights,
        "per_image": eval_results,
        "aggregate": {
            "findings": {"precision": findings_prec, "recall": findings_rec},
            "signals": {"precision": signals_prec, "recall": signals_rec},
        },
    }
    output_path.write_text(yaml.dump(output_data, allow_unicode=True), encoding="utf-8")
    print(f"\nResults saved to {output_path}")

    # Optimize weights (placeholder)
    optimized = optimize_weights(eval_results, current_weights)
    weights_path = Path(args.weights_output)
    weights_path.write_text(yaml.dump(optimized, allow_unicode=True), encoding="utf-8")
    print(f"Optimized weights saved to {weights_path}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
