"""Tests for the eval corpus manifest (`run_eval.py --manifest`).

The manifest machinery is exercised with the synthetic fixtures only: no real images are
involved and nothing synthetic leaks into the product.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]

# The eval/ harness is intentionally not part of every distribution (it is
# published separately). Skip these tests when it is absent instead of failing.
pytest_missing_eval = pytest.mark.skipif(
    not (ROOT / "eval").is_dir(),
    reason="eval/ harness not shipped in this distribution",
)
RUN_EVAL = ROOT / "eval" / "run_eval.py"
FIXTURES = ROOT / "tests" / "fixtures"


def _run_manifest(corpus: Path, truth: Path, manifest: Path) -> subprocess.CompletedProcess:
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    env["DFP_PLUGIN_DIRS"] = str(FIXTURES / "plugins")
    return subprocess.run(
        [
            sys.executable,
            str(RUN_EVAL),
            "--manifest",
            str(manifest),
            "--corpus",
            str(corpus),
            "--truth",
            str(truth),
            "--kind",
            "synthetic",
            "--json",
            str(corpus / "result.json"),
        ],
        capture_output=True,
        text=True,
        cwd=ROOT,
        timeout=300,
        env=env,
    )


def _write_manifest(path: Path, entries: list[dict]) -> None:
    path.write_text(yaml.safe_dump({"entries": entries}, sort_keys=False), encoding="utf-8")


@pytest_missing_eval
def test_manifest_eval_runs_on_synthetic_fixtures(tmp_path: Path) -> None:
    corpus = tmp_path / "corpus"
    truth = tmp_path / "truth"
    corpus.mkdir()
    truth.mkdir()

    items = {
        "injected_confirmed.json": {
            "expect_findings": [
                "memory.injection_outbound_c2",
                "memory.quiet_multi_technique_process",
            ],
            "expect_signals": [
                "memory.outbound_connection",
                "memory.rwx_private_region",
                "memory.yara_hit_in_process",
                "memory.automated_exfiltration",
                "memory.masquerade_task_service",
                "memory.memory_region_rwx",
                "memory.meta_multi_stage_process",
                "memory.meta_process_burst",
                "memory.unbacked_memory_region",
                "memory.yara_scan_hit",
            ],
        },
        "clean_system.json": {
            "expect_findings": [],
            "expect_signals": [
                "memory.outbound_connection",
                "memory.meta_process_burst",
                "memory.meta_quiet_accumulation",
                "memory.automated_exfiltration",
                "memory.masquerade_task_service",
            ],
        },
    }
    entries: list[dict] = []
    for name, gt in items.items():
        data = (FIXTURES / "synthetic" / name).read_bytes()
        (corpus / name).write_bytes(data)
        (truth / f"{Path(name).stem}.yaml").write_text(
            yaml.safe_dump(gt, sort_keys=False), encoding="utf-8"
        )
        entries.append(
            {
                "name": name,
                "sha256": hashlib.sha256(data).hexdigest(),
                "license": "test-only",
                "source_url": "https://example.local/not-in-git",
                "ground_truth_file": str(truth / f"{Path(name).stem}.yaml"),
                "kind": "synthetic",
            }
        )
    _write_manifest(corpus / "manifest.yaml", entries)

    r = _run_manifest(corpus, truth, corpus / "manifest.yaml")
    assert r.returncode == 0, r.stdout + r.stderr
    result = json.loads((corpus / "result.json").read_text(encoding="utf-8"))
    assert {row["item"] for row in result["items"]} == {
        "injected_confirmed.json",
        "clean_system.json",
    }
    assert result["skipped"] == []
    for row in result["items"]:
        assert isinstance(row["seconds"], (int, float))
        assert isinstance(row["peak_memory_kb"], int)
        assert "signal_ok" in row
    assert result["per_hypothesis"]["memory.injection_outbound_c2"] == {
        "precision": 1.0,
        "recall": 1.0,
        "tp": 1,
        "fp": 0,
        "fn": 0,
    }
    for sig, tp in (
        ("memory.outbound_connection", 2),
        ("memory.rwx_private_region", 1),
        ("memory.yara_hit_in_process", 1),
    ):
        got = result["per_signal"][sig]
        assert got["precision"] == 1.0 and got["recall"] == 1.0 and got["tp"] == tp, result[
            "per_signal"
        ]
    assert result["overall"]["f1"] == 1.0


@pytest_missing_eval
def test_manifest_skips_missing_and_hash_mismatched_items(tmp_path: Path) -> None:
    corpus = tmp_path / "corpus"
    truth = tmp_path / "truth"
    corpus.mkdir()
    truth.mkdir()
    data = (FIXTURES / "synthetic" / "injected_confirmed.json").read_bytes()
    (corpus / "injected_confirmed.json").write_bytes(data)
    (corpus / "clean_system.json").write_bytes(b"wrong contents")
    (truth / "injected_confirmed.yaml").write_text(
        yaml.safe_dump(
            {
                "expect_findings": [
                    "memory.injection_outbound_c2",
                    "memory.quiet_multi_technique_process",
                ],
                "expect_signals": [
                    "memory.outbound_connection",
                    "memory.rwx_private_region",
                    "memory.yara_hit_in_process",
                    "memory.automated_exfiltration",
                    "memory.masquerade_task_service",
                    "memory.memory_region_rwx",
                    "memory.meta_multi_stage_process",
                    "memory.meta_process_burst",
                    "memory.unbacked_memory_region",
                    "memory.yara_scan_hit",
                ],
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )

    def entry(name: str, sha: str) -> dict:
        return {
            "name": name,
            "sha256": sha,
            "license": "test-only",
            "source_url": "https://example.local/not-in-git",
            "kind": "synthetic",
        }

    _write_manifest(
        corpus / "manifest.yaml",
        [
            entry("injected_confirmed.json", hashlib.sha256(data).hexdigest()),
            entry("clean_system.json", "0" * 64),
            entry("ghost.raw", "0" * 64),
        ],
    )
    r = _run_manifest(corpus, truth, corpus / "manifest.yaml")
    assert r.returncode == 0, r.stdout + r.stderr
    result = json.loads((corpus / "result.json").read_text(encoding="utf-8"))
    assert [row["item"] for row in result["items"]] == ["injected_confirmed.json"]
    assert [s["reason"] for s in result["skipped"]] == ["sha256 mismatch", "not present locally"]
