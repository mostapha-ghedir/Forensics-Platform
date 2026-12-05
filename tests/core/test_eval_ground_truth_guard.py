"""Ground truth must not come from the tool itself (review finding, 2026-11-10)."""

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


def _setup(tmp_path: Path, truth: dict):
    corpus, truth_dir = tmp_path / "corpus", tmp_path / "truth"
    corpus.mkdir()
    truth_dir.mkdir()
    (corpus / "img.raw").write_bytes(b"not a real image")
    (truth_dir / "img.yaml").write_text(yaml.safe_dump(truth), encoding="utf-8")
    manifest = corpus / "manifest.yaml"
    manifest.write_text(
        yaml.safe_dump(
            {
                "items": [
                    {
                        "name": "img.raw",
                        "kind": "memory",
                        "ground_truth_file": str(truth_dir / "img.yaml"),
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    return corpus, truth_dir, manifest


def _run(corpus, truth_dir, manifest):
    sys.path.insert(0, str(ROOT / "eval"))
    try:
        import run_eval

        return run_eval.run(corpus, truth_dir, "memory", manifest=manifest)
    finally:
        sys.path.remove(str(ROOT / "eval"))


@pytest_missing_eval
def test_self_derived_or_unlabeled_truth_is_skipped_not_scored(tmp_path):
    for kind in ("unlabeled", "regression_only", None):
        truth = {"expect_findings": ["memory.hidden_process_candidate"]}
        if kind:
            truth["kind"] = kind
        sub = tmp_path / str(kind)
        sub.mkdir()
        r = _run(*_setup(sub, truth))
        assert r["items"] == []
        assert "not 'independent'" in r["skipped"][0]["reason"]


@pytest_missing_eval
def test_independent_truth_must_name_its_labeller_and_source(tmp_path):
    r = _run(*_setup(tmp_path, {"kind": "independent", "expect_findings": []}))
    assert r["items"] == [] and "labelled_by" in r["skipped"][0]["reason"]


@pytest_missing_eval
def test_calibration_refuses_with_too_few_independent_images(tmp_path):
    corpus, truth_dir, manifest = _setup(
        tmp_path, {"kind": "independent", "labelled_by": "a", "source": "b", "expect_findings": []}
    )
    r = subprocess.run(
        [
            sys.executable,
            str(ROOT / "tools" / "calibrate_weights.py"),
            "--corpus",
            str(corpus),
            "--truth",
            str(truth_dir),
            "--manifest",
            str(manifest),
        ],
        capture_output=True,
        text=True,
        cwd=ROOT,
    )
    assert r.returncode == 2 and "REFUSED" in r.stderr
