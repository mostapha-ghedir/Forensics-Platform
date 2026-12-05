import os
import subprocess
import sys
from pathlib import Path

import pytest

from dfp.cli.main import main
from dfp.core.case import Case
from dfp.core.pipeline import analyze
from dfp.core.plugins import PluginRegistry, discover_packs
from dfp.reports import render_report
from tests.helpers.scenarios import BASE_PROCS, write_scenario

ROOT = Path(__file__).resolve().parents[2]

# The eval/ harness is intentionally not part of every distribution (it is
# published separately). Skip these tests when it is absent instead of failing.
pytest_missing_eval = pytest.mark.skipif(
    not (ROOT / "eval").is_dir(),
    reason="eval/ harness not shipped in this distribution",
)


@pytest_missing_eval
def test_synthetic_eval_corpus_is_perfect():
    fixtures = ROOT / "tests" / "fixtures"
    r = subprocess.run(
        [
            sys.executable,
            str(ROOT / "eval" / "run_eval.py"),
            "--corpus",
            str(fixtures / "synthetic"),
            "--truth",
            str(fixtures / "ground_truth"),
            "--kind",
            "synthetic",
        ],
        capture_output=True,
        text=True,
        cwd=ROOT,
        timeout=300,
        env={**os.environ, "PYTHONPATH": str(ROOT)},  # fixture entrypoints import tests.*
    )
    assert r.returncode == 0, r.stdout + r.stderr


@pytest_missing_eval
def test_report_escapes_attacker_controlled_text(tmp_path, case_root):
    evil = {
        "pid": 1234,
        "ppid": 900,
        "name": "<script>alert(1)</script>.exe",
        "create_time": "2026-01-01T00:02:00Z",
        "eprocess_addr": 99,
    }
    procs = BASE_PROCS + [
        {
            "pid": 900,
            "ppid": 4,
            "name": "explorer.exe",
            "create_time": "2026-01-01T00:01:00Z",
            "eprocess_addr": 5,
        },
        {**evil, "name": "svchost.exe"},
    ]
    procs[-1]["name"] = "svchost.exe"
    procs.append(
        {
            "pid": 77,
            "ppid": 4,
            "name": "<img src=x onerror=alert(1)>",
            "create_time": "2026-01-01T00:03:00Z",
            "eprocess_addr": 7,
        }
    )
    case = Case.init(case_root, "xss <b>case</b>")
    rec = case.register_evidence(
        write_scenario(tmp_path / "e.json", processes=procs), "synthetic", background=False
    )
    analyze(
        case, rec.fingerprint, PluginRegistry.from_packs(discover_packs()), extractor_timeout=60
    )
    for lang in ("en", "ar"):
        html = render_report(case, rec.fingerprint, lang=lang)
        assert "<script>" not in html and "<img src=x" not in html and "<b>case</b>" not in html
        assert "&lt;script&gt;" in html or "&lt;img" in html
    assert "dir='rtl'" in render_report(case, rec.fingerprint, lang="ar")


@pytest_missing_eval
def test_cli_analyze_findings_report(tmp_path, capsys):
    case = str(tmp_path / "c")
    ev = write_scenario(
        tmp_path / "e.json",
        processes=BASE_PROCS
        + [
            {
                "pid": 900,
                "ppid": 4,
                "name": "explorer.exe",
                "create_time": "2026-01-01T00:01:00Z",
                "eprocess_addr": 5,
            },
            {
                "pid": 1234,
                "ppid": 900,
                "name": "svchost.exe",
                "create_time": "2026-01-01T00:02:00Z",
                "eprocess_addr": 6,
            },
        ],
        connections=[
            {
                "owner_pid": 1234,
                "protocol": "TCPv4",
                "remote_addr": "203.0.113.9",
                "remote_port": 8443,
                "state": "ESTABLISHED",
            }
        ],
    )
    assert main(["case", "init", case, "--name", "demo"]) == 0
    Case.open(case).register_evidence(ev, "synthetic", background=False)
    assert main(["plugins", "list"]) == 0
    capsys.readouterr()
    assert main(["analyze", case, "fp:"]) in (0, 2)  # prefix needs >= 8 chars -> clean error
    out = Path(case)
    ident = Case.open(out).list_evidence()[0].cache_key
    assert main(["analyze", case, ident]) == 0
    assert main(["findings", case, ident]) == 0
    assert main(["report", case, ident, "--lang", "ar"]) == 0
    assert (out / "reports" / "report-ar.html").exists()
    text = capsys.readouterr().out
    assert "masqueraded" in text.lower() or "masquerading" in text.lower()
