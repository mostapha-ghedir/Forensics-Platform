import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
BASH = shutil.which("bash")
BAT = ROOT / "run.bat"


@pytest.mark.skipif(not BASH, reason="needs bash")
def test_run_sh_has_valid_syntax_and_help():
    """Optional: only meaningful if a legacy run.sh still exists."""
    run_sh = ROOT / "run.sh"
    if not run_sh.exists():
        pytest.skip("run.sh removed; run.bat is the launcher")
    try:
        result = subprocess.run([BASH, "-n", str(run_sh)], capture_output=True, timeout=10)
        # WSL bash outputs UTF-16LE error to stdout; check both streams
        combined = result.stdout + result.stderr
        if result.returncode != 0 and (b"WSL" in combined or b"W\x00S\x00L\x00" in combined):
            pytest.skip("WSL bash not functional")
        assert result.returncode == 0, combined.decode("utf-8", errors="ignore")
    except (subprocess.TimeoutExpired, OSError):
        pytest.skip("bash not executable")


def test_run_bat_declares_help_and_no_browser():
    """run.bat is the Windows launcher: it must expose --help and --no-browser."""
    text = BAT.read_text(encoding="utf-8", errors="ignore")
    assert BAT.exists(), "run.bat must ship as the launcher"
    assert "--no-browser" in text
    assert "--help" in text


def test_product_ships_no_synthetic_or_demo_data():
    """Synthetic scenarios and the synthetic extractors are TEST FIXTURES. Nothing the product
    ships (package, UI, eval harness, launcher) may contain or offer them."""
    needles = ("dfp-synthetic-memory", "synthetic_triage", "synthetic_scan", "demo case")
    for folder in ("src", "eval"):
        for p in (ROOT / folder).rglob("*"):
            if p.is_file() and p.suffix in {".py", ".json", ".yaml", ".js", ".html", ".md", ".css"}:
                text = p.read_text(encoding="utf-8", errors="ignore")
                for n in needles:
                    assert n not in text, f"{p.relative_to(ROOT)} mentions fixture-only '{n}'"
    assert "synthetic" not in BAT.read_text(encoding="utf-8", errors="ignore").lower()
    assert not list((ROOT / "src").rglob("*scenario*"))
