import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.skipif(not (ROOT / ".git").exists() or not shutil.which("git"), reason="needs git")
def test_plugin_test_cases_are_never_git_ignored():
    """A too-broad .gitignore once hid every plugin case file from the repo (found only by a clean
    clone). The suite must not pass on a working tree that a fresh clone cannot reproduce."""
    cases = [p for p in (ROOT / "src").rglob("cases/*.yaml")]
    assert cases, "expected plugin case files"
    for p in cases:
        r = subprocess.run(["git", "check-ignore", "-q", str(p)], cwd=ROOT)
        assert r.returncode == 1, f"git ignores {p.relative_to(ROOT)}"
