import os
from pathlib import Path

import pytest


@pytest.fixture
def evidence_file(tmp_path: Path) -> Path:
    """A deterministic ~5 MiB stand-in for a memory image (no real evidence in tests)."""
    p = tmp_path / "evidence" / "sample.raw"
    p.parent.mkdir()
    block = bytes(range(256)) * 4096  # 1 MiB
    with p.open("wb") as fh:
        for i in range(5):
            fh.write(bytes((b + i) % 256 for b in block[:1024]) + block[1024:])
    return p


@pytest.fixture
def case_root(tmp_path: Path) -> Path:
    return tmp_path / "case1"


FIXTURE_PLUGINS = Path(__file__).parent / "fixtures" / "plugins"


def pytest_configure(config):  # keep tests hermetic
    os.environ.setdefault("PYTHONHASHSEED", "0")
    # Synthetic extractors are test fixtures, not product code: expose them to discover_packs().
    os.environ["DFP_PLUGIN_DIRS"] = str(FIXTURE_PLUGINS)
