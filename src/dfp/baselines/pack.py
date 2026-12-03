"""The Windows baseline pack: benign behavior definitions for Windows."""

from __future__ import annotations

from pathlib import Path

from dfp.core.plugins.registry import Pack


def pack() -> Pack:
    base = Path(__file__).parent / "windows_baseline"
    return Pack("baseline.windows", (base,))
