"""The Windows disk baseline pack: benign disk-side behaviors."""

from __future__ import annotations

from pathlib import Path

from dfp.core.plugins.registry import Pack


def pack() -> Pack:
    base = Path(__file__).parent / "windows_disk_baseline"
    return Pack("baseline.windows_disk", (base,))
