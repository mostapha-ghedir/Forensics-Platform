"""The fusion pack: tells core where its plugin manifests live."""

from __future__ import annotations

from pathlib import Path

from dfp.core.plugins.registry import Pack


def pack() -> Pack:
    base = Path(__file__).parent
    return Pack("fusion", (base / "signals", base / "hypotheses"))
