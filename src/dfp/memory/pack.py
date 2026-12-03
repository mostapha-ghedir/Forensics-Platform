"""The memory/live-response pack: tells core where its plugin manifests live."""

from __future__ import annotations

from pathlib import Path

from dfp.core.plugins.registry import Pack


def pack() -> Pack:
    base = Path(__file__).parent
    return Pack("memory", (base / "extractors", base / "signals", base / "hypotheses"))
