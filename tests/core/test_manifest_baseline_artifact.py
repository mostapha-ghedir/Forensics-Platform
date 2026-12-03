"""Tests for ADR-0028: baseline_artifact and confidence on SignalSpec.

The hard-coded `_map_signal_to_artifact` dict in `core/signals/engine.py` was a single point of
failure: every signal not in the dict was silently skipped by baseline enrichment, and adding a
new signal required editing core (which must not know which pack owns which signal id). The
artifact type now lives on the signal manifest.

The confidence field is the first step toward a statistical scorer (ADR-0029): it lets the reasoner
discount noisy signals instead of treating every weight as equally reliable.
"""

from pathlib import Path

import pytest

from dfp.core.plugins import load_manifest
from dfp.core.plugins.registry import PluginEntry
from dfp.core.signals import SignalHit, run_signal


def _write(tmp_path: Path, text: str) -> Path:
    p = tmp_path / "manifest.yaml"
    p.write_text(text)
    return p


def _good(extra: str = "") -> str:
    return (
        "id: memory.test_signal\n"
        "kind: signal\n"
        "version: 0.1.0\n"
        "requires:\n"
        "  artifacts: [process, memory_region]\n"
        "signal:\n"
        "  weight: 1.5\n"
        "  group: test_group\n"
        f"{extra}"
        "  description: test signal for ADR-0028\n"
        "attack:\n"
        "  - technique: T1055\n"
        '    attack_version: "20.0"\n'
        "tests:\n"
        "  positive: [cases/positive.yaml]\n"
        "  negative: [cases/negative.yaml]\n"
    )


def test_signal_manifest_accepts_baseline_artifact_and_confidence(tmp_path):
    body = "  baseline_artifact: memory_region\n  confidence: 0.8\n"
    m = load_manifest(_write(tmp_path, _good(body)))
    assert m.signal is not None
    assert m.signal.baseline_artifact == "memory_region"
    assert m.signal.confidence == 0.8


def test_signal_manifest_defaults_confidence_to_half(tmp_path):
    m = load_manifest(_write(tmp_path, _good()))
    assert m.signal is not None
    assert m.signal.confidence == 0.5  # no information
    assert m.signal.baseline_artifact is None


def test_signal_manifest_without_baseline_artifact(tmp_path):
    """A signal that does not need baseline enrichment simply omits the field."""
    m = load_manifest(_write(tmp_path, _good("  confidence: 0.9\n")))
    assert m.signal is not None
    assert m.signal.baseline_artifact is None
    assert m.signal.confidence == 0.9


def test_confidence_must_be_between_0_and_1(tmp_path):
    from dfp.core.plugins.manifest import ManifestError

    for bad in ("confidence: -0.1", "confidence: 1.5"):
        with pytest.raises(ManifestError):
            load_manifest(_write(tmp_path, _good(f"  {bad}\n")))


def test_signal_hit_carries_confidence(tmp_path):
    body = "  baseline_artifact: memory_region\n  confidence: 0.8\n"
    m = load_manifest(_write(tmp_path, _good(body)))
    h = SignalHit(
        signal_id=m.id,
        signal_version=m.version,
        entity_id="proc:abc",
        summary="test",
        detail="",
        weight=m.signal.weight,
        group=m.signal.group,
        confidence=m.signal.confidence,
    )
    assert h.confidence == 0.8


def test_run_signal_propagates_confidence(tmp_path):
    """run_signal() must read confidence from the manifest and put it on every SignalHit."""
    import pyarrow as pa

    from dfp.core.graph import GraphTables
    from dfp.core.signals.engine import locked_connection

    body = "  baseline_artifact: memory_region\n  confidence: 0.8\n"
    m = load_manifest(_write(tmp_path, _good(body)))
    (tmp_path / "signal.sql").write_text(
        "SELECT 'proc:abc' AS entity_id, 'test' AS summary, '' AS detail"
    )
    entry = PluginEntry(m, tmp_path)
    tables = {
        "process": pa.table({"entity_id": ["proc:abc"]}),
        "memory_region": pa.table({"entity_id": ["r1"], "owner_entity_id": ["proc:abc"]}),
    }
    graph = GraphTables(
        nodes=pa.table({"entity_id": ["proc:abc"], "label": ["abc"]}),
        edges=pa.table({"src": [], "dst": [], "kind": []}),
    )
    con = locked_connection(tables, graph)
    try:
        hits = run_signal(con, entry)
    finally:
        con.close()
    assert len(hits) == 1
    assert hits[0].confidence == 0.8
    assert hits[0].baseline_matches == ()  # no active baseline rules yet


def test_hardcoded_dict_is_gone():
    """The old `_map_signal_to_artifact` function must no longer exist in engine.py."""
    import dfp.core.signals.engine as eng

    assert not hasattr(eng, "_map_signal_to_artifact"), (
        "the hard-coded signal->artifact dict was removed (ADR-0028); "
        "every signal now declares its own baseline_artifact"
    )
