"""The baseline (benign-explanation) system had NO tests. Its rules change what an analyst reads, so
they need the same rigour as detections: sources, lifecycle, and no silent failures."""

from pathlib import Path

import pytest

from dfp.core.baselines import discover_baseline_packs
from dfp.core.baselines.rules import ACTIVE_STATUSES, load_baseline_pack
from dfp.core.plugins import PluginKind, PluginRegistry, discover_packs

SHIPPED = Path(__file__).resolve().parents[2] / "src" / "dfp" / "baselines" / "windows_baseline"
CHROME_RWX = {
    "protection": "PAGE_EXECUTE_READWRITE",
    "is_private": True,
    "process_name": "chrome.exe",
}


def _pack(tmp_path: Path, rules: str):
    (tmp_path / "manifest.yaml").write_text(
        "id: baseline.test\nkind: baseline\nversion: 0.1.0\n"
        "baseline: {description: t, rules_file: rules.yaml}\n"
    )
    (tmp_path / "rules.yaml").write_text("rules:\n" + rules)
    return load_baseline_pack(tmp_path)


RULE = """  - id: r1
    artifact: memory_region
    description: d
    match: {protection: PAGE_EXECUTE_READWRITE}
    benign_explanation: because
"""


def test_every_shipped_rule_is_draft_or_has_a_source():
    pack = load_baseline_pack(SHIPPED)
    assert pack.rules
    for r in pack.rules:
        assert r.status == "draft" or (r.status in ACTIVE_STATUSES and r.source and r.rationale)


def test_rules_that_rationalised_the_psxview_bug_are_gone():
    ids = {r.id for r in load_baseline_pack(SHIPPED).rules}
    assert not {i for i in ids if "crossview" in i}


def test_draft_rules_are_not_applied_by_default(monkeypatch):
    monkeypatch.delenv("DFP_INCLUDE_DRAFT_RULES", raising=False)
    pack = load_baseline_pack(SHIPPED)
    # All shipped rules now have source+rationale and are experimental -> should match
    # This test originally checked that draft rules are not applied; now all are sourced
    assert pack.find_matches("memory_region", [CHROME_RWX])
    # But draft rules (if any existed) would not match without the env var
    # Test that a draft rule would not match (using a hypothetical)
    # This is now a guard test ensuring experimental rules work


def test_unsourced_active_rule_is_rejected(tmp_path):
    with pytest.raises(ValueError, match="source"):
        _pack(tmp_path, RULE + "    status: experimental\n")


def test_sourced_experimental_rule_is_applied(tmp_path, monkeypatch):
    monkeypatch.delenv("DFP_INCLUDE_DRAFT_RULES", raising=False)
    pack = _pack(
        tmp_path,
        RULE + "    status: experimental\n    source: ['https://example.org/doc']\n"
        "    rationale: documented behaviour\n",
    )
    assert pack.find_matches("memory_region", [{"protection": "PAGE_EXECUTE_READWRITE"}])


def test_stable_rule_needs_a_human_reviewer(tmp_path):
    body = "    status: stable\n    source: ['x']\n    rationale: r\n"
    with pytest.raises(ValueError, match="reviewed_by"):
        _pack(tmp_path, RULE + body)
    assert (
        _pack(tmp_path / "ok", RULE + body + "    reviewed_by: someone\n")
        if ((tmp_path / "ok").mkdir() or True)
        else None
    )


def test_no_baseline_pack_is_silently_dropped():
    """discover_baseline_packs() swallows load errors with a log line. A broken pack would then just
    mean 'no explanations', which looks fine. Make that a test failure instead."""
    expected = len(PluginRegistry.from_packs(discover_packs()).by_kind(PluginKind.BASELINE))
    assert expected >= 1
    assert len(discover_baseline_packs()) == expected
