"""Verification must be triggered by evidence, not by the total score (a weight change must never
silently disable the deeper look)."""

from dfp.core.analysis_data import empty_tables
from dfp.core.graph import build_graph_tables
from dfp.core.plugins import PluginManifest
from dfp.core.reasoner import Hypothesis, HypothesisSpec, evaluate
from dfp.core.signals import SignalHit

GRAPH = build_graph_tables(empty_tables())


def _hyp(prior: float, **extra) -> Hypothesis:
    manifest = PluginManifest.model_validate(
        {
            "id": "test.h",
            "kind": "hypothesis",
            "version": "0.1.0",
            "hypothesis": {"description": "test hypothesis", "status": "draft"},
            "tests": {"positive": ["a"], "negative": ["b"]},
        }
    )
    spec = HypothesisSpec.model_validate(
        {
            "title": "t",
            "prior": prior,
            "synergy": 1.0,
            "roles": {"a": {"signal": "s.a"}, "b": {"signal": "s.b", "required": False}},
            "relations": [{"kind": "same_entity", "roles": ["a", "b"]}],
            "verify": [{"artifact": "scan_hit"}],
            **extra,
        }
    )
    return Hypothesis(manifest, spec)


def _hit(signal_id: str, weight: float = 0.1) -> SignalHit:
    return SignalHit(signal_id, "0.1.0", "proc:1", "x", "", weight, f"g_{signal_id}")


def test_verification_requested_even_when_total_score_is_very_low():
    findings, requests = evaluate([_hyp(prior=-50.0)], [_hit("s.a")], GRAPH, include_below=True)
    assert findings[0].severity == "below"  # nowhere near reportable...
    assert [r.artifact for r in requests] == ["scan_hit"]  # ...but still worth a deeper look


def test_no_verification_without_the_required_evidence():
    findings, requests = evaluate([_hyp(prior=0.0)], [_hit("s.b")], GRAPH, include_below=True)
    assert findings == [] and requests == []


def test_no_verification_when_nothing_is_left_to_observe():
    _, requests = evaluate([_hyp(prior=0.0)], [_hit("s.a"), _hit("s.b")], GRAPH)
    assert requests == []


def test_optional_floor_still_works_when_explicitly_set():
    _, requests = evaluate([_hyp(prior=-50.0, verify_threshold=0.0)], [_hit("s.a")], GRAPH)
    assert requests == []
