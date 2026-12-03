"""Class-level guards for hypotheses (found by reviewing a real-image run, 2026-11-10)."""

import pytest
from pydantic import ValidationError

from dfp.core.analysis_data import empty_tables
from dfp.core.graph import build_graph_tables
from dfp.core.plugins import PluginKind, PluginManifest, PluginRegistry, discover_packs
from dfp.core.reasoner import (
    Hypothesis,
    HypothesisSpec,
    audit_hypothesis,
    evaluate,
    load_hypothesis,
)
from dfp.core.signals import SignalHit

REG = PluginRegistry.from_packs(discover_packs())
WEIGHTS = {e.manifest.id: e.manifest.signal.weight for e in REG.by_kind(PluginKind.SIGNAL)}
HYPS = [load_hypothesis(e) for e in REG.by_kind(PluginKind.HYPOTHESIS)]
GRAPH = build_graph_tables(empty_tables())


@pytest.mark.parametrize("h", HYPS, ids=lambda h: h.manifest.id)
def test_every_shipped_hypothesis_passes_the_quality_audit(h):
    assert audit_hypothesis(h, WEIGHTS) == []


def _spec(**kw):
    base = {"title": "t", "prior": -1.0, "synergy": 1.0}
    return HypothesisSpec.model_validate({**base, **kw})


def _hyp(spec):
    m = PluginManifest.model_validate(
        {
            "id": "t.h",
            "kind": "hypothesis",
            "version": "0.1.0",
            "hypothesis": {"description": "test hypothesis", "status": "draft"},
            "tests": {"positive": ["a"], "negative": ["b"]},
        }
    )
    return Hypothesis(m, spec)


def _hit(sig, entity, w=1.0):
    return SignalHit(sig, "0.1.0", entity, "x", "", w, f"g_{sig}")


def test_a_role_with_no_relation_is_rejected():
    with pytest.raises(ValidationError, match="not tied"):
        _spec(roles={"a": {"signal": "s.a"}, "b": {"signal": "s.b", "required": False}})


def test_roles_split_into_separate_groups_are_rejected():
    with pytest.raises(ValidationError, match="connect every role"):
        _spec(
            roles={
                "a": {"signal": "s.a"},
                "b": {"signal": "s.b", "required": False},
                "c": {"signal": "s.c", "required": False},
                "d": {"signal": "s.d", "required": False},
            },
            relations=[
                {"kind": "same_entity", "roles": ["a", "b"]},
                {"kind": "same_entity", "roles": ["c", "d"]},
            ],
        )


def test_a_weak_only_required_role_fails_the_audit():
    spec = _spec(
        roles={"net": {"signal": "s.net"}, "real": {"signal": "s.real", "required": False}},
        relations=[{"kind": "same_entity", "roles": ["real", "net"]}],
    )
    problems = audit_hypothesis(_hyp(spec), {"s.net": 0.3, "s.real": 2.0})
    assert problems and "weak" in problems[0]


def test_same_entity_is_transitive_so_unassigned_middle_roles_cannot_leak_across_entities():
    """net ~ mid ~ lineage, but 'mid' (optional) is not observed. Before the fix the lineage hit of
    ANOTHER process was attached to the networked process (relations x0)."""
    spec = _spec(
        roles={
            "net": {"signal": "s.net"},
            "mid": {"signal": "s.mid", "required": False},
            "lin": {"signal": "s.lin", "required": False},
        },
        relations=[
            {"kind": "same_entity", "roles": ["mid", "net"]},
            {"kind": "same_entity", "roles": ["mid", "lin"]},
        ],
    )
    hits = [_hit("s.net", "proc:A"), _hit("s.lin", "proc:B", 2.0)]
    findings, _ = evaluate([_hyp(spec)], hits, GRAPH, include_below=True)
    chain_entities = {c["entity_id"] for f in findings for c in f.chain}
    assert chain_entities == {"proc:A"}  # proc:B's signal was NOT glued on


def test_transitivity_does_not_change_scores_of_declared_relations():
    spec = _spec(
        roles={
            "a": {"signal": "s.a"},
            "b": {"signal": "s.b", "required": False},
            "c": {"signal": "s.c", "required": False},
        },
        relations=[
            {"kind": "same_entity", "roles": ["a", "b"]},
            {"kind": "same_entity", "roles": ["a", "c"]},
        ],
    )
    hits = [_hit("s.a", "p"), _hit("s.b", "p"), _hit("s.c", "p")]
    f, _ = evaluate([_hyp(spec)], hits, GRAPH, include_below=True)
    assert f[0].verification["relations_satisfied"] == 2  # declared only (not 3)
