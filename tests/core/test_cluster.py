from dfp.core.reasoner.cluster import cluster_findings
from dfp.core.reasoner.engine import Finding


def _f(eid, label, score=1.0, sev="low", sigs=("s.a",), hyp="h.x"):
    return Finding(
        finding_id=f"fnd:{eid}",
        hypothesis_id=hyp,
        hypothesis_version="0.1.0",
        title="t",
        score=score,
        severity=sev,
        entities=[eid],
        chain=[
            {
                "role": "r",
                "signal_id": s,
                "entity_id": eid,
                "label": label,
                "summary": "x",
                "weight": 1.0,
                "group": "g",
                "counted": True,
            }
            for s in sigs
        ],
        missing=[],
        benign=[],
        attack=[],
    )


def test_same_hypothesis_severity_and_signals_become_one_cluster_keeping_all_members():
    fs = [_f(f"p{i}", "svchost.exe") for i in range(5)]
    out = cluster_findings(fs)
    assert len(out) == 1
    c = out[0].verification["cluster"]
    assert c["size"] == 5 and len(out[0].entities) == 5


def test_a_member_with_extra_corroboration_is_not_absorbed():
    fs = [
        _f("p1", "svchost.exe"),
        _f("p2", "svchost.exe"),
        _f("p3", "evil.exe", sigs=("s.a", "s.net")),
    ]
    out = cluster_findings(fs)
    assert len(out) == 2
    assert any(o.entities == ["p3"] for o in out)


def test_different_severity_or_hypothesis_never_merge():
    out = cluster_findings([_f("p1", "a"), _f("p2", "a", sev="medium"), _f("p3", "a", hyp="h.y")])
    assert len(out) == 3


def test_single_findings_are_untouched():
    f = _f("p1", "a")
    assert cluster_findings([f]) == [f]
