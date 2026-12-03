"""Evidence accumulation over signals, relations and graph.

score(H) = prior(H) + sum over independence groups of the strongest signal weight in that group
           + synergy * (number of satisfied relations)

Scores are UNCALIBRATED relative rankings, not probabilities, until the weights are fitted on the
evaluation corpus. Every finding says so (`note`).
"""

from __future__ import annotations

import hashlib
import json
from collections import deque
from dataclasses import dataclass, field
from typing import Any

from dfp.core.graph import GraphTables
from dfp.core.reasoner.hypothesis import Hypothesis, RelationSpec
from dfp.core.signals import SignalHit

REPORT_THRESHOLD = 0.5
SEVERITY_BANDS = (("high", 4.0), ("medium", 2.0), ("low", REPORT_THRESHOLD))
NOTE = "Score is an uncalibrated relative ranking, not a probability."


@dataclass(frozen=True)
class VerifyRequest:
    hypothesis_id: str
    artifact: str
    params: dict[str, Any]
    entity_ids: tuple[str, ...]


@dataclass
class Finding:
    finding_id: str
    hypothesis_id: str
    hypothesis_version: str
    title: str
    score: float
    severity: str
    entities: list[str]
    chain: list[dict[str, Any]]
    missing: list[str]
    benign: list[str]
    attack: list[dict[str, str]]
    verification: dict[str, Any] = field(default_factory=dict)
    note: str = NOTE
    # Baseline matches from signal hits (for reporting)
    baseline_matches: list[str] = field(default_factory=list)
    baseline_explanations: list[str] = field(default_factory=list)


def severity_of(score: float) -> str | None:
    for name, floor in SEVERITY_BANDS:
        if score >= floor:
            return name
    return None


class _Adjacency:
    def __init__(self, graph: GraphTables) -> None:
        self.by_kind: dict[str, dict[str, set[str]]] = {}
        for e in graph.edges.to_pylist():
            adj = self.by_kind.setdefault(e["kind"], {})
            adj.setdefault(e["src"], set()).add(e["dst"])
            adj.setdefault(e["dst"], set()).add(e["src"])  # undirected for reachability

    def within(self, kind: str, a: str, b: str, hops: int) -> bool:
        adj = self.by_kind.get(kind, {})
        seen, queue = {a}, deque([(a, 0)])
        while queue:
            node, d = queue.popleft()
            if node == b:
                return True
            if d == hops:
                continue
            for nxt in adj.get(node, ()):
                if nxt not in seen:
                    seen.add(nxt)
                    queue.append((nxt, d + 1))
        return False


def _holds(rel: RelationSpec, a: SignalHit, b: SignalHit, adj: _Adjacency) -> bool:
    if rel.kind == "same_entity":
        return a.entity_id == b.entity_id
    return adj.within(rel.edge_kind or "", a.entity_id, b.entity_id, rel.max_hops)


def _assignments(h: Hypothesis, hits: list[SignalHit], adj: _Adjacency):
    spec = h.spec
    roles = sorted(spec.roles, key=lambda r: (not spec.roles[r].required, r))
    cands = {r: [x for x in hits if x.signal_id == spec.roles[r].signal] for r in roles}

    def rec(i: int, current: dict[str, SignalHit]):
        if i == len(roles):
            yield dict(current)
            return
        role = roles[i]
        options: list[SignalHit | None] = list(cands[role])
        if not spec.roles[role].required:
            options.append(None)
        for opt in options:
            if opt is not None:
                ok = all(
                    _holds(rel, current[rel.roles[0]], opt, adj)
                    if rel.roles[1] == role and rel.roles[0] in current
                    else _holds(rel, opt, current[rel.roles[1]], adj)
                    if rel.roles[0] == role and rel.roles[1] in current
                    else True
                    for rel in spec.assignment_constraints
                )
                if not ok:
                    continue
                current[role] = opt
            yield from rec(i + 1, current)
            current.pop(role, None)

    yield from rec(0, {})


def _score(h: Hypothesis, assign: dict[str, SignalHit], adj: _Adjacency):
    spec = h.spec
    best_per_group: dict[str, tuple[str, float]] = {}
    for role, hit in assign.items():
        cur = best_per_group.get(hit.group)
        if cur is None or hit.weight > cur[1]:
            best_per_group[hit.group] = (role, hit.weight)
    satisfied = [
        r
        for r in spec.relations
        if r.roles[0] in assign
        and r.roles[1] in assign
        and _holds(r, assign[r.roles[0]], assign[r.roles[1]], adj)
    ]
    score = spec.prior + sum(w for _, w in best_per_group.values()) + spec.synergy * len(satisfied)
    return score, best_per_group, satisfied


def evaluate(
    hypotheses: list[Hypothesis],
    hits: list[SignalHit],
    graph: GraphTables,
    *,
    labels: dict[str, str] | None = None,
    include_below: bool = False,
) -> tuple[list[Finding], list[VerifyRequest]]:
    """include_below=True also returns candidates under the reporting threshold (severity
    'below'); used by tracing/teaching tools, never by the normal pipeline."""
    labels = labels or {n["entity_id"]: n["label"] for n in graph.nodes.to_pylist()}
    adj = _Adjacency(graph)
    findings: list[Finding] = []
    requests: list[VerifyRequest] = []
    for h in hypotheses:
        spec = h.spec
        required = [r for r, s in spec.roles.items() if s.required]
        best: dict[tuple, tuple[float, dict[str, SignalHit]]] = {}
        for assign in _assignments(h, hits, adj):
            score, _, _ = _score(h, assign, adj)
            key = tuple((r, assign[r].entity_id) for r in sorted(required))
            if key not in best or score > best[key][0]:
                best[key] = (score, assign)
        for score, assign in best.values():
            _, groups, satisfied = _score(h, assign, adj)
            entities = sorted({x.entity_id for x in assign.values()})
            counted_roles = {role for role, _ in groups.values()}
            # Verification is triggered by EVIDENCE (all required roles matched, something still
            # unobserved), not by the total score: lowering one weight must never silently disable
            # the deeper look. verify_threshold, if set, is only an extra floor.
            unobserved = [r for r in spec.roles if r not in assign]
            floor_ok = spec.verify_threshold is None or score >= spec.verify_threshold
            if spec.verify and unobserved and floor_ok:
                requests += [
                    VerifyRequest(h.manifest.id, v.artifact, dict(v.params), tuple(entities))
                    for v in spec.verify
                ]
            sev = severity_of(score)
            if sev is None:
                if not include_below:
                    continue
                sev = "below"

            chain = [
                {
                    "role": role,
                    "signal_id": hit.signal_id,
                    "entity_id": hit.entity_id,
                    "label": labels.get(hit.entity_id, hit.entity_id),
                    "summary": hit.summary,
                    "weight": hit.weight,
                    "group": hit.group,
                    "counted": role in counted_roles,
                }
                for role, hit in sorted(assign.items())
            ]

            # Collect baseline matches and explanations from signal hits in chain
            baseline_matches = []
            baseline_explanations = []
            for hit in assign.values():
                baseline_matches.extend(hit.baseline_matches)
                baseline_explanations.extend(hit.baseline_explanations)

            # Combine hypothesis benign_explanations with baseline explanations
            all_benign = list(spec.benign_explanations) + list(dict.fromkeys(baseline_explanations))

            fid = hashlib.sha256(json.dumps([h.manifest.id, entities]).encode("utf-8")).hexdigest()[
                :16
            ]
            findings.append(
                Finding(
                    finding_id=f"fnd:{fid}",
                    hypothesis_id=h.manifest.id,
                    hypothesis_version=h.manifest.version,
                    title=spec.title,
                    score=round(score, 3),
                    severity=sev,
                    entities=entities,
                    chain=chain,
                    missing=[f"{r}: {s.signal}" for r, s in spec.roles.items() if r not in assign],
                    benign=all_benign,
                    attack=[a.model_dump() for a in h.manifest.attack],
                    verification={
                        "relations_satisfied": len(satisfied),
                        "prior": spec.prior,
                        "groups": {
                            g: {"role": role, "weight": w} for g, (role, w) in groups.items()
                        },
                        "synergy_each": spec.synergy,
                        "synergy_total": round(spec.synergy * len(satisfied), 3),
                    },
                    baseline_matches=list(dict.fromkeys(baseline_matches)),
                    baseline_explanations=list(dict.fromkeys(baseline_explanations)),
                )
            )
    findings.sort(key=lambda f: (-f.score, f.hypothesis_id))
    uniq = {
        (r.hypothesis_id, r.artifact, json.dumps(r.params, sort_keys=True)): r for r in requests
    }
    return findings, list(uniq.values())
