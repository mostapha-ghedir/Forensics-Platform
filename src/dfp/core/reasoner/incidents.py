"""Incidents: the layer above findings.

A finding says "this one behaviour looks like attack X". An attacker who works in many small steps
produces many weak findings and signals that no single hypothesis ties together. An *incident*
joins everything that belongs to the same operation, using only structure that is really in the
image:

  * process lineage (parent_of, up to MAX_HOPS apart, through unflagged intermediates),
  * a shared public remote endpoint,
  * a process handle from one flagged process to another.

Each incident carries the ATT&CK stages it covers, a time-ordered story built from process start
times, and its own score. The score is NOT the sum of everything (that would count the same fact
repeatedly): it takes the strongest finding, a diminishing share of the others, plus a bonus for
how many different attack stages are covered, and it can also be earned from raw evidence alone
(independent evidence groups, counted once each exactly like the reasoner does).

Scores are uncalibrated relative rankings, like finding scores.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import pyarrow as pa

from dfp.core.attack import TACTIC_ORDER, stage_index, tactic_of
from dfp.core.graph import GraphTables
from dfp.core.plugins.registry import PluginEntry
from dfp.core.reasoner.engine import REPORT_THRESHOLD, Finding, severity_of
from dfp.core.signals import SignalHit

MAX_HOPS = 3  # lineage distance (through unflagged processes) that still links two flagged ones
SEED_MIN_WEIGHT = 1.0  # a hit lighter than this is background noise, not an incident seed
EVIDENCE_PRIOR = -2.0
EVIDENCE_SHARE = 0.6  # evidence-only scoring is intentionally less trusting than a hypothesis
STAGE_BONUS = 0.8
STAGE_BONUS_CAP = 4.0
PROCESS_BONUS = 0.4
PROCESS_BONUS_CAP = 2.0
NOTE = "Score is an uncalibrated relative ranking, not a probability."
_PRIVATE = re.compile(
    r"^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2[0-9]|3[01])\.|::1|fe80|f[cd][0-9a-f]{2}:)"
)


@dataclass
class Incident:
    incident_id: str
    title: str
    score: float
    severity: str
    entities: list[str]
    finding_ids: list[str]
    stages: list[str]
    start: str | None
    end: str | None
    timeline: list[dict[str, Any]]
    summary: dict[str, Any]
    note: str = NOTE
    labels: dict[str, str] = field(default_factory=dict)


class _DSU:
    def __init__(self) -> None:
        self.parent: dict[str, str] = {}

    def find(self, x: str) -> str:
        self.parent.setdefault(x, x)
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[max(ra, rb)] = min(ra, rb)  # deterministic root


def _iso(t: Any) -> str | None:
    if t is None:
        return None
    return t.isoformat() if isinstance(t, datetime) else str(t)


def _pretty(tactic: str) -> str:
    return tactic.replace("-", " ")


def correlate(
    findings: list[Finding],
    hits: list[SignalHit],
    graph: GraphTables,
    tables: dict[str, pa.Table],
    signal_entries: list[PluginEntry] | None = None,
) -> list[Incident]:
    nodes = {n["entity_id"]: n for n in graph.nodes.to_pylist()}
    edges = graph.edges.to_pylist()
    procs = (
        {r["entity_id"]: r for r in tables["process"].to_pylist()} if "process" in tables else {}
    )

    tactics_of_signal: dict[str, list[str]] = {}
    for e in signal_entries or []:
        ts = sorted(
            {tactic_of(a.technique) for a in e.manifest.attack} - {"other"}, key=stage_index
        )
        tactics_of_signal[e.manifest.id] = ts

    # ---- which entities are worth gathering -------------------------------------------------
    real_hits = [
        h for h in hits if h.level == 1 and not h.baseline_matches and h.weight >= SEED_MIN_WEIGHT
    ]
    meta_hits = [h for h in hits if h.level > 1]
    seeds: set[str] = set()
    for f in findings:
        seeds.update(e for e in f.entities if not e.startswith("ep:"))
    seeds.update(h.entity_id for h in real_hits if not h.entity_id.startswith("ep:"))
    seeds.update(h.entity_id for h in meta_hits if not h.entity_id.startswith("ep:"))
    if not seeds:
        return []

    # ---- linking -----------------------------------------------------------------------------
    parent_adj: dict[str, set[str]] = defaultdict(set)
    ep_procs: dict[str, set[str]] = defaultdict(set)
    dsu = _DSU()
    for s in seeds:
        dsu.find(s)
    for e in edges:
        if e["kind"] == "parent_of":
            parent_adj[e["src"]].add(e["dst"])
            parent_adj[e["dst"]].add(e["src"])
        elif e["kind"] == "connected_to":
            label = nodes.get(e["dst"], {}).get("label") or ""
            if label and not _PRIVATE.match(label):
                ep_procs[e["dst"]].add(e["src"])
        elif e["kind"] == "handle_to" and e["src"] in seeds and e["dst"] in seeds:
            dsu.union(e["src"], e["dst"])
    for s in seeds:  # lineage: reach other seeds within MAX_HOPS parent/child steps
        seen, queue = {s}, deque([(s, 0)])
        while queue:
            node, d = queue.popleft()
            if d == MAX_HOPS:
                continue
            for nxt in parent_adj.get(node, ()):
                if nxt in seen:
                    continue
                seen.add(nxt)
                if nxt in seeds:
                    dsu.union(s, nxt)
                queue.append((nxt, d + 1))
    for _ep, plist in ep_procs.items():  # shared public endpoint
        flagged = sorted(p for p in plist if p in seeds)
        for p in flagged[1:]:
            dsu.union(flagged[0], p)

    components: dict[str, set[str]] = defaultdict(set)
    for s in seeds:
        components[dsu.find(s)].add(s)

    # ---- build incidents ---------------------------------------------------------------------
    out: list[Incident] = []
    for members in components.values():
        inc = _build(members, findings, real_hits, meta_hits, nodes, procs, tactics_of_signal)
        if inc is not None:
            out.append(inc)
    out.sort(key=lambda i: (-i.score, i.incident_id))
    return out


def _build(
    members: set[str],
    findings: list[Finding],
    real_hits: list[SignalHit],
    meta_hits: list[SignalHit],
    nodes: dict[str, dict],
    procs: dict[str, dict],
    tactics_of_signal: dict[str, list[str]],
) -> Incident | None:
    fnds = [f for f in findings if set(f.entities) & members]
    # a finding that straddles two incidents belongs to the one holding most of its entities
    fnds = [f for f in fnds if len(set(f.entities) & members) * 2 >= len(f.entities)]
    mine = [h for h in real_hits if h.entity_id in members]
    mmeta = [h for h in meta_hits if h.entity_id in members]

    stages: list[str] = []
    for h in mine:
        for t in tactics_of_signal.get(h.signal_id, []):
            if t not in stages:
                stages.append(t)
    for f in fnds:
        for a in f.attack:
            t = tactic_of(a["technique"])
            if t != "other" and t not in stages:
                stages.append(t)
    stages.sort(key=stage_index)

    # score: strongest finding + diminishing share of the rest + breadth bonus ...
    f_scores = sorted((f.score for f in fnds), reverse=True)
    finding_part = sum(s * (0.5**i) for i, s in enumerate(f_scores)) if f_scores else float("-inf")
    # ... or raw evidence: one strongest hit per independence group
    by_group: dict[str, float] = {}
    for h in mine:
        by_group[h.group] = max(by_group.get(h.group, 0.0), h.weight)
    evidence_part = EVIDENCE_PRIOR + EVIDENCE_SHARE * sum(by_group.values())
    breadth = min(STAGE_BONUS_CAP, STAGE_BONUS * max(0, len(stages) - 1))
    proc_members = [m for m in members if m in procs]
    spread = min(PROCESS_BONUS_CAP, PROCESS_BONUS * max(0, len(proc_members) - 1))
    score = max(finding_part, evidence_part) + breadth + spread
    severity = severity_of(score)
    if severity is None or score < REPORT_THRESHOLD:
        return None
    if len(members) < 2 and not fnds:
        return None  # one lone weak process is not an incident
    if not fnds and not mmeta and severity == "low":
        return (
            None  # two weak clues with no hypothesis and no cross-signal pattern: not worth a story
        )

    # ---- story ---------------------------------------------------------------------------------
    def label(eid: str) -> str:
        return nodes.get(eid, {}).get("label") or eid

    events: list[dict[str, Any]] = []
    for eid in sorted(members):
        p = procs.get(eid)
        start = _iso(p["create_time"]) if p else None
        if p:
            events.append(
                {
                    "time": start,
                    "entity_id": eid,
                    "label": label(eid),
                    "kind": "process_start",
                    "text": f"{label(eid)} (pid {p['pid']}) started"
                    + (f" · {p['image_path']}" if p.get("image_path") else ""),
                    "parent_pid": p.get("ppid"),
                    "tactic": None,
                    "weight": 0.0,
                }
            )
        seen: set[tuple[str, str]] = set()
        for h in sorted(
            (x for x in mine if x.entity_id == eid), key=lambda x: (-x.weight, x.signal_id)
        ):
            key = (h.signal_id, h.summary)
            if key in seen:
                continue
            seen.add(key)
            ts = tactics_of_signal.get(h.signal_id) or [None]
            events.append(
                {
                    "time": start,
                    "entity_id": eid,
                    "label": label(eid),
                    "kind": "observation",
                    "text": h.summary,
                    "signal_id": h.signal_id,
                    "tactic": ts[0],
                    "weight": h.weight,
                }
            )
    for h in sorted(mmeta, key=lambda x: (-x.weight, x.signal_id)):
        p = procs.get(h.entity_id)
        events.append(
            {
                "time": _iso(p["create_time"]) if p else None,
                "entity_id": h.entity_id,
                "label": label(h.entity_id),
                "kind": "pattern",
                "text": h.summary,
                "signal_id": h.signal_id,
                "tactic": None,
                "weight": h.weight,
            }
        )
    order = {"process_start": 0, "observation": 1, "pattern": 2}
    events.sort(
        key=lambda e: (
            e["time"] is None,
            e["time"] or "",
            order[e["kind"]],
            stage_index(e["tactic"]) if e["tactic"] else 99,
            -e["weight"],
        )
    )
    times = [e["time"] for e in events if e["time"]]

    if len(stages) >= 3:
        title = (
            "Multi-stage intrusion: "
            + " → ".join(_pretty(s) for s in stages[:4])
            + (" …" if len(stages) > 4 else "")
        )
    elif fnds:
        title = max(fnds, key=lambda f: f.score).title
    else:
        title = f"Suspicious activity across {len(proc_members) or len(members)} related items"

    fid = hashlib.sha256(json.dumps(sorted(members)).encode()).hexdigest()[:16]
    return Incident(
        incident_id=f"inc:{fid}",
        title=title,
        score=round(score, 3),
        severity=severity,
        entities=sorted(members),
        finding_ids=[f.finding_id for f in sorted(fnds, key=lambda f: -f.score)],
        stages=stages,
        start=min(times) if times else None,
        end=max(times) if times else None,
        timeline=events,
        summary={
            "processes": len(proc_members),
            "findings": len(fnds),
            "signals": len(mine),
            "patterns": len(mmeta),
            "stages": len(stages),
            "evidence_groups": len(by_group),
            "score_parts": {
                "findings": None if finding_part == float("-inf") else round(finding_part, 3),
                "evidence": round(evidence_part, 3),
                "breadth": round(breadth, 3),
                "spread": round(spread, 3),
            },
        },
        labels={m: label(m) for m in members},
    )


__all__ = ["Incident", "correlate", "TACTIC_ORDER"]
