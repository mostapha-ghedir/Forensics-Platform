"""Group findings that say the same thing about different entities (alert-fatigue guard).

Five `svchost.exe` instances that all carry the same hypothesis, the same severity and the same
set of signals are ONE observation about a population, not five. The cluster keeps every member
(entities, labels, scores) so nothing is hidden; only the number of rows an analyst reads drops.

A finding is never merged with one of a different severity or a different signal set, so a member
with extra corroboration (e.g. a network connection) stays a separate, higher-ranked finding.
"""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from dataclasses import replace

from dfp.core.reasoner.engine import Finding


def _key(f: Finding) -> tuple:
    return (
        f.hypothesis_id,
        f.hypothesis_version,
        f.severity,
        tuple(sorted(c["signal_id"] for c in f.chain)),
    )


def cluster_findings(findings: list[Finding]) -> list[Finding]:
    groups: dict[tuple, list[Finding]] = defaultdict(list)
    for f in findings:
        groups[_key(f)].append(f)
    out: list[Finding] = []
    for members in groups.values():
        if len(members) == 1:
            out.append(members[0])
            continue
        members = sorted(members, key=lambda f: (-f.score, f.entities))
        rep = members[0]
        entities = sorted({e for m in members for e in m.entities})
        labels = sorted({c["label"] for m in members for c in m.chain})
        fid = hashlib.sha256(json.dumps([rep.hypothesis_id, entities]).encode("utf-8")).hexdigest()
        verification = dict(rep.verification)
        verification["cluster"] = {
            "size": len(members),
            "labels": labels,
            "members": [
                {
                    "finding_id": m.finding_id,
                    "entities": m.entities,
                    "labels": [c["label"] for c in m.chain],
                    "score": m.score,
                    "summaries": [c["summary"] for c in m.chain],
                }
                for m in members
            ],
        }
        out.append(
            replace(
                rep,
                finding_id=f"fnd:{fid[:16]}",
                entities=entities,
                verification=verification,
                baseline_matches=list(
                    dict.fromkeys(x for m in members for x in m.baseline_matches)
                ),
                baseline_explanations=list(
                    dict.fromkeys(x for m in members for x in m.baseline_explanations)
                ),
            )
        )
    out.sort(key=lambda f: (-f.score, f.hypothesis_id))
    return out
