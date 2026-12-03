"""Quality gate for hypotheses (used by tests, tools/kb_report.py and the release check).

Rules learned the hard way (docs/agent/LEARNINGS.md, 2026-11-10): four hypotheses were
'triggered' by an outbound connection (weight 0.3, which nearly every program has) while their real
indicator was optional, so every networked process became a candidate for four attacks at once.
"""

from __future__ import annotations

from collections.abc import Mapping

from dfp.core.reasoner.hypothesis import Hypothesis

# A required role must be able to say something on its own. Below this weight a signal is
# background noise and cannot be the only thing a hypothesis insists on.
DISCRIMINATING_MIN_WEIGHT = 1.0


def audit_hypothesis(h: Hypothesis, signal_weights: Mapping[str, float]) -> list[str]:
    problems: list[str] = []
    hid = h.manifest.id
    spec = h.spec
    for role, rs in spec.roles.items():
        if rs.signal not in signal_weights:
            problems.append(f"{hid}: role '{role}' uses unknown signal '{rs.signal}'")
    required = {r: rs for r, rs in spec.roles.items() if rs.required}
    weights = [signal_weights.get(rs.signal, 0.0) for rs in required.values()]
    if weights and max(weights) < DISCRIMINATING_MIN_WEIGHT:
        problems.append(
            f"{hid}: every required role is a weak signal (max weight {max(weights)} < "
            f"{DISCRIMINATING_MIN_WEIGHT}); make the real indicator required"
        )
    return problems
