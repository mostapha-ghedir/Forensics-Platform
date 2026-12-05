"""ATT&CK technique -> tactic (kill-chain stage) mapping.

Used by the layers ABOVE single signals: meta-signals count how many different stages one
process / lineage shows, and the incident correlator orders stages into a story. The map is
intentionally explicit (not downloaded): it covers every technique referenced by the shipped
signals, a technique we do not know maps to ``other`` rather than being guessed. Where ATT&CK lists
several tactics for one technique we pick the one an analyst would narrate it under.
"""

from __future__ import annotations

# Narrative order of the kill chain (used to sort stage strips, not to infer time).
TACTIC_ORDER: tuple[str, ...] = (
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
)

_BASE_TACTIC: dict[str, str] = {
    "T1003": "credential-access",
    "T1014": "defense-evasion",
    "T1016": "discovery",
    "T1018": "discovery",
    "T1020": "exfiltration",
    "T1021": "lateral-movement",
    "T1027": "defense-evasion",
    "T1033": "discovery",
    "T1036": "defense-evasion",
    "T1041": "exfiltration",
    "T1046": "discovery",
    "T1047": "execution",
    "T1048": "exfiltration",
    "T1053": "persistence",
    "T1055": "defense-evasion",
    "T1057": "discovery",
    "T1059": "execution",
    "T1068": "privilege-escalation",
    "T1070": "defense-evasion",
    "T1071": "command-and-control",
    "T1078": "initial-access",
    "T1081": "credential-access",
    "T1082": "discovery",
    "T1083": "discovery",
    "T1087": "discovery",
    "T1093": "defense-evasion",
    "T1098": "persistence",
    "T1105": "command-and-control",
    "T1134": "privilege-escalation",
    "T1135": "discovery",
    "T1136": "persistence",
    "T1190": "initial-access",
    "T1204": "execution",
    "T1210": "lateral-movement",
    "T1218": "defense-evasion",
    "T1485": "impact",
    "T1486": "impact",
    "T1490": "impact",
    "T1497": "defense-evasion",
    "T1505": "persistence",
    "T1518": "discovery",
    "T1543": "persistence",
    "T1546": "persistence",
    "T1547": "persistence",
    "T1548": "privilege-escalation",
    "T1550": "lateral-movement",
    "T1552": "credential-access",
    "T1555": "credential-access",
    "T1556": "credential-access",
    "T1560": "collection",
    "T1562": "defense-evasion",
    "T1566": "initial-access",
    "T1567": "exfiltration",
    "T1574": "persistence",
    "T1620": "defense-evasion",
}


def tactic_of(technique: str) -> str:
    """Tactic for 'T1059' or 'T1059.001' (sub-techniques inherit their parent's tactic)."""
    return _BASE_TACTIC.get(technique.split(".")[0], "other")


def tactics_of(techniques: list[str]) -> list[str]:
    seen: list[str] = []
    for t in techniques:
        tac = tactic_of(t)
        if tac not in seen:
            seen.append(tac)
    return seen


def stage_index(tactic: str) -> int:
    return TACTIC_ORDER.index(tactic) if tactic in TACTIC_ORDER else len(TACTIC_ORDER)
