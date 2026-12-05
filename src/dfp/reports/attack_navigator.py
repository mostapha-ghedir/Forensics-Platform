"""MITRE ATT&CK Navigator Layer Export for DFP findings."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

# ATT&CK Enterprise matrix layers (techniques with metadata)
# This is a minimal subset - full layer would be ~500 techniques
TACTIC_ORDER = [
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
]

# Technique metadata: {technique_id: {name, tactic, subtechniques}}
TECHNIQUE_META = {
    "T1055": {
        "name": "Process Injection",
        "tactic": "defense-evasion",
        "subtechniques": {
            "T1055.001": "Dynamic-link Library Injection",
            "T1055.002": "Portable Executable Injection",
            "T1055.003": "Thread Execution Hijacking",
            "T1055.004": "Asynchronous Procedure Call",
            "T1055.005": "Thread Local Storage",
            "T1055.008": "Ptrace System Calls",
            "T1055.009": "Proc Memory",
            "T1055.011": "Extra Window Memory Injection",
            "T1055.012": "Process Hollowing",
            "T1055.013": "Process Doppelgänging",
        },
    },
    "T1003": {
        "name": "OS Credential Dumping",
        "tactic": "credential-access",
        "subtechniques": {
            "T1003.001": "LSASS Memory",
            "T1003.002": "Security Account Manager",
            "T1003.003": "NTDS",
            "T1003.004": "LSA Secrets",
            "T1003.005": "Cached Domain Credentials",
            "T1003.006": "DCSync",
            "T1003.007": "Proc Memory",
            "T1003.008": "/etc/passwd and /etc/shadow",
        },
    },
    "T1059": {
        "name": "Command and Scripting Interpreter",
        "tactic": "execution",
        "subtechniques": {
            "T1059.001": "PowerShell",
            "T1059.002": "AppleScript",
            "T1059.003": "Windows Command Shell",
            "T1059.004": "Unix Shell",
            "T1059.005": "Visual Basic",
            "T1059.006": "Python",
            "T1059.007": "JavaScript/JScript",
        },
    },
    "T1071": {
        "name": "Application Layer Protocol",
        "tactic": "command-and-control",
        "subtechniques": {
            "T1071.001": "Web Protocols",
            "T1071.002": "File Transfer Protocols",
            "T1071.003": "Mail Protocols",
            "T1071.004": "DNS",
        },
    },
    "T1547": {
        "name": "Boot or Logon Autostart Execution",
        "tactic": "persistence",
        "subtechniques": {
            "T1547.001": "Registry Run Keys / Startup Folder",
            "T1547.002": "Authentication Package",
            "T1547.003": "Time Providers",
            "T1547.004": "Winlogon Helper DLL",
            "T1547.005": "Security Support Provider",
            "T1547.006": "Kernel Modules and Extensions",
            "T1547.007": "Re-opened Applications",
            "T1547.008": "LSASS Driver",
            "T1547.009": "Shortcut Modification",
            "T1547.010": "Port Monitors",
            "T1547.011": "Plist Modification",
            "T1547.012": "Print Processors",
            "T1547.013": "XDG Autostart Entries",
            "T1547.014": "Active Setup",
            "T1547.015": "Login Items",
        },
    },
    "T1053": {
        "name": "Scheduled Task/Job",
        "tactic": "persistence",
        "subtechniques": {
            "T1053.001": "At (Linux)",
            "T1053.002": "At (Windows)",
            "T1053.003": "Cron",
            "T1053.004": "Launchd",
            "T1053.005": "Scheduled Task",
            "T1053.006": "Systemd Timers",
            "T1053.007": "Container Orchestration Job",
        },
    },
    "T1543": {
        "name": "Create or Modify System Process",
        "tactic": "persistence",
        "subtechniques": {
            "T1543.001": "Launch Agent",
            "T1543.002": "Systemd Service",
            "T1543.003": "Windows Service",
            "T1543.004": "Launch Daemon",
        },
    },
    "T1036": {
        "name": "Masquerading",
        "tactic": "defense-evasion",
        "subtechniques": {
            "T1036.001": "Invalid Code Signature",
            "T1036.002": "Right-to-Left Override",
            "T1036.003": "Rename System Utilities",
            "T1036.004": "Masquerade Task or Service",
            "T1036.005": "Match Legitimate Name or Location",
            "T1036.006": "Space after Filename",
            "T1036.007": "Double File Extension",
        },
    },
    "T1134": {
        "name": "Access Token Manipulation",
        "tactic": "privilege-escalation",
        "subtechniques": {
            "T1134.001": "Token Impersonation/Theft",
            "T1134.002": "Create Process with Token",
            "T1134.003": "Make and Impersonate Token",
            "T1134.004": "Parent PID Spoofing",
        },
    },
    "T1562": {
        "name": "Impair Defenses",
        "tactic": "defense-evasion",
        "subtechniques": {
            "T1562.001": "Disable or Modify Tools",
            "T1562.002": "Disable Windows Event Logging",
            "T1562.003": "Impair Command History Logging",
            "T1562.004": "Disable or Modify System Firewall",
            "T1562.005": "Disable or Modify Cloud Firewall",
            "T1562.006": "Disable or Modify Cloud Logs",
            "T1562.007": "Disable or Modify Cloud Monitoring",
        },
    },
    "T1490": {"name": "Inhibit System Recovery", "tactic": "impact", "subtechniques": {}},
    "T1486": {"name": "Data Encrypted for Impact", "tactic": "impact", "subtechniques": {}},
    "T1070": {
        "name": "Indicator Removal",
        "tactic": "defense-evasion",
        "subtechniques": {
            "T1070.001": "Clear Windows Event Logs",
            "T1070.002": "Clear Linux or Mac System Logs",
            "T1070.003": "Clear Command History",
            "T1070.004": "File Deletion",
            "T1070.005": "Network Share Connection Removal",
            "T1070.006": "Timestomp",
        },
    },
    "T1021": {
        "name": "Remote Services",
        "tactic": "lateral-movement",
        "subtechniques": {
            "T1021.001": "Remote Desktop Protocol",
            "T1021.002": "SMB/Windows Admin Shares",
            "T1021.003": "Distributed Component Object Model",
            "T1021.004": "SSH",
            "T1021.005": "VNC",
            "T1021.006": "Windows Remote Management",
        },
    },
    "T1047": {
        "name": "Windows Management Instrumentation",
        "tactic": "lateral-movement",
        "subtechniques": {},
    },
    "T1550": {
        "name": "Use Alternate Authentication Material",
        "tactic": "lateral-movement",
        "subtechniques": {
            "T1550.001": "Application Access Token",
            "T1550.002": "Pass the Hash",
            "T1550.003": "Pass the Ticket",
            "T1550.004": "Web Session Cookie",
        },
    },
    "T1082": {"name": "System Information Discovery", "tactic": "discovery", "subtechniques": {}},
    "T1083": {"name": "File and Directory Discovery", "tactic": "discovery", "subtechniques": {}},
    "T1087": {
        "name": "Account Discovery",
        "tactic": "discovery",
        "subtechniques": {
            "T1087.001": "Local Account",
            "T1087.002": "Domain Account",
            "T1087.003": "Email Account",
            "T1087.004": "Cloud Account",
        },
    },
    "T1016": {
        "name": "System Network Configuration Discovery",
        "tactic": "discovery",
        "subtechniques": {},
    },
    "T1046": {"name": "Network Service Discovery", "tactic": "discovery", "subtechniques": {}},
    "T1033": {"name": "System Owner/User Discovery", "tactic": "discovery", "subtechniques": {}},
    "T1135": {"name": "Network Share Discovery", "tactic": "discovery", "subtechniques": {}},
    "T1497": {
        "name": "Virtualization/Sandbox Evasion",
        "tactic": "defense-evasion",
        "subtechniques": {
            "T1497.001": "System Checks",
            "T1497.002": "User Activity Based Checks",
            "T1497.003": "Time Based Evasion",
        },
    },
    "T1027": {
        "name": "Obfuscated/Stored Files",
        "tactic": "defense-evasion",
        "subtechniques": {
            "T1027.001": "Binary Padding",
            "T1027.002": "Software Packing",
            "T1027.003": "Steganography",
            "T1027.004": "Compile After Delivery",
            "T1027.005": "Indicator Removal from Tools",
        },
    },
    "T1556": {
        "name": "Modify Authentication Process",
        "tactic": "credential-access",
        "subtechniques": {
            "T1556.001": "Password Filter",
            "T1556.002": "Pluggable Authentication Module",
        },
    },
    "T1574": {
        "name": "Hijack Execution Flow",
        "tactic": "privilege-escalation",
        "subtechniques": {
            "T1574.001": "DLL Search Order Hijacking",
            "T1574.002": "DLL Side-Loading",
            "T1574.003": "Dylib Hijacking",
            "T1574.004": "Executable Installer File Permissions Weakness",
            "T1574.005": "Executable File Permissions Weakness",
            "T1574.006": "AppInit DLLs",
            "T1574.007": "Path Interception by PATH Environment Variable",
            "T1574.008": "Path Interception by Search Order Hijacking",
            "T1574.009": "AppCert DLLs",
        },
    },
    "T1546": {
        "name": "Event Triggered Execution",
        "tactic": "persistence",
        "subtechniques": {
            "T1546.001": "Change Default File Association",
            "T1546.002": "Screensaver",
            "T1546.003": "Windows Management Instrumentation Event Subscription",
            "T1546.004": "Unix Shell Configuration Modification",
            "T1546.005": "Trap",
            "T1546.006": "LC_LOAD_DYLIB Addition",
            "T1546.007": "Netsh Helper DLL",
            "T1546.008": "Accessibility Features",
            "T1546.009": "AppCert DLLs",
            "T1546.010": "AppInit DLLs",
        },
    },
    "T1505": {
        "name": "Server Software Component",
        "tactic": "persistence",
        "subtechniques": {
            "T1505.001": "SQL Stored Procedures",
            "T1505.002": "Transport Agent",
            "T1505.003": "Web Shell",
            "T1505.004": "IIS Components",
        },
    },
    "T1093": {
        "name": "Process Injection",
        "tactic": "defense-evasion",
        "subtechniques": {
            "T1093.001": "PE Injection",
        },
    },
}


def build_technique_index() -> dict[str, dict[str, Any]]:
    """Build a flat index of all techniques with metadata."""
    index = {}
    for main_id, meta in TECHNIQUE_META.items():
        index[main_id] = {
            "techniqueID": main_id,
            "name": meta["name"],
            "tactic": meta["tactic"],
            "showSubtechniques": True,
        }
        for sub_id, sub_name in meta.get("subtechniques", {}).items():
            index[sub_id] = {
                "techniqueID": sub_id,
                "name": sub_name,
                "tactic": meta["tactic"],
            }
    return index


TECHNIQUE_INDEX = build_technique_index()


def extract_techniques_from_findings(findings: list[dict]) -> dict[str, float]:
    """Extract ATT&CK techniques from findings with max score per technique."""
    tech_scores = {}

    for f in findings:
        # From hypothesis attacks
        f.get("hypothesis_id", "")
        attacks = f.get("attacks", [])

        for attack in attacks:
            if isinstance(attack, dict):
                tech = attack.get("technique", "")
            else:
                tech = str(attack)

            if tech and tech.startswith("T"):
                score = f.get("score", 0)
                if tech not in tech_scores or score > tech_scores[tech]:
                    tech_scores[tech] = score

        # Also check signal attacks
        for signal in f.get("signals", []):
            if isinstance(signal, dict):
                for attack in signal.get("attack", []):
                    tech = attack.get("technique", "")
                    if tech and tech.startswith("T"):
                        score = signal.get("weight", 0)
                        if tech not in tech_scores or score > tech_scores[tech]:
                            tech_scores[tech] = score

    return tech_scores


def score_to_color(score: float) -> str:
    """Map score to ATT&CK Navigator color (red scale)."""
    # Score range typically 0-10, map to 0-1
    normalized = min(score / 10.0, 1.0)
    # Red gradient: light red to dark red
    r = int(255 * (0.3 + 0.7 * normalized))
    g = int(255 * (0.8 * (1 - normalized)))
    b = int(255 * (0.8 * (1 - normalized)))
    return f"#{r:02x}{g:02x}{b:02x}"


def generate_navigator_layer(
    findings: list[dict],
    name: str = "DFP Analysis",
    description: str = "MITRE ATT&CK techniques observed in DFP analysis",
    domain: str = "enterprise-attack",
    version: str = "4.0",
) -> dict[str, Any]:
    """Generate ATT&CK Navigator layer JSON."""

    tech_scores = extract_techniques_from_findings(findings)

    techniques = []
    for tech_id, score in tech_scores.items():
        meta = TECHNIQUE_INDEX.get(tech_id, {})
        if not meta:
            # Unknown technique - include anyway
            meta = {"techniqueID": tech_id, "name": tech_id, "tactic": "unknown"}

        techniques.append(
            {
                "techniqueID": tech_id,
                "tactic": meta.get("tactic", "unknown"),
                "score": round(score, 2),
                "color": score_to_color(score),
                "comment": f"DFP finding score: {score:.2f}",
                "enabled": True,
                "metadata": [],
                "links": [
                    {
                        "label": "MITRE ATT&CK",
                        "url": f"https://attack.mitre.org/techniques/{tech_id.replace('.', '/')}/",
                    }
                ],
                "showSubtechniques": meta.get("showSubtechniques", False),
            }
        )

    # Sort by tactic order then by score
    tactic_rank = {t: i for i, t in enumerate(TACTIC_ORDER)}
    techniques.sort(key=lambda t: (tactic_rank.get(t["tactic"], 999), -t["score"]))

    layer = {
        "version": "4.5",
        "name": name,
        "description": description,
        "domain": domain,
        "techniques": techniques,
        "gradient": {
            "colors": ["#ffffff", "#ffcccc", "#ff6666", "#ff0000", "#cc0000"],
            "minValue": 0,
            "maxValue": 10,
        },
        "legendItems": [
            {"label": "No findings", "color": "#ffffff"},
            {"label": "Low (0-2)", "color": "#ffcccc"},
            {"label": "Medium (2-5)", "color": "#ff6666"},
            {"label": "High (5-8)", "color": "#ff0000"},
            {"label": "Critical (8+)", "color": "#cc0000"},
        ],
        "metadata": [
            {"name": "source", "value": "DFP - Digital Forensics Platform"},
            {"name": "generated", "value": "auto"},
        ],
        "showTacticRowBackground": True,
        "tacticRowBackground": "#f5f5f5",
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": True,
    }

    return layer


def export_findings_to_layer(findings: list[dict], output_path: str | Path) -> None:
    """Export findings to ATT&CK Navigator layer file."""
    layer = generate_navigator_layer(findings)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(layer, f, indent=2, ensure_ascii=False)


# CLI entry point
if __name__ == "__main__":
    import sys

    if len(sys.argv) < 3:
        print("Usage: python -m dfp.reports.attack_navigator <findings.json> <output.json>")
        sys.exit(1)

    findings_path = Path(sys.argv[1])
    output_path = Path(sys.argv[2])

    with open(findings_path) as f:
        findings = json.load(f)

    export_findings_to_layer(findings, output_path)
    print(f"Exported ATT&CK Navigator layer to {output_path}")
