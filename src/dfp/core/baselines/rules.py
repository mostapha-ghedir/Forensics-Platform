"""Baseline rules format and loader.

A baseline pack declares rules that identify benign/expected behavior.
Rules match artifact fields and provide benign explanations that signals/hypotheses
can automatically inject to reduce false positives.

Rules file format (YAML):
  version: "1.0"
  description: "Windows baseline rules"
  rules:
    - id: "baseline.jit_browser"
      artifact: "memory_region"
      description: "Browser JIT creates private RWX memory"
      match:
        protection: "PAGE_EXECUTE_READWRITE"
        is_private: true
        process_name_contains: ["chrome", "firefox", "msedge", "iexplore"]
      benign_explanation: "Browser JIT compiler legitimately creates private RWX memory regions"
      confidence: 0.9

    - id: "baseline.legit_svchost"
      artifact: "process"
      description: "Legitimate svchost.exe with services parent"
      match:
        name: "svchost.exe"
        parent_name: "services.exe"
      benign_explanation: "svchost.exe is a legitimate Windows host process for services"
      confidence: 0.95

    - id: "baseline.system_process"
      artifact: "process"
      description: "System process (PID 4) has no parent"
      match:
        pid: 4
        name: "System"
      benign_explanation: "System process (PID 4) is the kernel process, has no parent"
      confidence: 1.0
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

RULE_STATUSES = ("draft", "experimental", "stable")
ACTIVE_STATUSES = ("experimental", "stable")


def include_draft_rules() -> bool:
    """Developers may set DFP_INCLUDE_DRAFT_RULES=1 to see what draft rules WOULD say."""
    return os.environ.get("DFP_INCLUDE_DRAFT_RULES", "") == "1"


def validate_rule_policy(rule_id: str, status: str, source, rationale: str, reviewed_by) -> None:
    if status not in RULE_STATUSES:
        raise ValueError(f"rule {rule_id}: status must be one of {RULE_STATUSES}, got {status!r}")
    if status in ACTIVE_STATUSES and not (source and rationale.strip()):
        raise ValueError(
            f"rule {rule_id}: status '{status}' needs at least one source and a rationale "
            "(unsourced rules must stay 'draft')"
        )
    if status == "stable" and not reviewed_by:
        raise ValueError(f"rule {rule_id}: a 'stable' rule needs reviewed_by (a human)")


@dataclass(frozen=True)
class BaselineRule:
    id: str
    artifact: str
    description: str
    match: dict[str, Any]
    benign_explanation: str
    confidence: float = 1.0  # UNCALIBRATED guess; never used to lower a score
    metadata: dict[str, Any] = field(default_factory=dict)
    # Knowledge-base lifecycle (docs/knowledge/README.md). Unsourced rules stay 'draft' and are NOT
    # applied: an explanation with no evidence behind it must never reach an analyst.
    status: str = "draft"
    source: tuple[str, ...] = ()
    rationale: str = ""
    reviewed_by: str | None = None

    @property
    def is_active(self) -> bool:
        return self.status in ACTIVE_STATUSES

    def matches(self, row: dict[str, Any]) -> bool:
        """Check if a row matches this rule's conditions."""
        for key, expected in self.match.items():
            # Handle _contains keys specially
            if key.endswith("_contains") and isinstance(expected, list):
                base_key = key.replace("_contains", "")
                val = row.get(base_key, "")
                if not any(substr in str(val) for substr in expected):
                    return False
                continue

            actual = row.get(key)
            if actual is None:
                return False

            if isinstance(expected, list):
                if actual not in expected:
                    return False
            else:
                if actual != expected:
                    return False
        return True


@dataclass(frozen=True)
class BaselinePack:
    pack_id: str
    version: str
    description: str
    rules: tuple[BaselineRule, ...]
    metadata: dict[str, Any] = field(default_factory=dict)

    def get_rules_for_artifact(self, artifact_type: str) -> list[BaselineRule]:
        return [
            r
            for r in self.rules
            if r.artifact == artifact_type and (r.is_active or include_draft_rules())
        ]

    def find_matches(
        self, artifact_type: str, rows: list[dict[str, Any]]
    ) -> dict[str, list[BaselineRule]]:
        """Find all matching rules for given rows. Returns {row_key: [rules]}."""
        relevant = self.get_rules_for_artifact(artifact_type)
        if not relevant:
            return {}
        matches: dict[str, list[BaselineRule]] = {}
        for i, row in enumerate(rows):
            row_matches = [r for r in relevant if r.matches(row)]
            if row_matches:
                matches[f"{artifact_type}:{i}"] = row_matches
        return matches


def load_baseline_pack(pack_dir: Path) -> BaselinePack:
    """Load a baseline pack from its directory (manifest + rules file)."""
    from dfp.core.plugins.manifest import PluginKind, load_manifest

    manifest_path = pack_dir / "manifest.yaml"
    manifest = load_manifest(manifest_path)

    if manifest.kind != PluginKind.BASELINE:
        raise ValueError(f"Not a baseline pack: {manifest.id}")

    if manifest.baseline is None:
        raise ValueError(f"Baseline pack {manifest.id} missing baseline section")

    rules_file = pack_dir / manifest.baseline.rules_file
    if not rules_file.exists():
        raise FileNotFoundError(f"Rules file not found: {rules_file}")

    rules_data = yaml.safe_load(rules_file.read_text(encoding="utf-8"))
    rules = []
    for r in rules_data.get("rules", []):
        status = r.get("status", "draft")
        source = tuple(r.get("source") or ())
        rationale = r.get("rationale", "") or ""
        reviewed_by = r.get("reviewed_by")
        validate_rule_policy(r["id"], status, source, rationale, reviewed_by)
        rules.append(
            BaselineRule(
                id=r["id"],
                artifact=r["artifact"],
                description=r.get("description", ""),
                match=r["match"],
                benign_explanation=r["benign_explanation"],
                confidence=r.get("confidence", 1.0),
                metadata=r.get("metadata", {}),
                status=status,
                source=source,
                rationale=rationale,
                reviewed_by=reviewed_by,
            )
        )
    rules = tuple(rules)

    return BaselinePack(
        pack_id=manifest.id,
        version=manifest.version,
        description=manifest.baseline.description or manifest.id,
        rules=rules,
        metadata=rules_data.get("metadata", {}),
    )


def discover_baseline_packs(packs_dir: Path | None = None) -> list[BaselinePack]:
    """Discover all baseline packs in the dfp.packs entry points."""
    from dfp.core.plugins import PluginKind, discover_packs
    from dfp.core.plugins.registry import PluginRegistry

    registry = PluginRegistry.from_packs(discover_packs())
    baseline_entries = registry.by_kind(PluginKind.BASELINE)

    packs = []
    for entry in baseline_entries:
        try:
            pack = load_baseline_pack(entry.directory)
            packs.append(pack)
        except Exception as e:
            # Log but don't fail discovery
            import logging

            logging.getLogger(__name__).warning(
                f"Failed to load baseline pack {entry.manifest.id}: {e}"
            )

    return packs
