"""Baseline registry: loads and provides access to baseline packs for signals/hypotheses."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from dfp.core.baselines.rules import (
    BaselinePack,
    BaselineRule,
    discover_baseline_packs,
    load_baseline_pack,
)

log = logging.getLogger(__name__)


class BaselineRegistry:
    """Registry of loaded baseline packs. Thread-safe for read access."""

    def __init__(self) -> None:
        self._packs: dict[str, BaselinePack] = {}
        self._rules_by_artifact: dict[str, list[BaselineRule]] = {}

    def load_all(self, packs_dir: Path | None = None) -> None:
        """Discover and load all baseline packs."""
        self._packs.clear()
        self._rules_by_artifact.clear()

        for pack in discover_baseline_packs(packs_dir):
            self._packs[pack.pack_id] = pack
            for rule in pack.rules:
                self._rules_by_artifact.setdefault(rule.artifact, []).append(rule)
            log.info(
                f"Loaded baseline pack: {pack.pack_id} v{pack.version} ({len(pack.rules)} rules)"
            )

    def load_pack(self, pack_dir: Path) -> BaselinePack:
        """Load a single baseline pack from directory."""
        pack = load_baseline_pack(pack_dir)
        self._packs[pack.pack_id] = pack
        for rule in pack.rules:
            self._rules_by_artifact.setdefault(rule.artifact, []).append(rule)
        return pack

    def get_pack(self, pack_id: str) -> BaselinePack | None:
        return self._packs.get(pack_id)

    def get_all_packs(self) -> list[BaselinePack]:
        return list(self._packs.values())

    def get_rules_for_artifact(self, artifact_type: str) -> list[BaselineRule]:
        return self._rules_by_artifact.get(artifact_type, [])

    def find_matches(
        self, artifact_type: str, rows: list[dict[str, Any]]
    ) -> dict[str, list[BaselineRule]]:
        """Find all matching baseline rules for given rows.

        Returns dict of {row_key: [matching_rules]}.
        """
        rules = self.get_rules_for_artifact(artifact_type)
        if not rules:
            return {}

        matches: dict[str, list[BaselineRule]] = {}
        for i, row in enumerate(rows):
            row_matches = [r for r in rules if r.matches(row)]
            if row_matches:
                matches[f"{artifact_type}:{i}"] = row_matches
        return matches

    def get_benign_explanations(
        self, artifact_type: str, rows: list[dict[str, Any]]
    ) -> dict[str, list[str]]:
        """Get benign explanations for matching rows.

        Returns dict of {row_key: [benign_explanations]}.
        """
        matches = self.find_matches(artifact_type, rows)
        explanations: dict[str, list[str]] = {}
        for key, rules in matches.items():
            explanations[key] = [r.benign_explanation for r in rules]
        return explanations


# Global registry instance
_registry: BaselineRegistry | None = None


def get_baseline_registry() -> BaselineRegistry:
    """Get the global baseline registry (lazy-loaded)."""
    global _registry
    if _registry is None:
        _registry = BaselineRegistry()
        _registry.load_all()
    return _registry


def reset_baseline_registry() -> None:
    """Reset the global registry (for testing)."""
    global _registry
    _registry = None
