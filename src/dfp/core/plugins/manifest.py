"""Plugin manifest: the contract every extractor/signal/hypothesis/etc. declares.

Project rule: a signal or hypothesis is not accepted without at least one positive and one
negative test case.
"""

from __future__ import annotations

from enum import StrEnum
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

_ID = r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$"
_SEMVER = r"^\d+\.\d+\.\d+$"


class ManifestError(ValueError):
    pass


class PluginKind(StrEnum):
    EXTRACTOR = "extractor"
    NORMALIZER = "normalizer"
    SIGNAL = "signal"
    HYPOTHESIS = "hypothesis"
    BASELINE = "baseline"
    EXPORTER = "exporter"
    RENDERER = "renderer"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Requires(_Strict):
    artifacts: list[str] = Field(default_factory=list)
    schema_range: str | None = Field(default=None, alias="schema")

    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class Provides(_Strict):
    artifacts: list[str] = Field(default_factory=list)
    signals: list[str] = Field(default_factory=list)
    findings: list[str] = Field(default_factory=list)
    baselines: list[str] = Field(default_factory=list)


class AttackRef(_Strict):
    technique: str = Field(pattern=r"^T\d{4}(\.\d{3})?$")
    attack_version: str  # always pin: ATT&CK releases change meanings


class SignalSpec(_Strict):
    """How a signal contributes to hypotheses. weight ~ log(P(seen|malicious)/P(seen|benign)).

    Signals in the same `group` are correlated (they describe the same underlying fact) and are
    counted once by the reasoner.

    `baseline_artifact` names the canonical artifact type whose rows the baseline pack should
    match when enriching this signal's hits. It lives on the manifest so `dfp.core` never has to
    know which pack owns which signal (ADR-0028).

    Lifecycle fields (KB-1): status, rationale, references, reviewed_by, weight_basis.
    Enforced for 'stable' status; signals without these fields stay 'draft'.
    """

    weight: float = Field(gt=0)
    group: str
    # Signals above signals: level 1 reads the artifact tables; level N>1 runs after level N-1 and
    # can also read `signal_hits`, `signal_tactics` and `lineage` (see dfp.core.signals.engine).
    level: int = Field(default=1, ge=1, le=3)
    description: str = ""
    baseline_artifact: str | None = Field(
        default=None,
        description="Canonical artifact type for baseline enrichment (e.g. 'memory_region'). "
        "When set, enrich_with_baselines() matches baseline rules against this artifact's rows.",
    )
    confidence: float = Field(
        default=0.5,
        ge=0.0,
        le=1.0,
        description="UNCALIBRATED estimate of how reliable this signal is. 0.5 = no information, "
        "1.0 = fully reliable. Used by the reasoner to discount noisy signals (ADR-0028).",
    )
    # Lifecycle fields (KB-1)
    status: Literal["draft", "experimental", "stable"] = "draft"
    rationale: str = ""
    references: list[str] = Field(default_factory=list)
    reviewed_by: str | None = None
    weight_basis: str = ""  # e.g. "expert_guess", "calibrated:v1.0", "measured:Challenge.raw"


class BaselineSpec(_Strict):
    """A baseline pack declares rules that identify benign/expected behavior.

    Rules match artifact fields and provide benign explanations that signals/hypotheses
    can automatically inject to reduce false positives.
    """

    description: str = ""
    rules_file: str = "rules.yaml"  # relative to pack directory


class HypothesisSpec(_Strict):
    """A hypothesis correlates signals into an attack behavior.

    Lifecycle fields (KB-1): status, rationale, references, reviewed_by, weight_basis.
    Enforced for 'stable' status; hypotheses without these fields stay 'draft'.
    """

    description: str = ""
    status: Literal["draft", "experimental", "stable"] = "draft"
    rationale: str = ""
    references: list[str] = Field(default_factory=list)
    reviewed_by: str | None = None
    weight_basis: str = ""  # e.g. "expert_guess", "calibrated:v1.0", "measured:Challenge.raw"


class TestRefs(_Strict):
    positive: list[str] = Field(default_factory=list)
    negative: list[str] = Field(default_factory=list)


class PluginManifest(_Strict):
    id: str = Field(pattern=_ID)
    kind: PluginKind
    version: str = Field(pattern=_SEMVER)
    requires: Requires = Field(default_factory=Requires)
    provides: Provides = Field(default_factory=Provides)
    attack: list[AttackRef] = Field(default_factory=list)
    tests: TestRefs = Field(default_factory=TestRefs)
    # extractors
    entrypoint: str | None = Field(default=None, pattern=r"^[A-Za-z_][\w.]*:[A-Za-z_]\w*$")
    tier: Literal["triage", "deep"] = "triage"
    applies_to: list[str] = Field(default_factory=list)  # evidence kinds, e.g. ["memory"]
    # signals
    signal: SignalSpec | None = None
    # hypotheses
    hypothesis: HypothesisSpec | None = None
    # baselines
    baseline: BaselineSpec | None = None

    @model_validator(mode="after")
    def _kind_specific_rules(self) -> PluginManifest:
        if self.kind is PluginKind.EXTRACTOR and not self.entrypoint:
            raise ValueError(f"extractor '{self.id}' needs an entrypoint 'module:Class'")
        if self.kind is PluginKind.SIGNAL and self.signal is None:
            raise ValueError(f"signal '{self.id}' needs a 'signal' section (weight, group)")
        if self.kind is PluginKind.HYPOTHESIS and self.hypothesis is None:
            raise ValueError(f"hypothesis '{self.id}' needs a 'hypothesis' section")
        if self.kind is PluginKind.BASELINE and self.baseline is None:
            raise ValueError(f"baseline '{self.id}' needs a 'baseline' section (rules_file)")
        if self.kind in (PluginKind.SIGNAL, PluginKind.HYPOTHESIS):
            if not self.tests.positive or not self.tests.negative:
                raise ValueError(
                    f"{self.kind.value} '{self.id}' needs at least one positive and one "
                    "negative test case"
                )
            # Validate lifecycle fields for experimental/stable
            self._validate_lifecycle_fields()
        return self

    def _validate_lifecycle_fields(self) -> None:
        """Validate lifecycle fields for signals and hypotheses (KB-1)."""
        from dfp.core.baselines.rules import ACTIVE_STATUSES

        if self.kind is PluginKind.SIGNAL and self.signal is not None:
            spec = self.signal
        elif self.kind is PluginKind.HYPOTHESIS and self.hypothesis is not None:
            spec = self.hypothesis
        else:
            return

        status = spec.status
        if status not in ("draft", "experimental", "stable"):
            raise ValueError(
                f"{self.kind.value} '{self.id}': status must be draft/experimental/stable"
            )

        if status in ACTIVE_STATUSES:
            if not spec.references:
                raise ValueError(
                    f"{self.kind.value} '{self.id}': status '{status}' "
                    "requires at least one reference"
                )
            if not spec.rationale.strip():
                raise ValueError(
                    f"{self.kind.value} '{self.id}': status '{status}' requires a rationale"
                )
        if status == "stable" and not spec.reviewed_by:
            raise ValueError(f"{self.kind.value} '{self.id}': status 'stable' requires reviewed_by")


def load_manifest(path: Path | str) -> PluginManifest:
    try:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        return PluginManifest.model_validate(data)
    except (ValidationError, yaml.YAMLError, OSError, TypeError) as exc:
        raise ManifestError(f"invalid manifest {path}: {exc}") from exc
