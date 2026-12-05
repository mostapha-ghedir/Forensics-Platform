"""Hypotheses are data (YAML): which signals support an attack behaviour, and how."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from dfp.core.plugins.manifest import PluginManifest
from dfp.core.plugins.registry import PluginEntry


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RoleSpec(_Strict):
    signal: str
    required: bool = True


class RelationSpec(_Strict):
    kind: Literal["same_entity", "edge"]
    roles: list[str] = Field(min_length=2, max_length=2)
    edge_kind: str | None = None  # for kind=edge, e.g. parent_of
    max_hops: int = Field(default=1, ge=1, le=6)

    @model_validator(mode="after")
    def _edge_needs_kind(self) -> RelationSpec:
        if self.kind == "edge" and not self.edge_kind:
            raise ValueError("edge relation needs edge_kind")
        return self


class VerifySpec(_Strict):
    artifact: str
    params: dict[str, Any] = Field(default_factory=dict)


class HypothesisSpec(_Strict):
    title: str
    description: str = ""
    prior: float  # log-odds before any evidence; negative = unlikely a priori
    synergy: float = Field(default=1.0, ge=0)  # bonus per satisfied relation
    # Optional extra floor for requesting deep extraction. Normally leave it unset: verification
    # is triggered when every required role matched and some role is still unobserved.
    verify_threshold: float | None = None
    roles: dict[str, RoleSpec] = Field(min_length=1)
    relations: list[RelationSpec] = Field(default_factory=list)
    benign_explanations: list[str] = Field(default_factory=list)
    verify: list[VerifySpec] = Field(default_factory=list)
    # Cold-start verification (ADR-0034): request the verify artifacts even when
    # NO role has matched yet. The disk pack needs this: its deep extractors
    # (registry, evtx, MFT, USN, prefetch, ...) produce the very artifacts its
    # signals read, so without a cold start no signal can ever fire and the
    # deepening loop has nothing to react to. Memory hypotheses leave this off:
    # their roles are already observable from triage artifacts.
    cold_start: bool = False

    @model_validator(mode="after")
    def _relations_use_known_roles(self) -> HypothesisSpec:
        for rel in self.relations:
            for r in rel.roles:
                if r not in self.roles:
                    raise ValueError(f"relation references unknown role '{r}'")
        if not any(r.required for r in self.roles.values()):
            raise ValueError("at least one role must be required")
        if len(self.roles) > 1:
            linked = {r for rel in self.relations for r in rel.roles}
            loose = sorted(set(self.roles) - linked)
            if loose:
                raise ValueError(
                    f"roles {loose} are not tied to any other role by a relation: an unrelated "
                    "role would let signals from DIFFERENT entities be combined"
                )
            if len(self._components(self.relations)) > 1:
                raise ValueError("the relations must connect every role into one group")
        return self

    def _components(self, relations) -> list[set[str]]:
        comps: list[set[str]] = [{r} for r in self.roles]
        for rel in relations:
            a = next(c for c in comps if rel.roles[0] in c)
            b = next(c for c in comps if rel.roles[1] in c)
            if a is not b:
                a |= b
                comps.remove(b)
        return comps

    @property
    def assignment_constraints(self) -> list[RelationSpec]:
        """Declared relations PLUS the pairs implied by transitivity of same_entity.

        With A~B and B~C declared, an unassigned optional B must not let A and C land on different
        entities. Only used to constrain which signals may be combined: the score still counts the
        declared relations only, so adding this does not change any score."""
        same = [r for r in self.relations if r.kind == "same_entity"]
        declared = {frozenset(r.roles) for r in self.relations}
        extra: list[RelationSpec] = []
        for comp in self._components(same):
            names = sorted(comp)
            for i, a in enumerate(names):
                for b in names[i + 1 :]:
                    if frozenset((a, b)) not in declared:
                        extra.append(RelationSpec(kind="same_entity", roles=[a, b]))
        return [*self.relations, *extra]


@dataclass(frozen=True)
class Hypothesis:
    manifest: PluginManifest
    spec: HypothesisSpec


def load_hypothesis(entry: PluginEntry) -> Hypothesis:
    path = entry.directory / "hypothesis.yaml"
    try:
        spec = HypothesisSpec.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
    except (ValidationError, yaml.YAMLError, OSError) as exc:
        raise ValueError(f"invalid hypothesis {entry.manifest.id}: {exc}") from exc
    return Hypothesis(entry.manifest, spec)
