"""Plugin discovery. Core never imports a pack: packs register themselves via the `dfp.packs`
entry-point group and hand back directories that contain plugin manifests."""

from __future__ import annotations

import importlib
import os
from dataclasses import dataclass
from importlib.metadata import entry_points
from pathlib import Path
from typing import Any

from dfp.core.plugins.contracts import Extractor
from dfp.core.plugins.manifest import PluginKind, PluginManifest, load_manifest


@dataclass(frozen=True)
class Pack:
    name: str
    plugin_dirs: tuple[Path, ...]


@dataclass(frozen=True)
class PluginEntry:
    manifest: PluginManifest
    directory: Path


def discover_packs() -> list[Pack]:
    """Installed packs (entry points) plus folders listed in DFP_PLUGIN_DIRS (os.pathsep-separated),
    so a plugin can be tried without packaging it."""
    packs: list[Pack] = []
    for ep in entry_points(group="dfp.packs"):
        obj: Any = ep.load()
        packs.append(obj() if callable(obj) else obj)
    extra = [Path(p) for p in os.environ.get("DFP_PLUGIN_DIRS", "").split(os.pathsep) if p]
    if extra:
        packs.append(Pack("env", tuple(extra)))
    return packs


class PluginRegistry:
    def __init__(self, entries: list[PluginEntry]) -> None:
        self._by_id: dict[str, PluginEntry] = {}
        for e in entries:
            if e.manifest.id in self._by_id:
                raise ValueError(f"duplicate plugin id: {e.manifest.id}")
            self._by_id[e.manifest.id] = e

    @classmethod
    def from_dirs(cls, dirs: list[Path]) -> PluginRegistry:
        entries = [
            PluginEntry(load_manifest(mf), mf.parent)
            for d in dirs
            for mf in sorted(Path(d).rglob("manifest.yaml"))
        ]
        return cls(entries)

    @classmethod
    def from_packs(cls, packs: list[Pack]) -> PluginRegistry:
        return cls.from_dirs([d for p in packs for d in p.plugin_dirs])

    def all(self) -> list[PluginEntry]:
        return list(self._by_id.values())

    def get(self, plugin_id: str) -> PluginEntry:
        return self._by_id[plugin_id]

    def by_kind(self, kind: PluginKind) -> list[PluginEntry]:
        return [e for e in self._by_id.values() if e.manifest.kind is kind]

    def extractors_for(
        self, artifact_type: str, evidence_kind: str, *, tier: str | None = None
    ) -> list[PluginEntry]:
        return [
            e
            for e in self.by_kind(PluginKind.EXTRACTOR)
            if artifact_type in e.manifest.provides.artifacts
            and evidence_kind in e.manifest.applies_to
            and (tier is None or e.manifest.tier == tier)
        ]


def load_extractor(manifest: PluginManifest) -> Extractor:
    module_name, _, attr = (manifest.entrypoint or "").partition(":")
    instance = getattr(importlib.import_module(module_name), attr)()
    instance.manifest = manifest
    return instance  # type: ignore[no-any-return]
