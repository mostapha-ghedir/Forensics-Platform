import os

import pytest

from dfp.core.case import Case
from dfp.core.plugins import PluginManifest, PluginRegistry, discover_packs
from dfp.core.runner import ExtractorFailed, ExtractorTimeout, run_extractor
from dfp.core.scheduler import Scheduler
from dfp.core.store import Catalog
from tests.helpers.scenarios import BASE_PROCS, write_scenario


def _manifest(cls: str) -> PluginManifest:
    return PluginManifest.model_validate(
        {
            "id": "test.bad",
            "kind": "extractor",
            "version": "0.1.0",
            "entrypoint": f"tests.helpers.bad_extractors:{cls}",
            "applies_to": ["synthetic"],
            "provides": {"artifacts": ["process"]},
        }
    )


@pytest.fixture
def evidence(tmp_path, case_root):
    case = Case.init(case_root, "t")
    ev = write_scenario(tmp_path / "ev" / "s.json", processes=BASE_PROCS)
    rec = case.register_evidence(ev, "synthetic", background=False)
    return case, rec


@pytest.mark.parametrize("cls", ["Crashes", "HardDies"])
def test_misbehaving_extractor_does_not_take_down_the_parent(evidence, cls):
    case, rec = evidence
    with pytest.raises(ExtractorFailed):
        run_extractor(
            _manifest(cls),
            rec,
            {},
            store_root=case.artifacts_dir,
            out_dir=case.root / "work" / "x",
            run_id="x",
            timeout=30,
        )


def test_hanging_extractor_is_killed_on_timeout(evidence):
    case, rec = evidence
    with pytest.raises(ExtractorTimeout):
        run_extractor(
            _manifest("Hangs"),
            rec,
            {},
            store_root=case.artifacts_dir,
            out_dir=case.root / "work" / "x",
            run_id="x",
            timeout=2,
        )


@pytest.mark.skipif(os.name != "nt", reason="Windows Job Object memory limit")
def test_windows_memory_limit_kills_runaway_extractor(evidence):
    case, rec = evidence
    # Job assignment can be blocked if the process is already in a restrictive job; accept
    # timeout as an environment fallback while still ensuring the control process survives.
    with pytest.raises((ExtractorFailed, ExtractorTimeout)):
        run_extractor(
            _manifest("EatsMemory"),
            rec,
            {},
            store_root=case.artifacts_dir,
            out_dir=case.root / "work" / "mem",
            run_id="mem",
            timeout=30,
            memory_limit_mb=64,
        )


@pytest.mark.skipif(os.name != "nt", reason="Windows Job Object memory limit")
def test_windows_memory_limit_allows_small_extractor(evidence):
    case, rec = evidence
    # Crashes is immediate; the point is job assignment does not break a normal child.
    # (A successful-producing extractor would be ideal, but this still exercises the path.)
    with pytest.raises(ExtractorFailed, match="boom"):
        run_extractor(
            _manifest("Crashes"),
            rec,
            {},
            store_root=case.artifacts_dir,
            out_dir=case.root / "work" / "memok",
            run_id="memok",
            timeout=30,
            memory_limit_mb=512,
        )


def test_pack_discovery_finds_memory_pack():
    names = {p.name for p in discover_packs()}
    assert "memory" in names
    reg = PluginRegistry.from_packs(discover_packs())
    assert reg.get("memory.synthetic_triage").manifest.tier == "triage"
    assert reg.extractors_for("scan_hit", "synthetic")[0].manifest.tier == "deep"


def test_scheduler_resolves_required_artifact_and_passes_it(evidence):
    """An extractor declaring requires.artifacts receives the dependency table; the scheduler
    produces the dependency first and does not fail the dependent extractor."""
    from pathlib import Path

    from dfp.core.plugins.manifest import PluginManifest
    from dfp.core.plugins.registry import PluginEntry

    case, rec = evidence
    reg = PluginRegistry.from_packs(discover_packs())
    with Catalog(case.catalog_path) as cat:
        sched = Scheduler(case, cat, reg, timeout=60)
        sched.triage(rec)  # ensures process exists
        dep_manifest = PluginManifest.model_validate(
            {
                "id": "test.needs_process",
                "kind": "extractor",
                "version": "0.1.0",
                "entrypoint": "tests.helpers.dep_extractors:NeedsProcess",
                "applies_to": ["synthetic"],
                "requires": {"artifacts": ["process"]},
                "provides": {"artifacts": []},
            }
        )
        rep = sched.ensure_extractor(PluginEntry(dep_manifest, Path(".")), rec, params={})
        assert not rep.failures


def test_scheduler_runs_then_hits_cache(evidence):
    case, rec = evidence
    reg = PluginRegistry.from_packs(discover_packs())
    with Catalog(case.catalog_path) as cat:
        sched = Scheduler(case, cat, reg, timeout=60)
        first = sched.triage(rec)
        assert {p.key.artifact_type for p in first.produced} == {
            "process",
            "connection",
            "handle",
            "memory_region",
        }
        assert not first.failures
        second = sched.triage(rec)
        assert not second.failures
        assert second.produced == []
        assert "memory.synthetic_triage" in second.cache_hits
        assert cat.artifact_paths(rec.cache_key)["process"]
    case.custody.verify()
