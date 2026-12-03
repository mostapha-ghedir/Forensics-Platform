import pytest

from dfp.core.case import Case
from dfp.core.pipeline import analyze, load_findings
from dfp.core.plugins import PluginRegistry, discover_packs
from dfp.core.store import Catalog
from tests.helpers.scenarios import BASE_PROCS, write_scenario

INJECTED = {
    "pid": 1500,
    "ppid": 4,
    "name": "app.exe",
    "create_time": "2026-01-01T01:00:00Z",
    "eprocess_addr": 20000,
}
RWX = {
    "owner_pid": 1500,
    "start_addr": 65536,
    "end_addr": 69632,
    "protection": "PAGE_EXECUTE_READWRITE",
    "is_private": True,
}
CONN = {
    "owner_pid": 1500,
    "protocol": "TCPv4",
    "remote_addr": "203.0.113.9",
    "remote_port": 443,
    "state": "ESTABLISHED",
}
REG = PluginRegistry.from_packs(discover_packs())


def _run(tmp_path, case_root, **parts):
    case = Case.init(case_root, "t")
    ev = write_scenario(tmp_path / "ev.json", **parts)
    rec = case.register_evidence(ev, "synthetic", background=False)
    return case, analyze(case, rec.fingerprint, REG, extractor_timeout=60)


def test_deep_verification_turns_a_weak_hypothesis_into_a_high_finding(tmp_path, case_root):
    case, res = _run(
        tmp_path,
        case_root,
        processes=BASE_PROCS + [INJECTED],
        regions=[RWX],
        connections=[CONN],
        deep={"scan_hits": [{"owner_pid": 1500, "rule": "demo_beacon_config", "offset": 65600}]},
    )
    assert res.rounds == 1 and not res.failures
    f = next(f for f in res.findings if f.hypothesis_id == "memory.injection_outbound_c2")
    assert f.severity == "high" and f.score == pytest.approx(4.8)
    assert any(c["signal_id"] == "memory.yara_hit_in_process" for c in f.chain)
    assert f.benign and f.attack[0]["attack_version"] == "20.0"
    with Catalog(case.catalog_path, read_only=True) as cat:
        stored = load_findings(cat, res.evidence_key)
    assert stored[0]["chain"] and stored[0]["severity"] == "high"
    case.custody.verify()


def test_jit_like_process_is_verified_then_dropped(tmp_path, case_root):
    chrome = {**INJECTED, "name": "chrome.exe"}
    _, res = _run(
        tmp_path,
        case_root,
        processes=BASE_PROCS + [chrome],
        regions=[RWX],
        connections=[CONN],
        deep={"scan_hits": []},
    )
    assert res.rounds == 1  # the weak hypothesis DID ask for a deeper look...
    assert not [f for f in res.findings if f.hypothesis_id == "memory.injection_outbound_c2"]


def test_clean_system_has_no_findings_and_no_verification(tmp_path, case_root):
    _, res = _run(tmp_path, case_root, processes=BASE_PROCS)
    assert res.findings == [] and res.rounds == 0


def test_second_run_uses_the_cache(tmp_path, case_root):
    case, first = _run(
        tmp_path,
        case_root,
        processes=BASE_PROCS + [INJECTED],
        regions=[RWX],
        connections=[CONN],
        deep={"scan_hits": []},
    )
    again = analyze(case, first.evidence_key, REG, extractor_timeout=60)
    ran = [e for e in case.custody.entries() if e["action"] == "extractor_ran"]
    assert len(ran) == 2  # triage once + scan once, never repeated
    assert [f.score for f in again.findings] == [f.score for f in first.findings]


def test_lowering_a_weight_does_not_disable_verification(tmp_path, case_root):
    """Regression for the weights/verify_threshold coupling: with the RWX weight cut from 1.5 to
    0.5 the triage score is -0.7, yet the deeper scan must still run and confirm the attack."""
    from dfp.core.plugins import PluginEntry, PluginKind
    from dfp.core.plugins.manifest import SignalSpec

    entries = []
    for e in REG.all():
        if e.manifest.id == "memory.rwx_private_region":
            spec = SignalSpec(weight=0.5, group=e.manifest.signal.group)
            e = PluginEntry(e.manifest.model_copy(update={"signal": spec}), e.directory)
        entries.append(e)
    registry = PluginRegistry(entries)
    assert registry.by_kind(PluginKind.SIGNAL)
    case = Case.init(case_root, "t")
    ev = write_scenario(
        tmp_path / "ev.json",
        processes=BASE_PROCS + [INJECTED],
        regions=[RWX],
        connections=[CONN],
        deep={"scan_hits": [{"owner_pid": 1500, "rule": "demo_beacon_config", "offset": 65600}]},
    )
    rec = case.register_evidence(ev, "synthetic", background=False)
    res = analyze(case, rec.fingerprint, registry, extractor_timeout=60)
    f = next(f for f in res.findings if f.hypothesis_id == "memory.injection_outbound_c2")
    assert res.rounds == 1 and f.severity == "medium" and f.score == pytest.approx(3.8)
