import sys
from pathlib import Path

import pytest

from dfp.core.case import Case
from dfp.core.pipeline import analyze
from dfp.core.plugins import PluginRegistry, discover_packs
from dfp.memory.extractors import vol3_mapping as mp
from dfp.memory.extractors.vol3_runner import Vol3Error, parse_output, run_plugin

FAKE = Path(__file__).resolve().parents[1] / "helpers" / "fake_vol.py"


@pytest.fixture
def fake_vol(monkeypatch):
    monkeypatch.setenv("DFP_VOL3", f"{sys.executable} {FAKE}")


def test_mapping_conventions():
    assert mp.to_int("0x1f") == 31 and mp.to_int("N/A") is None and mp.to_int(7) == 7
    assert mp.image_path_from_cmdline('"C:\\a b\\x.exe" -k y') == "C:\\a b\\x.exe"
    assert mp.image_path_from_cmdline("C:\\Windows\\System32\\svchost.exe -k netsvcs") == (
        "C:\\Windows\\System32\\svchost.exe"
    )
    assert mp.image_path_from_cmdline("\\SystemRoot\\System32\\smss.exe") is None


def test_region_and_handle_mapping():
    regions = mp.map_regions(
        [
            {
                "PID": 1,
                "Start VPN": "0x10",
                "End VPN": "0x11",
                "Protection": "PAGE_EXECUTE_READWRITE",
                "PrivateMemory": 1,
                "File": "N/A",
                "Offset": 5,
            },
            {
                "PID": 1,
                "Start VPN": "0x20",
                "End VPN": "0x20",
                "Protection": "PAGE_READONLY",
                "PrivateMemory": 0,
                "File": "x",
            },
        ]
    )
    assert len(regions) == 1  # non-executable regions are filtered to bound artifact size
    assert regions[0]["start_addr"] == 0x10000 and regions[0]["end_addr"] == 0x11FFF
    assert regions[0]["is_private"] is True and regions[0]["mapped_file"] is None
    handles = mp.map_handles(
        [
            {"PID": 5, "Type": "Process", "Name": "lsass.exe Pid 710", "GrantedAccess": "0x1fffff"},
            {"PID": 5, "Type": "File", "Name": "x"},
        ]
    )
    assert len(handles) == 1 and handles[0]["target_pid"] == 710


def test_parse_json_children_and_jsonl():
    assert [r["a"] for r in parse_output('[{"a":1,"__children":[{"a":2}]}]')] == [1, 2]
    assert [r["a"] for r in parse_output('{"a":1}\n{"a":2}')] == [1, 2]


def test_evasion_mapping_defensive():
    # Mappings must not crash on odd/missing fields (UNVERIFIED real conventions).
    assert mp.map_malfind([{"PID": 7, "Protection": "PAGE_EXECUTE_READWRITE", "Start VPN": "0x1"}])
    assert mp.map_hollowprocesses([{"PID": 7, "Process": "x.exe", "Notes": "h"}])
    assert mp.map_suspicious_threads([{"PID": 7, "TID": 2}])
    assert mp.map_processghosting([{"PID": 7, "Process": "x.exe"}])


def test_runner_reports_vol_failure_clearly(fake_vol, tmp_path):
    with pytest.raises(Vol3Error, match="failed"):
        run_plugin(str(tmp_path / "broken.raw"), "windows.pslist.PsList", out_dir=tmp_path / "o")
    with pytest.raises(Vol3Error):
        run_plugin(str(tmp_path / "x.raw"), "windows.nosuch.Plugin", out_dir=tmp_path / "o")


def test_end_to_end_memory_evidence_through_the_real_extractors(fake_vol, tmp_path, case_root):
    image = tmp_path / "mem" / "host.raw"
    image.parent.mkdir()
    image.write_bytes(b"not a real image" * 1000)  # only the fake vol reads it
    case = Case.init(case_root, "vol3-fake")
    rec = case.register_evidence(image, "memory", background=False)
    res = analyze(
        case, rec.fingerprint, PluginRegistry.from_packs(discover_packs()), extractor_timeout=120
    )
    ids = {f.hypothesis_id for f in res.findings}
    assert "memory.masqueraded_svchost" in ids
    f = next(f for f in res.findings if f.hypothesis_id == "memory.masqueraded_svchost")
    assert f.severity == "high"
    assert {c["role"] for c in f.chain} >= {"lineage", "network", "injected"}
    # no YARA rules are configured: reported as SKIPPED (not configured), never as a failure
    assert "memory.yara_extractor" in res.skipped
    assert "memory.yara_extractor" not in res.failures
    assert any(e["action"] == "extractor_skipped" for e in case.custody.entries())
    assert any(e["action"] == "extractor_failed" for e in case.custody.entries())
    case.custody.verify()


def _two_rows(pid, name):
    """psxview's real shape: two complementary rows per process (virtual / physical offset)."""
    return [
        {
            "PID": pid,
            "Name": name,
            "pslist": "True",
            "psscan": "False",
            "csrss": "True",
            "thrdscan": "True",
        },
        {
            "PID": pid,
            "Name": name,
            "pslist": "False",
            "psscan": "True",
            "csrss": "False",
            "thrdscan": "False",
        },
    ]


def test_psxview_rows_are_merged_per_process_not_judged_one_by_one():
    """Regression: judged row by row, every process of a real image looked 'hidden' (53 of 53)."""
    out = mp.map_psxview(_two_rows(480, "services.exe") + _two_rows(496, "lsass.exe"))
    assert len(out) == 2  # one row per process, not two
    for row in out:
        assert (row["pslist"], row["psscan"], row["thrdscan"]) == (True, True, True)


def test_psxview_keeps_a_really_unlinked_process_visible_to_the_signal():
    out = mp.map_psxview(
        [
            {
                "PID": 7,
                "Name": "h.exe",
                "pslist": "False",
                "psscan": "True",
                "csrss": "True",
                "thrdscan": "True",
            }
        ]
    )
    assert out[0]["pslist"] is False and out[0]["psscan"] is True
