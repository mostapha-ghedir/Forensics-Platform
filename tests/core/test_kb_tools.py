"""The audit tools must stay alive: a gate nobody tests silently rots."""

import importlib.util
import sys
from pathlib import Path

import duckdb

ROOT = Path(__file__).resolve().parents[2]


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _case_db(path: Path, n_proc: int, flagged: int, hits_each: int = 1) -> None:
    con = duckdb.connect(str(path / "analysis.duckdb"))
    con.execute("create table nodes (kind varchar, entity_id varchar)")
    con.execute("create table signals (signal_id varchar, entity_id varchar)")
    for i in range(n_proc):
        con.execute("insert into nodes values ('process', ?)", [f"p{i}"])
    for i in range(flagged):
        for _ in range(hits_each):
            con.execute("insert into signals values ('s.noisy', ?)", [f"p{i}"])
    con.close()


def test_firing_audit_catches_a_signal_that_flags_every_process(tmp_path):
    """The psxview bug: 53 of 53 processes flagged. Unit tests could not see it; this can."""
    _case_db(tmp_path, n_proc=53, flagged=53, hits_each=2)
    errors, warns, _ = _load("kb_report").firing_audit(tmp_path)
    assert any("almost certainly a bug" in e for e in errors)
    assert any("duplicated rows" in w for w in warns)


def test_firing_audit_accepts_a_selective_signal(tmp_path):
    _case_db(tmp_path, n_proc=53, flagged=2)
    errors, warns, _ = _load("kb_report").firing_audit(tmp_path)
    assert errors == [] and warns == []


def test_static_kb_audit_is_clean_for_the_shipped_knowledge_base():
    from dfp.core.plugins import PluginRegistry, discover_packs

    errors, _ = _load("kb_report").static_audit(PluginRegistry.from_packs(discover_packs()))
    assert errors == []


def test_release_gates_that_do_not_need_a_slow_run():
    rc = _load("release_check")
    assert rc.gate_security_scan().status == "PASS"
    assert rc.gate_changelog().status == "PASS"
    assert rc.gate_hygiene().status == "PASS"
