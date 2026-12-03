import hashlib

import pytest

from dfp.core.case import Case, CaseError, EvidenceChanged


def test_init_and_open(case_root):
    Case.init(case_root, "demo")
    case = Case.open(case_root)
    assert case.meta()["name"] == "demo"
    assert (case_root / "artifacts").is_dir()
    assert case.custody.verify() == 1


def test_init_refuses_non_empty_folder(case_root):
    case_root.mkdir()
    (case_root / "x").write_text("x")
    with pytest.raises(CaseError):
        Case.init(case_root, "demo")


def test_register_sync_computes_authoritative_hash(case_root, evidence_file):
    case = Case.init(case_root, "demo")
    rec = case.register_evidence(evidence_file, "memory", background=False)
    assert rec.sha256 == hashlib.sha256(evidence_file.read_bytes()).hexdigest()
    assert rec.evidence_id == f"sha256:{rec.sha256}"
    actions = [e["action"] for e in case.custody.entries()]
    assert actions == ["case_created", "evidence_registered", "evidence_hashed"]
    case.custody.verify()


def test_register_background_returns_provisional_then_hash(case_root, evidence_file):
    case = Case.init(case_root, "demo")
    rec = case.register_evidence(evidence_file, "memory", background=True)
    assert rec.sha256 is None
    assert rec.evidence_id.startswith("fp:")
    case.wait_hashes()
    final = case.get_evidence(rec.fingerprint)
    assert final.sha256 == hashlib.sha256(evidence_file.read_bytes()).hexdigest()
    case.close()


def test_registering_twice_is_idempotent(case_root, evidence_file):
    case = Case.init(case_root, "demo")
    a = case.register_evidence(evidence_file, "memory", background=False)
    b = case.register_evidence(evidence_file, "memory", background=False)
    assert a.fingerprint == b.fingerprint
    assert len(case.list_evidence()) == 1


def test_evidence_inside_case_folder_is_rejected(case_root):
    case = Case.init(case_root, "demo")
    inside = case_root / "artifacts" / "x.raw"
    inside.write_bytes(b"data")
    with pytest.raises(CaseError):
        case.register_evidence(inside, "memory")


def test_evidence_is_never_modified(case_root, evidence_file):
    before = (
        evidence_file.stat().st_size,
        evidence_file.stat().st_mtime_ns,
        hashlib.sha256(evidence_file.read_bytes()).hexdigest(),
    )
    case = Case.init(case_root, "demo")
    case.register_evidence(evidence_file, "memory", background=False)
    after = (
        evidence_file.stat().st_size,
        evidence_file.stat().st_mtime_ns,
        hashlib.sha256(evidence_file.read_bytes()).hexdigest(),
    )
    assert before == after


def test_verify_detects_changed_evidence(case_root, evidence_file):
    case = Case.init(case_root, "demo")
    rec = case.register_evidence(evidence_file, "memory", background=False)
    case.verify_evidence(rec.fingerprint)
    with evidence_file.open("ab") as fh:
        fh.write(b"tamper")
    with pytest.raises(EvidenceChanged):
        case.verify_evidence(rec.fingerprint)
    assert case.custody.entries()[-1]["action"] == "evidence_check_failed"
    case.custody.verify()


def test_missing_evidence_is_reported(case_root, evidence_file):
    case = Case.init(case_root, "demo")
    rec = case.register_evidence(evidence_file, "memory", background=False)
    evidence_file.unlink()
    with pytest.raises(EvidenceChanged):
        case.verify_evidence(rec.fingerprint)
