import json

import pytest

from dfp.core.case import CustodyError, CustodyLog


def test_chain_verifies(tmp_path):
    log = CustodyLog(tmp_path / "custody.log")
    log.append("a", x=1)
    log.append("b", y="z")
    assert log.verify() == 2
    assert log.entries()[1]["prev_hash"] == log.entries()[0]["hash"]


def test_tampering_with_content_is_detected(tmp_path):
    log = CustodyLog(tmp_path / "custody.log")
    log.append("a", x=1)
    log.append("b")
    lines = log.path.read_text().splitlines()
    first = json.loads(lines[0])
    first["details"]["x"] = 999
    lines[0] = json.dumps(first, sort_keys=True)
    log.path.write_text("\n".join(lines) + "\n")
    with pytest.raises(CustodyError):
        log.verify()


def test_deleting_an_entry_is_detected(tmp_path):
    log = CustodyLog(tmp_path / "custody.log")
    for name in ("a", "b", "c"):
        log.append(name)
    lines = log.path.read_text().splitlines()
    log.path.write_text("\n".join([lines[0], lines[2]]) + "\n")
    with pytest.raises(CustodyError):
        log.verify()
