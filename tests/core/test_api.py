import time

import pytest
from fastapi.testclient import TestClient

from dfp.api.app import create_app
from dfp.core.case import Case
from tests.helpers.scenarios import BASE_PROCS, write_scenario

TOKEN = "t0ken"
H = {"x-dfp-token": TOKEN}


@pytest.fixture
def client(tmp_path, case_root):
    case = Case.init(case_root, "api demo")
    ev = write_scenario(
        tmp_path / "e.json",
        processes=BASE_PROCS
        + [
            {
                "pid": 900,
                "ppid": 4,
                "name": "explorer.exe",
                "create_time": "2026-01-01T00:01:00Z",
                "eprocess_addr": 5,
            },
            {
                "pid": 1234,
                "ppid": 900,
                "name": "svchost.exe",
                "create_time": "2026-01-01T00:02:00Z",
                "eprocess_addr": 6,
            },
        ],
        connections=[
            {
                "owner_pid": 1234,
                "protocol": "TCPv4",
                "remote_addr": "203.0.113.9",
                "remote_port": 8443,
                "state": "ESTABLISHED",
            }
        ],
    )
    # synthetic scenarios are test fixtures: registered here, never through the product's API
    c_key = case.register_evidence(ev, "synthetic", background=False).cache_key
    c = TestClient(create_app(case_root, TOKEN), base_url="http://127.0.0.1")
    c.evidence_path = str(ev)
    c.evidence_key = c_key
    return c


def test_requires_token(client):
    assert client.get("/api/case").status_code == 401
    assert client.get("/api/case", headers={"x-dfp-token": "nope"}).status_code == 401
    assert client.get("/api/case", headers=H).status_code == 200


def test_rejects_foreign_host_header_dns_rebinding(client):
    r = client.get("/api/case", headers={**H, "host": "evil.example.com"})
    assert r.status_code == 400


def test_ui_is_public_but_has_strict_csp(client):
    r = client.get("/")
    assert r.status_code == 200 and "default-src 'self'" in r.headers["content-security-policy"]
    assert "innerHTML" not in client.get("/ui/app.js").text


def test_product_api_only_accepts_real_evidence_kinds(client):
    r = client.post(
        "/api/evidence", headers=H, json={"path": client.evidence_path, "kind": "synthetic"}
    )
    assert r.status_code == 422  # the site never offers fixture kinds


def test_full_flow_analyze_read(client):
    key = client.evidence_key
    assert client.post("/api/analyze", headers=H, json={"evidence": key}).status_code == 202
    for _ in range(100):
        st = client.get("/api/jobs/current", headers=H).json()
        if st["status"] != "running":
            break
        time.sleep(0.2)
    assert st["status"] == "done", st
    fs = client.get(f"/api/evidence/{key}/findings", headers=H).json()
    assert any(f["hypothesis_id"] == "memory.masqueraded_svchost" for f in fs)
    assert client.get(f"/api/evidence/{key}/tree", headers=H).json()
    assert client.get(f"/api/evidence/{key}/signals", headers=H).json()
    rep = client.get(f"/api/evidence/{key}/report?lang=ar", headers=H)
    assert rep.status_code == 200 and "dir='rtl'" in rep.text
    assert client.get("/api/custody", headers=H).json()[-1]["action"] == "analysis_completed"


def test_bad_inputs(client):
    assert (
        client.post(
            "/api/evidence", headers=H, json={"path": "/definitely/not/here", "kind": "memory"}
        ).status_code
        == 400
    )
    assert client.get("/api/evidence/unknownkey/findings", headers=H).status_code == 404


def test_failed_extractors_are_reported_not_hidden(tmp_path, case_root):
    """A non-image file registered as memory makes the Volatility extractors fail.
    The job must say so, otherwise 'no findings' would look like a clean result."""
    case = Case.init(case_root, "fail demo")
    junk = tmp_path / "junk.raw"
    junk.write_bytes(b"x" * 5000)
    key = case.register_evidence(junk, "memory", background=False).cache_key
    c = TestClient(create_app(case_root, TOKEN), base_url="http://127.0.0.1")
    c.post("/api/analyze", headers=H, json={"evidence": key, "extractor_timeout": 30})
    for _ in range(600):  # up to 120s
        st = c.get("/api/jobs/current", headers=H).json()
        if st["status"] != "running":
            break
        time.sleep(0.2)
    assert st["status"] == "done" and st["findings"] == 0
    assert any(k.startswith("memory.vol3_") for k in st["failures"]), st
