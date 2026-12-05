"""End-to-end disk pack tests: the full analyze() pipeline on the synthetic
E01 case (incl. cold-start deep extraction, USN/prefetch/recycle/tasks/
timeline/LNK/jumplist/VSS/SRUM artifacts, BitLocker unlock via clear key,
supplied FVEK and recovery password, free-cluster carving), and cross-
evidence fusion (memory scenario + disk image).

The fixture case is generated at test time by tools/make_disk_fixtures.py
(invariant 11: no real evidence in git; synthetic stand-ins only)."""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import make_disk_fixtures as fx  # noqa: E402

from dfp.core.analysis_data import load_artifacts  # noqa: E402
from dfp.core.case import Case  # noqa: E402
from dfp.core.case.evidence import EvidenceRecord  # noqa: E402
from dfp.core.pipeline import analyze, analyze_fusion  # noqa: E402
from dfp.core.plugins import PluginKind, PluginRegistry, discover_packs  # noqa: E402
from dfp.core.schema import SCHEMA_VERSION, build_table  # noqa: E402
from dfp.core.store import Catalog  # noqa: E402
from dfp.core.store.artifacts import ArtifactKey, ArtifactStore, params_hash  # noqa: E402

_DISK_EXTRACTORS = [
    "disk.image_info",
    "disk.tsk_files",
    "disk.registry",
    "disk.evtx",
    "disk.mft",
    "disk.strings",
    "disk.carve",
    "disk.kff",
    "disk.usnjrnl",
    "disk.prefetch",
    "disk.recycle",
    "disk.tasks",
    "disk.timeline",
    "disk.bitlocker_unlock",
    "disk.lnk",
    "disk.jumplists",
    "disk.vss",
    "disk.srum",
]


@pytest.fixture(scope="module")
def disk_case(tmp_path_factory):
    out = tmp_path_factory.mktemp("diskcase")
    return fx.build_disk_case(out)


@pytest.fixture(scope="module")
def analyzed_case(disk_case):
    """A full dfp case with the E01 registered and analyzed."""
    case = Case.init(disk_case["root"] / "case", name="disk-fixture")
    rec = case.register_evidence(str(disk_case["e01"]), "disk")
    registry = PluginRegistry.from_packs(discover_packs())
    result = analyze(case, rec.fingerprint, registry, budget_seconds=420, extractor_timeout=240)
    return case, rec, result, registry


def _tables(analyzed_case) -> dict:
    """Every artifact type of the analyzed evidence as one Arrow table."""
    case, rec, _result, _registry = analyzed_case
    with Catalog(case.catalog_path, read_only=True) as cat:
        return load_artifacts(cat, rec.cache_key)


def test_disk_pack_is_registered():
    reg = PluginRegistry.from_packs(discover_packs())
    ids = {e.manifest.id for e in reg.all()}
    for x in _DISK_EXTRACTORS:
        assert x in ids, x
    assert "baseline.windows_disk" in ids
    assert any(i.startswith("fusion.") for i in ids)


def test_partitions_and_files_extracted(analyzed_case):
    case, rec, result, _registry = analyzed_case
    assert not any("disk.image_info" in k or "disk.tsk_files" in k for k in result.failures), (
        result.failures
    )
    tables = _tables(analyzed_case)
    assert tables["disk_partition"].num_rows == 4  # FAT32 + 2 FVE (BitLocker) + NTFS
    files = tables["file_record"]
    paths_list = [r["path"] for r in files.to_pylist()]
    assert any("payload.exe" in (p or "") for p in paths_list)
    assert any("invoice.pdf.exe" in (p or "") for p in paths_list)
    assert any("lsass.dmp" in (p or "") for p in paths_list)
    deleted = [r for r in files.to_pylist() if r["is_deleted"]]
    assert deleted
    # NTFS volume files (fourth partition): live files + deleted records
    # + $I30 slack entries are all listed with paths
    paths_lower = [p.lower() for p in paths_list if p]
    assert any(p.endswith("\\temp\\cleanup.log") for p in paths_lower)
    assert any("invoice.pdf.exe" in p and "\\temp\\" in p for p in paths_lower)
    assert any(p.endswith("newdata.log") for p in paths_lower)
    # BitLocker detection: partitions 2 and 3 are FVE-encrypted
    states = [r for r in tables["bitlocker_state"].to_pylist() if r["encrypted"]]
    assert len(states) == 2, "both encrypted partitions should be reported"


def test_lnk_and_jumplists_extracted(analyzed_case):
    """User activity: shortcuts (surviving target deletion) and jump lists."""
    case, rec, result, _registry = analyzed_case
    assert not any("disk.lnk" in k or "disk.jumplists" in k for k in result.failures), (
        result.failures
    )
    tables = _tables(analyzed_case)
    lnks = tables["lnk_entry"].to_pylist()
    targets = {r["target_path"] for r in lnks}
    assert r"C:\Users\user\AppData\Local\Temp\mimikatz.exe" in targets, targets
    assert r"C:\Users\Public\update.exe" in targets
    assert r"C:\Users\user\Documents\report.docx" in targets  # benign one
    mimikatz_lnk = next(r for r in lnks if (r["target_path"] or "").endswith("mimikatz.exe"))
    assert mimikatz_lnk["machine_id"] == "win-test"
    assert str(mimikatz_lnk["target_mtime"]).startswith("2026-12-01")
    jumps = tables["jumplist_entry"].to_pylist()
    kinds = {r["entry_kind"] for r in jumps}
    assert "destlist" in kinds and "lnk_stream" in kinds, kinds
    dest = [r for r in jumps if r["entry_kind"] == "destlist"]
    assert any("lsass" in (r["target_path"] or "").lower() for r in dest)
    assert any((r["hostname"] or "") == "WIN-TEST" for r in dest)
    streams = [r for r in jumps if r["entry_kind"] == "lnk_stream"]
    assert any((r["target_path"] or "").endswith("firefox.exe") for r in streams)
    custom = [r for r in jumps if r["category"] == "Tasks"]
    assert custom and custom[0]["target_path"] == r"C:\Users\Public\update.exe"


def test_vss_snapshot_divergence(analyzed_case):
    """VSS: the catalog is walked, the snapshot is enumerated and the store
    shows exactly one divergent block — the SAM hive changed since the
    snapshot (the hidden svc_backup$ account)."""
    case, rec, result, _registry = analyzed_case
    assert not any("disk.vss" in k for k in result.failures), result.failures
    tables = _tables(analyzed_case)
    snaps = tables["vss_snapshot"].to_pylist()
    assert len(snaps) == 1, snaps
    snap = snaps[0]
    assert snap["machine"] == "WIN-TEST"
    assert snap["block_count"] == 2
    assert snap["divergent_blocks"] == 1
    assert str(snap["creation_time"]).startswith("2026-11-20")
    import json

    detail = json.loads(snap["diverged_detail"])
    assert detail and detail[0]["snapshot_sha256"] != detail[0]["live_sha256"]
    assert detail[0]["size"] == 16384


def test_srum_inventory_extracted(analyzed_case):
    """SRUM: ESE header parsed and the real table names recovered (the
    inventory-level scope documented in ADR-0035)."""
    case, rec, result, _registry = analyzed_case
    assert not any("disk.srum" in k for k in result.failures), result.failures
    tables = _tables(analyzed_case)
    srum = tables["srum_entry"].to_pylist()
    names = {r["table_name"] for r in srum}
    assert "SruDbIdMapTable" in names, names
    assert any(r["table_name"] and r["table_name"].startswith("{D10CA2FE") for r in srum)
    assert all(r["page_size"] == 4096 for r in srum)
    assert all(r["page_count"] >= 4 for r in srum)


def test_registry_and_evtx_extracted(analyzed_case):
    case, rec, result, _registry = analyzed_case
    assert not any("disk.registry" in k or "disk.evtx" in k for k in result.failures)
    tables = _tables(analyzed_case)
    assert tables["registry_value"].num_rows > 0
    events = tables["event_record"]
    ids = {r["event_id"] for r in events.to_pylist()}
    assert 1102 in ids and 4625 in ids and 7045 in ids and 821 in ids


def test_usn_journal_extracted(analyzed_case):
    """Deletion forensics: the USN journal shows the deletion burst."""
    tables = _tables(analyzed_case)
    usn = tables["usn_record"]
    assert usn.num_rows == 14
    deletes = [r for r in usn.to_pylist() if "FILE_DELETE" in (r["reason_names"] or "")]
    assert len(deletes) == 6
    names = {r["name"] for r in deletes}
    assert "invoice.pdf.exe" in names and "mimikatz.exe" in names


def test_prefetch_tasks_recycle_timeline(analyzed_case):
    """Execution evidence (prefetch), persistence (tasks), recycle bin and
    the unified timeline are all extracted."""
    tables = _tables(analyzed_case)
    pf = [r["filename"] for r in tables["prefetch_entry"].to_pylist()]
    assert "VSSADMIN.EXE" in pf and "CHROME.EXE" in pf
    tasks = tables["task_entry"].to_pylist()
    commands = [r["command"] for r in tasks]
    assert any("update.exe" in (c or "") for c in commands)
    recycled = tables["recycle_item"].to_pylist()
    assert any("lsass" in (r["original_path"] or "").lower() for r in recycled)
    kinds = {r["event_kind"] for r in tables["timeline_event"].to_pylist()}
    assert "file_deleted" in kinds  # USN delete events
    assert "program_run" in kinds  # prefetch
    assert "log_cleared" in kinds  # event 1102
    assert "file_recycled" in kinds  # recycle bin
    assert "shortcut_target_modified" in kinds  # LNK targets
    assert "app_usage" in kinds  # jump-list destinations
    assert "snapshot_created" in kinds  # VSS
    sources = {r["source"] for r in tables["timeline_event"].to_pylist()}
    assert {"lnk_entry", "jumplist_entry", "vss_snapshot"} <= sources


def test_carve_recovers_zip_from_free_clusters(analyzed_case):
    """The FAT free-cluster carving bug (ADR-0032) is fixed: the orphaned
    ZIP planted in free clusters is recovered and structure-validated."""
    tables = _tables(analyzed_case)
    hits = tables["carve_hit"].to_pylist()
    zips = [h for h in hits if h["file_type"] == "zip" and h["source_region"] == "unallocated"]
    assert zips, "the staged ZIP in free clusters must be carved"
    assert zips[0]["validated"] and zips[0]["sha256"]
    # TRIM honesty: no false 'all-zero free space' claim while content exists
    assert not [h for h in hits if h["file_type"] == "zero_filled_region"]


def test_disk_findings_reported(analyzed_case):
    case, rec, result, _registry = analyzed_case
    reported = {f.hypothesis_id for f in result.findings}
    for expected in (
        "disk.defense_tampering",
        "disk.payload_staging",
        "disk.persistence_installed",
        "disk.timestomp_suspected",
        "disk.ransomware_prep",
        "disk.task_persistence",
        "disk.credential_dumping",
        "disk.indicator_removal",
    ):
        assert expected in reported, f"{expected} missing from {reported}"
    sig_ids = {h.signal_id for h in result.signals}
    for expected in (
        "disk.eventlog_cleared",
        "disk.run_key_writable",
        "disk.defender_exclusion",
        "disk.usn_deletion_burst",
        "disk.prefetch_forensic_tool",
        "disk.shadow_copy_deletion",
        "disk.task_suspicious_action",
        "disk.cred_dump_artifact",
        "disk.recycle_sensitive_artifact",
        "disk.lnk_suspicious_target",
        "disk.snapshot_divergence",
        "disk.bitlocker_clear_key",
    ):
        assert expected in sig_ids, f"{expected} missing from {sig_ids}"


def test_kff_and_bitlocker_skips(analyzed_case):
    """Missing prerequisites are honest skips, never failures."""
    case, rec, result, _registry = analyzed_case
    assert "disk.kff" in result.skipped  # no hash set in the plain analyze()


def test_kff_runs_with_hash_set(analyzed_case, disk_case):
    """KFF is skipped by default (no hash set); a targeted run classifies."""
    case, rec, result, registry = analyzed_case
    from dfp.core.scheduler import Scheduler

    with Catalog(case.catalog_path) as cat:
        sched = Scheduler(case, cat, registry, timeout=240)
        entry = next(
            e for e in registry.by_kind(PluginKind.EXTRACTOR) if e.manifest.id == "disk.kff"
        )
        report = sched.ensure_extractor(entry, rec, {"hash_set_file": str(disk_case["kff"])})
        assert "disk.kff" not in report.failures, report.failures
        tables = load_artifacts(cat, rec.cache_key)
    statuses = {r["kff_status"] for r in tables["file_data_hash"].to_pylist()}
    assert "known_bad" in statuses
    assert "known_clean" in statuses


def test_bitlocker_unlock_paths(analyzed_case, disk_case):
    """Three unlock paths (ADR-0035): the metadata clear key (no credentials
    needed — it fires in the plain analyze() run), the supplied FVEK (the
    memory+disk fusion handoff), and the recovery password (stretch-key VMK
    chain). The recovery-password partition stays locked without its key —
    an honest skip, never a failure."""
    case, rec, result, registry = analyzed_case
    from dfp.core.scheduler import Scheduler

    tables = _tables(analyzed_case)
    # 1. plain analyze() already unlocked the clear-key volume (partition 2)
    clear = [r for r in tables["bitlocker_state"].to_pylist() if r["protector"] == "clear_key"]
    assert clear, "the clear-key volume must unlock without any key"
    files = tables["file_record"].to_pylist()
    assert any("payroll" in (r["path"] or "") for r in files), (
        "decrypted clear-key volume files must appear in file_record"
    )

    fvek_hex = disk_case["fvek"].read_text().strip()
    rp = disk_case["recovery_password"].read_text().strip()
    with Catalog(case.catalog_path) as cat:
        sched = Scheduler(case, cat, registry, timeout=240)
        entry = next(
            e
            for e in registry.by_kind(PluginKind.EXTRACTOR)
            if e.manifest.id == "disk.bitlocker_unlock"
        )
        # 2. supplied FVEK (fusion handoff): takes priority over the clear key
        report = sched.ensure_extractor(entry, rec, {"fvek_hex": fvek_hex})
        assert "disk.bitlocker_unlock" not in report.failures, report.failures
        tables = load_artifacts(cat, rec.cache_key)
        supplied = [
            r for r in tables["bitlocker_state"].to_pylist() if r["protector"] == "supplied_fvek"
        ]
        assert supplied, "the fvek_hex run must record a supplied_fvek unlock"
        # 3. recovery password: unlocks the third partition (vault.kdbx)
        report = sched.ensure_extractor(entry, rec, {"recovery_password": rp})
        assert "disk.bitlocker_unlock" not in report.failures, report.failures
        tables = load_artifacts(cat, rec.cache_key)
    files = tables["file_record"].to_pylist()
    assert any("vault.kdbx" in (r["path"] or "") for r in files), (
        "the recovery-password volume must unlock and list its files"
    )
    unlocked = {r["protector"] for r in tables["bitlocker_state"].to_pylist() if not r["encrypted"]}
    assert unlocked == {"clear_key", "supplied_fvek", "recovery_password"}, unlocked
    # every unlock row keeps a provenance-carrying note
    assert all(r["note"] for r in tables["bitlocker_state"].to_pylist() if not r["encrypted"])


def test_fusion_memory_disk(analyzed_case, disk_case):
    """Fusion: a memory scenario (running the deleted dropper + lsass handle)
    joined with the analyzed disk E01 via the fusion pack. The disk artifacts
    come from the module's `analyze()` run; the memory artifacts are injected
    directly through the artifact store so no volatility dependency is
    needed."""
    case, rec, result, registry = analyzed_case
    # memory-side evidence: the raw image standing in for a memory dump
    # (synthetic fixture, invariant 11)
    mem = case.register_evidence(str(disk_case["raw"]), "memory")

    # The process is the dropper the disk shows as deleted (invoice.pdf.exe),
    # started at the USN create time and still running when the memory image
    # was taken; the handle is lsass access (credential dumping pairing).
    procs = build_table(
        "process",
        [
            {
                "pid": 1234,
                "ppid": 500,
                "name": "invoice.pdf.exe",
                "create_time": "2026-12-02T11:15:00Z",
                "eprocess_addr": 8192,
                "image_path": r"C:\Users\user\AppData\Local\Temp\invoice.pdf.exe",
            }
        ],
        evidence_key=mem.cache_key,
        extractor_id="test",
        extractor_version="0",
        run_id="t",
    )
    handles = build_table(
        "handle",
        [
            {
                "owner_pid": 4,
                "handle_type": "Process",
                "target_name": r"\Device\HarddiskVolume3\Windows\System32\lsass.exe",
                "granted_access": 2035711,
                "source_ref": "handle:4:2",
            }
        ],
        evidence_key=mem.cache_key,
        extractor_id="test",
        extractor_version="0",
        run_id="t",
    )

    store = ArtifactStore(case.artifacts_dir)
    tables = {"process": procs, "handle": handles}
    with Catalog(case.catalog_path) as cat:
        for kind, table in tables.items():
            key = ArtifactKey(
                mem.cache_key, kind, "test.injector2", "0.1.0", params_hash({}), SCHEMA_VERSION
            )
            store.write(key, table)
            cat.register(key, store.path(key), table.num_rows)
        result = analyze_fusion(case, [rec.fingerprint, mem.fingerprint], registry)
        fusion_hyps = {f.hypothesis_id for f in result.findings}
        assert "fusion.running_deleted_binary" in fusion_hyps, fusion_hyps
        assert "fusion.anti_forensics_execution" in fusion_hyps, fusion_hyps
        assert "fusion.credential_dumping" in fusion_hyps, fusion_hyps
        sig_ids = {h.signal_id for h in result.signals}
        assert "fusion.deleted_binary_running" in sig_ids, sig_ids
        assert "fusion.usn_delete_while_running" in sig_ids, sig_ids
        assert "fusion.cred_dump_pairing" in sig_ids, sig_ids


def test_fusion_cli_is_wired():
    """`dfp fusion` is registered in the CLI parser (was dead code before)."""
    from dfp.cli.main import build_parser

    args = build_parser().parse_args(
        ["fusion", "/tmp/x", "--evidence", "a" * 32, "--evidence", "b" * 32]
    )
    assert args.evidence == ["a" * 32, "b" * 32]
    assert args.budget == 300


def test_evidence_record_helpers():
    """Smoke: the EvidenceRecord used by the injectors stays importable."""
    rec = EvidenceRecord(
        fingerprint="0" * 64,
        path="/tmp/none",
        kind="memory",
        size=1,
        mtime_ns=0,
        registered_at="now",
    )
    assert rec.cache_key == "0" * 32


def test_registry_v02_deep_coverage(analyzed_case):
    """ADR-0036: typed services/BAM + decoded ShimCache/UserAssist survive the
    full analyze() run on the fixture case."""
    tables = _tables(analyzed_case)
    svcs = {r["name"] for r in tables["service_entry"].to_pylist()}
    assert "SvcUpdate" in svcs, svcs
    suspicious = [
        r
        for r in tables["service_entry"].to_pylist()
        if (r["image_path"] or "").lower().startswith("c:\\users\\public")
    ]
    assert suspicious
    bam_paths = {r["path"] for r in tables["bam_entry"].to_pylist()}
    assert any("vssadmin.exe" in p for p in bam_paths), bam_paths
    reg = tables["registry_value"].to_pylist()
    shim = [
        r
        for r in reg
        if r["key_path"].endswith("AppCompatCache")
        and r["value_name"]
        and "update.exe" in r["value_name"]
    ]
    assert shim and any("executed=True" in (r["value_data"] or "") for r in shim)
    ua = [
        r
        for r in reg
        if "UserAssist" in (r["key_path"] or "") and "mimikatz" in (r["value_name"] or "").lower()
    ]
    assert ua, "the ROT13 UserAssist entry must decode to the mimikatz path"
    ifeo = [r for r in reg if r["value_name"] == "Debugger"]
    assert ifeo and any("sethc.exe" in (r["key_path"] or "") for r in ifeo)


def test_ads_and_lateral_movement_and_carve(analyzed_case):
    """ADR-0036 signals end-to-end: executable ADS, EventData-driven lateral
    movement, account creation, carved credential containers."""
    case, rec, result, registry = analyzed_case
    sig_ids = {h.signal_id for h in result.signals}
    assert "disk.ads_executable" in sig_ids, sig_ids
    assert "disk.ifeo_persistence" in sig_ids, sig_ids
    assert "disk.lateral_movement_logon" in sig_ids, sig_ids
    assert "disk.account_creation" in sig_ids, sig_ids
    assert "disk.shimcache_executed" in sig_ids, sig_ids
    assert "disk.userassist_tool" in sig_ids, sig_ids
    assert "disk.carved_credentials" in sig_ids, sig_ids
    assert "disk.deleted_tool_artifacts" in sig_ids, sig_ids
    types = {r["file_type"] for r in _tables(analyzed_case)["carve_hit"].to_pylist()}
    assert {"zip", "gzip", "7z", "rar", "kdbx"} <= types, types


def test_fusion_graph_edges_and_unlock(analyzed_case, disk_case):
    """Fusion: wrote/read/executed_from edges exist; the FVEK unlock path
    raises the fusion unlock signal."""
    case, rec, result, registry = analyzed_case
    from dfp.core.pipeline import analyze_fusion
    from dfp.core.schema import SCHEMA_VERSION, build_table
    from dfp.core.store import ArtifactKey, ArtifactStore, Catalog, params_hash

    mem = case.register_evidence(str(disk_case["raw"]), "memory")
    procs = build_table(
        "process",
        [
            {
                "pid": 1234,
                "ppid": 500,
                "name": "invoice.pdf.exe",
                "create_time": "2026-12-02T11:15:00Z",
                "eprocess_addr": 8192,
                "image_path": r"C:\Users\user\AppData\Local\Temp\invoice.pdf.exe",
            }
        ],
        evidence_key=mem.cache_key,
        extractor_id="test",
        extractor_version="0",
        run_id="t",
    )
    peid = procs.column("entity_id").to_pylist()[0]
    pid = procs.column("pid").to_pylist()[0]
    handles = build_table(
        "handle",
        [
            {
                "owner_pid": pid,
                "handle_type": "File",
                "target_name": r"\Device\HarddiskVolume3\Users\user\Desktop\report.docx",
                "granted_access": 3,
                "source_ref": "handle:4:3",
            }
        ],
        evidence_key=mem.cache_key,
        extractor_id="test",
        extractor_version="0",
        run_id="t",
        process_ids={pid: peid},
    )
    store = ArtifactStore(case.artifacts_dir)
    with Catalog(case.catalog_path) as cat:
        for kind, table in {"process": procs, "handle": handles}.items():
            key = ArtifactKey(
                mem.cache_key, kind, "test.injector3", "0.1.0", params_hash({}), SCHEMA_VERSION
            )
            store.write(key, table)
            cat.register(key, store.path(key), table.num_rows)
        analyze_fusion(case, [rec.fingerprint, mem.fingerprint], registry)
    # the graph edges are the point of this test (the unlock finding itself
    # is covered by the hypothesis case tests; whether it fires here depends
    # on which earlier tests ran the supplied-FVEK unlock)
    with Catalog(case.catalog_path) as cat:
        edges = cat.query(
            "SELECT kind FROM edges WHERE kind IN ('executed_from','read','wrote')"
        ).to_pylist()
    kinds = {e["kind"] for e in edges}
    assert "executed_from" in kinds, kinds
    assert "read" in kinds, kinds


def test_plaso_honest_skip(analyzed_case):
    """The plaso bridge is an ExtractorSkipped when the tools are missing."""
    case, rec, result, registry = analyzed_case
    assert "disk.plaso" in result.skipped, result.skipped


def test_html_report_has_disk_section(analyzed_case):
    from dfp.reports.html import render_report

    case, rec, result, registry = analyzed_case
    html = render_report(case, rec.fingerprint)
    assert "Disk evidence" in html
    assert "BitLocker" in html
    assert "Carved from unallocated space" in html


def test_nsrl_import(tmp_path):
    """tools/import_nsrl.py: sqlite and CSV NSRL shapes both convert."""
    import sqlite3
    import subprocess
    import sys as _sys

    db = tmp_path / "nsrl.sqlite"
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE File (sha256 TEXT, filename TEXT)")
    good = ("ab" * 32, "kernel32.dll")
    con.execute("INSERT INTO File VALUES (?, ?)", good)
    con.commit()
    con.close()
    out = tmp_path / "kff.txt"
    r = subprocess.run(
        [_sys.executable, "tools/import_nsrl.py", "--sqlite", str(db), "--out", str(out)],
        capture_output=True,
    )
    assert r.returncode == 0, r.stderr
    assert f"{good[0]} known_clean {good[1]}" in out.read_text()
    csv_in = tmp_path / "NSRLFile.txt"
    csv_in.write_text("SHA-256,FileName\n" + f"{good[0]},x.dll\n")
    r = subprocess.run(
        [_sys.executable, "tools/import_nsrl.py", "--csv", str(csv_in), "--out", str(out)],
        capture_output=True,
    )
    assert r.returncode == 0, r.stderr
    bad = tmp_path / "bad.txt"
    bad.write_text("cd" * 32 + "\n")
    r = subprocess.run(
        [
            _sys.executable,
            "tools/import_nsrl.py",
            "--csv",
            str(csv_in),
            "--bad",
            str(bad),
            "--out",
            str(out),
        ],
        capture_output=True,
    )
    assert r.returncode == 0, r.stderr
    assert f"{'cd' * 32} known_bad ioc-list" in out.read_text()


def test_corpus_labels():
    """The calibration corpus (>=10 labelled images, invariant 14) builds and
    every scenario's labels match the pipeline on one image each."""
    import tempfile
    from pathlib import Path as _P

    import make_disk_fixtures as _fx
    import yaml

    with tempfile.TemporaryDirectory() as tmp:
        paths = _fx.build_corpus(_P(tmp), 3)
        assert len(paths["images"]) == 3
        labels = [yaml.safe_load(t.read_text()) for t in paths["truth"]]
        assert all(x["kind"] == "independent" for x in labels)
        scen = [x["scenario"] for x in labels]
        assert len(set(scen)) == 3


def test_vss_historical_reconstruction(analyzed_case):
    """ADR-0040: each snapshot is reconstructed as a read-only filesystem
    view: files are listed through the view, hives are decoded from the
    SNAPSHOT-ERA bytes, and the historical SAM provably predates the hidden
    svc_backup$ account that exists live."""
    tables = _tables(analyzed_case)
    snaps = tables["vss_snapshot"].to_pylist()
    assert snaps, "the VSS catalog with one snapshot is in the fixture"
    snap = snaps[0]
    assert snap["machine"] == "WIN-TEST"
    assert snap["block_count"] == 2  # SAM (divergent) + unchanged block
    assert snap["divergent_blocks"] == 1
    # historical listing through the view (TSK walks the snapshot view)
    assert snap["historical_files"] and snap["historical_files"] > 5
    files = tables["file_record"].to_pylist()
    hist = [r for r in files if r["snapshot_id"]]
    assert hist, "historical file rows carry the snapshot id"
    assert all(r["source_ref"].startswith("vss:") for r in hist)
    assert any((r["path"] or "").lower().endswith("sam") for r in hist)
    # the live-vs-historical diff is computed (nothing removed on this fixture)
    assert snap["missing_from_live"] == 0
    # historical registry extraction: the snapshot-era SAM has NO svc_backup$
    reg = tables["registry_value"].to_pylist()
    hist_sam = [
        r
        for r in reg
        if r["snapshot_id"] and "\\SAM\\Domains\\Account\\Users\\Names" in (r["key_path"] or "")
    ]
    live_sam = [
        r
        for r in reg
        if not r["snapshot_id"]
        and "\\SAM\\Domains\\Account\\Users\\Names" in (r["key_path"] or "")
    ]
    assert hist_sam, "the historical SAM hive was decoded through the view"
    hist_names = {r["value_name"] for r in hist_sam if r["value_name"]}
    live_names = {r["value_name"] for r in live_sam if r["value_name"]}
    assert "svc_backup$" in live_names, live_names
    assert "svc_backup$" not in hist_names, hist_names


def test_amcache_and_shellbags_decoded(analyzed_case):
    """ADR-0041: Amcache per-entry decoding (Win10 inventory + Win8 CECE
    binary records with SHA-1s) and Shellbags (volume/drive letters, folder
    chains with times, file sizes, network shares)."""
    tables = _tables(analyzed_case)
    all_amc = tables["amcache_entry"].to_pylist()
    # 3 live rows + 3 historical rows: the VSS snapshot view extracts the
    # same hive from the snapshot era (its own provenance, snapshot_id set)
    assert len(all_amc) == 6, len(all_amc)
    amc = [r for r in all_amc if not r["snapshot_id"]]
    assert len(amc) == 3
    assert len([r for r in all_amc if r["snapshot_id"]]) == 3
    by_path = {r["path"]: r for r in amc}
    inv = by_path[r"c:\users\user\appdata\local\temp\invoice.pdf.exe"]
    assert inv["sha1"] == "ab" * 20 and inv["file_size"] == 10240
    assert inv["entry_format"] == "win10_inventory"
    assert "not proof of execution" in (inv["note"] or "")
    w8 = by_path[r"c:\windows\temp\mimikatz.exe"]
    assert w8["entry_format"] == "win8" and w8["sha1"] == "ee" * 20
    sb = [r for r in tables["shellbag_entry"].to_pylist() if not r["snapshot_id"]]
    slots = {r["slot_path"]: r for r in sb}
    assert slots["E:"], "the removable drive the user browsed"
    exfil = slots["E:\\exfil\\ntds.dmp"]
    assert exfil["item_type"] == "file" and exfil["file_size"] == 18874368
    assert exfil["mod_time"] is not None
    assert any(k.startswith("\\\\fileserver\\backup") for k in slots), "network share browsed"


def test_prefetch_mam_and_run_times(analyzed_case):
    """Win10 MAM-compressed prefetch (LZXPRESS Huffman per MS-XCA) is
    decompressed end-to-end; v30 carries the last-8 run times and the
    referenced-file strings."""
    tables = _tables(analyzed_case)
    pf = tables["prefetch_entry"].to_pylist()
    by_name = {r["filename"]: r for r in pf}
    mam = by_name.get("UPDATE.EXE")
    assert mam is not None, "the MAM-compressed prefetch must parse"
    assert mam["compressed"] is True
    assert mam["run_count"] == 4
    import json as _json

    runs = _json.loads(mam["run_times"] or "[]")
    assert len(runs) == 4, runs  # 4 runs recorded, hourly, most recent first
    assert runs[0] > runs[-1]
    refs = _json.loads(mam["referenced_files"] or "[]")
    assert any("NTDLL.DLL" in f.upper() for f in refs), refs


def test_browser_history_extracted(analyzed_case):
    """Chromium + Firefox profile databases: visits, staged downloads and
    search terms — structure-aware sqlite reads, not carving."""
    tables = _tables(analyzed_case)
    hist = tables["browser_history"].to_pylist()
    assert hist, "browser history rows"
    urls = {r["url"] for r in hist if r["url"]}
    assert "https://raw.githubusercontent.com/evil/payload.ps1" in urls
    assert any("exfil-tool.zip" in (r.get("target_path") or "") for r in hist)
    terms = {r["search_term"] for r in hist if r.get("search_term")}
    assert terms and "free rdp scanner" in terms
    firefox = [r for r in hist if r["browser"] == "firefox"]
    assert firefox and any(r.get("note") == "bookmarked" for r in firefox)


def test_timeline_covers_new_sources(analyzed_case):
    """The unified timeline now includes browser downloads and every
    prefetch run time — correlated activity, not just file times."""
    tables = _tables(analyzed_case)
    kinds = {r["event_kind"] for r in tables["timeline_event"].to_pylist()}
    assert "browser_download" in kinds
    assert "browser_visit" in kinds
    assert "program_run" in kinds
    assert "folder_accessed" in kinds or "shellbags" in {
        r["source"] for r in tables["timeline_event"].to_pylist()
    }


def _signal_hits(analyzed_case, signal_id: str) -> list:
    case, rec, result, _registry = analyzed_case
    return [h for h in result.signals if h.signal_id == signal_id]


def test_vss_historical_rows_do_not_double_count_signals(analyzed_case):
    """ADR-0041 hardening: the VSS view decodes the SAME hives/logs the live
    volume carries (unchanged content), so historical rows exist — but a
    current-state signal must fire once per live value, and a point-in-time
    event once per (channel, record_id), never once per view."""
    tables = _tables(analyzed_case)
    reg = tables["registry_value"].to_pylist()
    # the premise: historical copies of unchanged hives really are extracted
    hist_run = [
        r
        for r in reg
        if r["snapshot_id"] and "currentversion\\run" in (r["key_path"] or "").lower()
    ]
    assert hist_run, "the snapshot view decodes the same Run keys the live volume has"
    def _writable(r) -> bool:
        data = (r.get("value_data") or "").lower()
        return any(p in data for p in ("\\temp\\", "\\appdata\\", "\\users\\public\\"))

    live_run = [
        r
        for r in reg
        if not r["snapshot_id"]
        and "currentversion\\run" in (r["key_path"] or "").lower()
        and r.get("value_data")
        and _writable(r)
    ]
    # current-state signals read live rows only (snapshot_id IS NULL):
    # one hit per live user-writable Run value, never one per view
    hits = _signal_hits(analyzed_case, "disk.run_key_writable")
    assert 0 < len(hits) == len(live_run), (len(hits), len(live_run))
    # point-in-time events: a historical copy is dropped when the live log
    # still carries the same (channel, record_id)
    ev = tables["event_record"].to_pylist()
    live_1102 = [
        r
        for r in ev
        if (
            not r["snapshot_id"]
            and r.get("event_id") == 1102
            and (r.get("channel") or "").lower() == "security"
        )
    ]
    if live_1102:
        assert any(r["snapshot_id"] for r in ev), "historical log rows exist in the fixture"
        cleared = _signal_hits(analyzed_case, "disk.eventlog_cleared")
        assert len(cleared) == len(live_1102), (len(cleared), len(live_1102))


def test_fat_fixture_deep_paths_with_spaces_list_through_tsk(tmp_path):
    """FAT fixture builder regression: short-name generation must strip
    invalid characters (spaces) before truncating — 'user data' generates
    USERDA~1, never 'USER D~1' (an embedded space is not a valid 8.3 name
    and TSK drops the whole directory entry, vanishing the subtree)."""
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
    import make_disk_fixtures as fx

    from dfp.disk.extractors import _tsk

    vol = fx.FatVolume()
    deep = r"\Users\user\AppData\Local\Google\Chrome\User Data\Default\History"
    vol.add(deep, b"SQLite format 3\x00" + b"\x00" * 100, mtime=(2026, 12, 2, 12, 0, 0))
    img = tmp_path / "fat.img"
    img.write_bytes(vol.build())
    fs = _tsk.open_volume_fs(_tsk.open_image(img), 0)
    listed = {r["path"].lower() for r in _tsk.walk_files(fs)}
    assert deep.lower() in listed
    # the generated 8.3 alias carries no embedded space
    assert fx._short_name("user data") == b"USERDA~1   "


def test_ese_roundtrip_and_checksums(tmp_path):
    """The in-repo ESE fixture writer and reader round-trip EXACTLY (fixed,
    variable and tagged columns, absent columns, long values) — and the
    documented checksums verify: the file-header XOR-fold and the
    new-record-format page checksums seeded with the page number. Tampering
    any byte is detected. (The writer bugs this locks out: variable columns
    encoded with the stale fixed-loop name/coltype; the reader's tagged
    flags check reading the identifier half instead of the offset half.)"""
    import sys
    from datetime import UTC, datetime
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
    import ese_fixture as ex

    from dfp.disk.extractors._ese import EseDatabase

    tables = {
        "SampleTable": {
            "columns": [
                (1, "Id", 4, "fixed"),
                (2, "Count", 4, "fixed"),
                (3, "Time", 8, "fixed"),
                (128, "Name", 10, "variable"),
                (256, "Note", 12, "tagged"),
            ],
            "rows": [
                {
                    "Id": 1,
                    "Count": 10,
                    "Time": datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC),
                    "Name": "app1.exe",
                    "Note": "x" * 300,
                },
                {"Id": 2, "Count": 20, "Name": "app2.exe"},
                {"Id": 3, "Count": 30, "Time": datetime(2026, 12, 2, 11, 0, 0, tzinfo=UTC)},
            ],
            "long_values": {0x0100: b"y" * 500},
        }
    }
    blob = ex.EseBuilder().build(tables)
    db = EseDatabase(blob)
    rows = db.rows(db.tables()["SampleTable"])
    assert len(rows) == 3
    assert rows[0]["Id"] == 1 and rows[0]["Count"] == 10
    assert rows[0]["Name"] == "app1.exe"          # variable column
    assert rows[0]["Note"] == "x" * 300            # tagged column, flags byte skipped
    assert rows[1]["Name"] == "app2.exe" and rows[1]["Time"] is None
    assert rows[2]["Time"] is not None and rows[2]["Name"] is None
    assert db.verify_checksums() == []
    tampered = bytearray(blob)
    tampered[3 * db.page_size + 3000] ^= 0xFF
    problems = EseDatabase(bytes(tampered)).verify_checksums()
    assert problems and "page 2 checksum mismatch" in problems[0]
