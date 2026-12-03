import pytest

from dfp.core.schema import SCHEMA_VERSION, build_table, process_entity_id
from dfp.core.store import (
    ArtifactExistsError,
    ArtifactKey,
    ArtifactStore,
    ArtifactValidationError,
    Catalog,
    params_hash,
)

EK = "abc123"


def _key(**kw):
    base = dict(
        evidence_key=EK,
        artifact_type="process",
        extractor_id="memory.fake",
        extractor_version="0.1.0",
        params_hash=params_hash({}),
        schema_version=SCHEMA_VERSION,
    )
    base.update(kw)
    return ArtifactKey(**base)


def _table(evidence_key=EK):
    return build_table(
        "process",
        [
            {
                "pid": 4,
                "ppid": 0,
                "name": "System",
                "create_time": "2026-01-01T00:00:00Z",
                "eprocess_addr": 0x1000,
                "source_ref": "0x1000",
            }
        ],
        evidence_key=evidence_key,
        extractor_id="memory.fake",
        extractor_version="0.1.0",
        run_id="run-1",
    )


def test_write_read_roundtrip_and_immutability(tmp_path):
    store = ArtifactStore(tmp_path)
    key = _key()
    assert not store.exists(key)
    store.write(key, _table())
    assert store.exists(key)
    assert store.read(key).num_rows == 1
    with pytest.raises(ArtifactExistsError):
        store.write(key, _table())


def test_params_change_the_cache_key():
    assert params_hash({"a": 1}) != params_hash({"a": 2})
    assert params_hash({"a": 1, "b": 2}) == params_hash({"b": 2, "a": 1})


def test_rows_for_another_evidence_are_rejected(tmp_path):
    with pytest.raises(ArtifactValidationError):
        ArtifactStore(tmp_path).write(_key(), _table(evidence_key="other"))


def test_missing_provenance_is_rejected(tmp_path):
    t = _table().drop_columns(["run_id"])
    with pytest.raises(ArtifactValidationError):
        ArtifactStore(tmp_path).write(_key(artifact_type="unknown_type"), t)


def test_process_identity_is_not_pid_alone():
    a = process_entity_id(EK, 0x1000, 4, "2026-01-01T00:00:00+00:00")
    b = process_entity_id(EK, 0x2000, 4, "2026-01-02T00:00:00+00:00")
    assert a != b  # same PID, different process


def test_catalog_single_writer_and_parameterised_query(tmp_path):
    store = ArtifactStore(tmp_path / "artifacts")
    key = _key()
    path = store.write(key, _table())
    db = tmp_path / "analysis.duckdb"
    with Catalog(db) as cat:
        cat.register(key, path, 1)
        assert cat.is_registered(key)
    with Catalog(db, read_only=True) as ro:
        with pytest.raises(PermissionError):
            ro.register(key, path, 1)
        rows = ro.query("SELECT name FROM read_parquet(?) WHERE pid = ?", [str(path), 4])
        assert rows.column("name").to_pylist() == ["System"]
