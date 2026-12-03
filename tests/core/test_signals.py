import pytest

from dfp.core.analysis_data import empty_tables
from dfp.core.graph import build_graph_tables
from dfp.core.plugins import PluginKind, PluginRegistry, discover_packs
from dfp.core.plugins.manifest import PluginManifest
from dfp.core.plugins.registry import PluginEntry
from dfp.core.signals import SignalError, run_signals
from dfp.core.signals.testing import check_signal_cases

REG = PluginRegistry.from_packs(discover_packs())
SIGNALS = REG.by_kind(PluginKind.SIGNAL)


def test_there_are_signals():
    assert len(SIGNALS) >= 5


@pytest.mark.parametrize("entry", SIGNALS, ids=lambda e: e.manifest.id)
def test_every_signal_passes_its_declared_positive_and_negative_cases(entry):
    assert check_signal_cases(entry) == []


def _evil_entry(tmp_path, sql):
    (tmp_path / "signal.sql").write_text(sql)
    manifest = PluginManifest.model_validate(
        {
            "id": "test.evil",
            "kind": "signal",
            "version": "0.1.0",
            "signal": {"weight": 1.0, "group": "g"},
            "tests": {"positive": ["a"], "negative": ["b"]},
        }
    )
    return PluginEntry(manifest, tmp_path)


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT * FROM read_csv('/etc/passwd')",
        "SELECT * FROM read_parquet('/tmp/x.parquet')",
        "COPY process TO '/tmp/leak.csv'",
        "ATTACH '/tmp/other.db' AS o",
        "SELECT 1; SELECT 2",
    ],
)
def test_signal_sql_cannot_touch_files_or_chain_statements(tmp_path, sql):
    tables = empty_tables()
    graph = build_graph_tables(tables)
    with pytest.raises(SignalError):
        run_signals(tables, graph, [_evil_entry(tmp_path, sql)])
