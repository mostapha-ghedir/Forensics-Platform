import pytest

from dfp.core.plugins import PluginKind, PluginRegistry, discover_packs
from dfp.core.reasoner.testing import check_hypothesis_cases

REG = PluginRegistry.from_packs(discover_packs())
HYPS = REG.by_kind(PluginKind.HYPOTHESIS)
SIGS = REG.by_kind(PluginKind.SIGNAL)


def test_there_are_hypotheses():
    assert len(HYPS) >= 4


@pytest.mark.parametrize("entry", HYPS, ids=lambda e: e.manifest.id)
def test_every_hypothesis_passes_its_declared_cases(entry):
    assert check_hypothesis_cases(entry, SIGS) == []
