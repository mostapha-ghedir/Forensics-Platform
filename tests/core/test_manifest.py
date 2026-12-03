import pytest

from dfp.core.plugins import ManifestError, load_manifest

GOOD_SIGNAL = """
id: memory.lsass_handle_access
kind: signal
version: 1.2.0
requires:
  artifacts: [process, handle]
  schema: ">=0.1"
provides:
  signals: [credential_access.lsass]
signal:
  weight: 2.5
  group: credential_access
attack:
  - technique: T1003.001
    attack_version: "20.0"
tests:
  positive: [cases/lsass_dump_01]
  negative: [cases/clean_win10_01]
"""


def _write(tmp_path, text):
    p = tmp_path / "manifest.yaml"
    p.write_text(text)
    return p


def test_valid_signal_manifest(tmp_path):
    m = load_manifest(_write(tmp_path, GOOD_SIGNAL))
    assert m.id == "memory.lsass_handle_access"
    assert m.attack[0].attack_version == "20.0"


def test_signal_without_negative_test_is_rejected(tmp_path):
    bad = GOOD_SIGNAL.replace("negative: [cases/clean_win10_01]", "negative: []")
    with pytest.raises(ManifestError, match="positive and one negative"):
        load_manifest(_write(tmp_path, bad))


def test_attack_reference_must_pin_a_version(tmp_path):
    bad = GOOD_SIGNAL.replace('    attack_version: "20.0"\n', "")
    with pytest.raises(ManifestError):
        load_manifest(_write(tmp_path, bad))


def test_unknown_fields_are_rejected(tmp_path):
    with pytest.raises(ManifestError):
        load_manifest(_write(tmp_path, GOOD_SIGNAL + "surprise: true\n"))


def test_extractor_does_not_need_rule_tests(tmp_path):
    m = load_manifest(
        _write(
            tmp_path, "id: memory.fake\nkind: extractor\nversion: 0.1.0\nentrypoint: pkg.mod:Cls\n"
        )
    )
    assert m.kind.value == "extractor"
