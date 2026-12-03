from dfp.cli.main import main


def test_cli_end_to_end(tmp_path, evidence_file, capsys):
    case = str(tmp_path / "c")
    assert main(["case", "init", case, "--name", "demo"]) == 0
    assert main(["evidence", "add", case, str(evidence_file), "--kind", "memory"]) == 0
    assert main(["evidence", "list", case]) == 0
    assert main(["custody", "verify", case]) == 0
    out = capsys.readouterr().out
    assert "sha256:" in out and "custody log OK" in out


def test_cli_reports_errors_without_traceback(tmp_path, capsys):
    assert main(["custody", "verify", str(tmp_path / "nope")]) == 2
    assert "error:" in capsys.readouterr().err
