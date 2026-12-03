from pathlib import Path

from freepqc.cli import main


FIXTURE = Path(__file__).parent / "fixtures" / "vulnerable.py"


def test_cli_fail_on_high_returns_two(capsys):
    exit_code = main(["scan", str(FIXTURE), "--format", "json", "--fail-on", "high"])

    assert exit_code == 2
    assert '"findings_count"' in capsys.readouterr().out


def test_cli_writes_markdown_report(tmp_path, capsys):
    output = tmp_path / "reports" / "report.md"

    exit_code = main(["scan", str(FIXTURE), "--output", str(output)])

    assert exit_code == 0
    assert output.exists()
    assert "FreePQC readiness report" in output.read_text(encoding="utf-8")
    assert "written to" in capsys.readouterr().out
