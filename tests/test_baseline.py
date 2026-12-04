"""Regression tests for bounded, offline report comparison."""

import copy
import json

import pytest

from freepqc import baseline
from freepqc.cli import main
from freepqc.report import to_json
from freepqc.scanner import scan_path


def scan(project, **kwargs):
    return json.loads(to_json(scan_path(project, **kwargs)))


def test_line_shifts_and_repeated_markers(tmp_path):
    path = tmp_path / "app.py"
    path.write_text("rsa.generate_private_key()\n", encoding="utf-8")
    old = scan(tmp_path)
    path.write_text("# moved\nrsa.generate_private_key()\n", encoding="utf-8")
    moved = baseline.compare_reports(old, scan(tmp_path))
    assert (moved["added"], moved["removed"], moved["unchanged"]) == (0, 0, 1)
    path.write_text("rsa.generate_private_key()\nrsa.generate_private_key()\n", encoding="utf-8")
    diff = baseline.compare_reports(old, scan(tmp_path))
    assert (diff["added"], diff["removed"], diff["unchanged"]) == (1, 0, 1)
    assert diff["changes"][0]["rule_id"] == "PQC-001"
    assert diff["changes"][0]["file"] == "app.py"


def test_removal_is_not_called_remediation(tmp_path):
    source = tmp_path / "app.py"
    source.write_text("RS256", encoding="utf-8")
    old = scan(tmp_path)
    source.write_text("hello", encoding="utf-8")
    diff = baseline.compare_reports(old, scan(tmp_path))
    assert diff["removed"] == 1
    assert diff["added"] == 0
    assert any("does not prove remediation" in text for text in diff["limitations"])


def test_different_marker_same_rule_is_not_silently_cancelled(tmp_path):
    source = tmp_path / "app.py"
    source.write_text("RS256", encoding="utf-8")
    old = scan(tmp_path)
    source.write_text("RS512", encoding="utf-8")
    diff = baseline.compare_reports(old, scan(tmp_path))
    assert diff["added"] == diff["removed"] == 1
    assert diff["unchanged"] == 0
    assert diff["changes"][0]["added"] == diff["changes"][0]["removed"] == 1
    assert "RS256" not in json.dumps(diff)
    assert "RS512" not in json.dumps(diff)


def test_scope_mismatch_and_private_excludes(tmp_path):
    (tmp_path / "app.py").write_text("RS256", encoding="utf-8")
    old = scan(tmp_path, excludes=["private-name.py", "other"])
    same = scan(tmp_path, excludes=["other", "private-name.py", "other"])
    assert baseline.compare_reports(old, same)["added"] == 0
    assert "private-name.py" not in json.dumps(old)
    for new in (scan(tmp_path), scan(tmp_path, max_files=8), scan(tmp_path, python_mode="ast")):
        with pytest.raises(ValueError, match="scope differs"):
            baseline.compare_reports(old, new)


def test_explicit_file_scope_differs_from_directory(tmp_path):
    source = tmp_path / "app.py"
    source.write_text("RS256", encoding="utf-8")
    with pytest.raises(ValueError, match="scope differs"):
        baseline.compare_reports(scan(source), scan(tmp_path))


def test_incomplete_or_version_mismatch_rejected(tmp_path):
    (tmp_path / "a.py").write_text("RS256", encoding="utf-8")
    (tmp_path / "b.py").write_text("RS256", encoding="utf-8")
    valid = scan(tmp_path)
    with pytest.raises(ValueError, match="Incomplete"):
        baseline.compare_reports(valid, scan(tmp_path, max_files=1))
    old = copy.deepcopy(valid)
    old["tool_version"] = "0.1.0"
    with pytest.raises(ValueError, match="version"):
        baseline.compare_reports(old, valid)


@pytest.mark.parametrize("field,value", [
    ("rule_id", "UNKNOWN"), ("severity", "bogus"), ("line", True),
    ("analysis_method", "runtime"), ("file", "../escape.py"),
    ("file", "/absolute.py"), ("file", "C:/absolute.py"),
    ("file", "newline\n.py"), ("evidence", ""), ("file", "nested//a.py"),
])
def test_invalid_finding_metadata_rejected(tmp_path, field, value):
    (tmp_path / "a.py").write_text("RS256", encoding="utf-8")
    valid = scan(tmp_path)
    invalid = copy.deepcopy(valid)
    invalid["findings"][0][field] = value
    with pytest.raises(ValueError, match="Invalid finding"):
        baseline.compare_reports(valid, invalid)


def test_invalid_json_and_duplicate_keys(tmp_path):
    path = tmp_path / "report.json"
    for body in ("{broken", '{"tool":"FreePQC","tool":"other"}', '["not an object"]'):
        path.write_text(body, encoding="utf-8")
        with pytest.raises(ValueError):
            baseline.load_report(path)


def test_input_size_limit(tmp_path, monkeypatch):
    path = tmp_path / "report.json"
    path.write_text('{"some":"value"}', encoding="utf-8")
    monkeypatch.setattr(baseline, "MAX_REPORT_BYTES", 5)
    with pytest.raises(ValueError, match="size limit"):
        baseline.load_report(path)


def test_sensitive_and_symlink_input_rejected(tmp_path):
    secret = tmp_path / "credentials.json"
    secret.write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match="non-sensitive"):
        baseline.load_report(secret)
    link = tmp_path / "report.json"
    try:
        link.symlink_to(secret)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    with pytest.raises(ValueError, match="non-link"):
        baseline.load_report(link)


def test_ci_gate_on_new_markers_only(tmp_path, capsys):
    project = tmp_path / "project"
    project.mkdir()
    path = project / "app.py"
    path.write_text("RS256", encoding="utf-8")
    previous = tmp_path / "old.json"
    current = tmp_path / "new.json"
    previous.write_text(to_json(scan_path(project)), encoding="utf-8")
    current.write_text(to_json(scan_path(project)), encoding="utf-8")
    args = ["compare", str(previous), str(current), "--fail-on-new", "high"]
    assert main(args) == 0
    capsys.readouterr()
    path.write_text("RS256\nRS256", encoding="utf-8")
    current.write_text(to_json(scan_path(project)), encoding="utf-8")
    assert main(args) == 2
    diff = json.loads(capsys.readouterr().out)
    assert diff["added"] == 1
    current.write_text("invalid", encoding="utf-8")
    assert main(args) == 1
    assert "invalid" not in capsys.readouterr().err


def test_missing_fingerprint_and_finding_count_refused(tmp_path):
    valid = scan(tmp_path)
    for field, value in (("scope_fingerprint", ""), ("findings_count", False)):
        invalid = copy.deepcopy(valid)
        invalid[field] = value
        with pytest.raises(ValueError):
            baseline.compare_reports(valid, invalid)


def test_coverage_change_visible_when_file_is_now_out_of_scope(tmp_path):
    source = tmp_path / "app.py"
    source.write_text("RS256", encoding="utf-8")
    old = scan(tmp_path)
    source.write_bytes(b"\x00")
    diff = baseline.compare_reports(old, scan(tmp_path))
    assert diff["removed"] == 1
    assert diff["coverage_delta"]["binary_files"] == 1
    assert diff["coverage_delta"]["candidate_files"] == 0


@pytest.mark.parametrize("field,value", [
    ("read_errors", 1), ("traversal_errors", 1), ("candidate_files", 5),
    ("binary_files", -1), ("excluded_files", True),
])
def test_inconsistent_coverage_is_rejected(tmp_path, field, value):
    valid = scan(tmp_path)
    invalid = copy.deepcopy(valid)
    invalid["coverage"][field] = value
    with pytest.raises(ValueError, match="coverage metadata"):
        baseline.compare_reports(valid, invalid)
