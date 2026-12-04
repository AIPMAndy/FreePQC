"""Scope accounting and filesystem safety acceptance tests."""

import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from freepqc import scanner
from freepqc.cli import main
from freepqc.planning import to_plan
from freepqc.report import to_json, to_markdown
from freepqc.sarif import to_sarif


def test_scope_counts_and_privacy(tmp_path):
    (tmp_path / "app.py").write_text("rsa.generate_private_key()", encoding="utf-8")
    (tmp_path / "excluded.py").write_text("RS256", encoding="utf-8")
    (tmp_path / "opaque.bin").write_bytes(b"private")
    (tmp_path / "secret-identity.p8").write_text("RS256", encoding="utf-8")
    (tmp_path / "binary.py").write_bytes(b"\x00")
    (tmp_path / "key.py").write_text("-----BEGIN PRIVATE KEY-----", encoding="utf-8")
    for name in ("node_modules", "Credentials", "excluded_dir"):
        directory = tmp_path / name
        directory.mkdir()
        (directory / "hidden.py").write_text("RS256", encoding="utf-8")
    result = scanner.scan_path(tmp_path, excludes=["excluded.py", "excluded_dir"])
    assert result.coverage["entries_seen"] == 9
    assert result.coverage["candidate_files"] == 4
    assert result.coverage["excluded_files"] == 1
    assert result.coverage["excluded_directories"] == 1
    assert result.coverage["ignored_directories"] == 1
    assert result.coverage["sensitive_directories"] == 1
    assert result.coverage["unsupported_files"] == 1
    assert result.coverage["sensitive_files"] == 1
    assert result.coverage["binary_files"] == 1
    assert result.coverage["embedded_private_key_files"] == 1
    assert result.scanned_files == 1
    assert result.skipped_files == 3
    assert result.scanned_files + result.skipped_files == result.coverage["candidate_files"]
    assert not result.truncated
    assert not result.incomplete_reasons
    for report in (to_json(result), to_markdown(result), to_plan(result), to_sarif(result)):
        assert "secret-identity" not in report
        assert "hidden.py" not in report
        assert "excluded.py" not in report
        assert str(tmp_path) not in report


@pytest.mark.parametrize("directory_name", [".ssh", "Credentials", "keys", ".kube"])
def test_explicit_sensitive_directory_and_descendant_are_refused(tmp_path, directory_name):
    target = tmp_path / directory_name
    target.mkdir()
    source = target / "settings.py"
    source.write_text("RS256", encoding="utf-8")
    for path in (target, source):
        with pytest.raises(ValueError, match="sensitive directory"):
            scanner.scan_path(path)


def test_explicit_sensitive_file_never_opened(tmp_path, monkeypatch):
    source = tmp_path / ".npmrc"
    source.write_text("private auth token RS256", encoding="utf-8")

    def unexpected_open(*args, **kwargs):
        raise AssertionError("Sensitive file must not be opened")

    monkeypatch.setattr(scanner.os, "open", unexpected_open)
    result = scanner.scan_path(source)
    assert result.coverage["sensitive_files"] == 1
    assert result.coverage["candidate_files"] == 1
    assert result.bytes_read == 0
    assert result.findings == ()


def test_explicit_file_exclusion_is_accounted(tmp_path):
    source = tmp_path / "a.py"
    source.write_text("RS256", encoding="utf-8")
    result = scanner.scan_path(source, excludes=["a.py"])
    assert result.coverage["entries_seen"] == 1
    assert result.coverage["excluded_files"] == 1
    assert result.coverage["candidate_files"] == 0
    assert not result.truncated


def test_directory_budget_bounds_unsupported_entries_and_ci(tmp_path, capsys):
    for i in range(20):
        (tmp_path / f"{i}.bin").write_bytes(b"data")
    result = scanner.scan_path(tmp_path, max_entries=4)
    assert result.coverage["entries_seen"] == 4
    assert result.coverage["unsupported_files"] == 4
    assert result.coverage["candidate_files"] == 0
    assert result.incomplete_reasons == ("entry_limit",)
    assert main(["scan", str(tmp_path), "--max-entries", "4", "--fail-on-truncated"]) == 3
    assert "entry_limit" in capsys.readouterr().out


def test_exact_entry_budget_is_not_incomplete(tmp_path):
    for i in range(3):
        (tmp_path / f"{i}.py").write_text("hello", encoding="utf-8")
    result = scanner.scan_path(tmp_path, max_entries=3, max_files=3)
    assert result.scanned_files == 3
    assert result.coverage["entries_seen"] == 3
    assert not result.truncated


def test_candidate_and_byte_budgets_are_distinct(tmp_path):
    for i in range(3):
        (tmp_path / f"{i}.py").write_text("RS256", encoding="utf-8")
    files = scanner.scan_path(tmp_path, max_files=1)
    assert files.incomplete_reasons == ("file_limit",)
    assert files.coverage["candidate_files"] == 1
    byte_budget = scanner.scan_path(tmp_path, max_total_bytes=6)
    assert byte_budget.incomplete_reasons == ("total_byte_limit",)
    assert byte_budget.bytes_read == 5
    assert byte_budget.coverage["byte_budget_files"] == 1
    assert byte_budget.coverage["candidate_files"] == 2
    assert byte_budget.skipped_files == 1


def test_multiple_incomplete_reasons_in_every_format(tmp_path):
    (tmp_path / "a.py").write_text("x" * 100, encoding="utf-8")
    (tmp_path / "b.py").write_text("rsa.generate_private_key(\n", encoding="utf-8")
    result = scanner.scan_path(tmp_path, max_file_bytes=50, python_mode="ast")
    assert result.incomplete_reasons == ("per_file_byte_limit", "python_ast_fallback")
    assert result.coverage["oversized_files"] == 1
    assert result.truncated
    payload = json.loads(to_json(result))
    props = json.loads(to_sarif(result))["runs"][0]["properties"]
    assert payload["incomplete_reasons"] == props["incompleteReasons"]
    assert payload["coverage"] == props["coverage"] == result.coverage
    assert payload["limits"] == props["limits"] == result.limits
    for report in (to_markdown(result), to_plan(result)):
        assert "per_file_byte_limit" in report
        assert "python_ast_fallback" in report
        assert "| oversized_files | 1 |" in report


def test_symlink_files_and_directories_not_followed(tmp_path):
    external = tmp_path / "outside"
    external.mkdir()
    (external / "secret.py").write_text("RS256", encoding="utf-8")
    project = tmp_path / "project"
    project.mkdir()
    try:
        (project / "link.py").symlink_to(external / "secret.py")
        (project / "linked").symlink_to(external, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    result = scanner.scan_path(project)
    assert result.coverage["symlink_entries"] == 2
    assert result.coverage["entries_seen"] == 2
    assert result.bytes_read == 0
    assert result.findings == ()


def test_read_error_counted_without_leaking_exception_text(tmp_path, monkeypatch):
    source = tmp_path / "a.py"
    source.write_text("RS256", encoding="utf-8")
    real_open = os.open

    def denied(path, *args, **kwargs):
        if Path(path) == source:
            raise PermissionError("PRIVATE ERROR CONTEXT")
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(scanner.os, "open", denied)
    result = scanner.scan_path(tmp_path)
    assert result.coverage["read_errors"] == 1
    assert result.incomplete_reasons == ("read_error",)
    assert "PRIVATE ERROR CONTEXT" not in to_json(result)


def test_directory_read_error_distinguished_from_file_errors(tmp_path, monkeypatch):
    def failed(*args, **kwargs):
        raise PermissionError("PRIVATE ERROR CONTEXT")

    monkeypatch.setattr(scanner.os, "scandir", failed)
    result = scanner.scan_path(tmp_path)
    assert result.coverage["traversal_errors"] == 1
    assert result.coverage["read_errors"] == 0
    assert result.incomplete_reasons == ("traversal_error",)
    assert "PRIVATE ERROR CONTEXT" not in to_json(result)


def test_changed_file_is_not_treated_as_complete_scan(tmp_path, monkeypatch):
    source = tmp_path / "a.py"
    source.write_text("RS256", encoding="utf-8")
    real_fstat = os.fstat
    calls = 0

    def changed(fd):
        nonlocal calls
        info = real_fstat(fd)
        calls += 1
        if calls == 2:
            return SimpleNamespace(
                st_mode=info.st_mode, st_dev=info.st_dev, st_ino=info.st_ino,
                st_size=info.st_size, st_mtime_ns=info.st_mtime_ns + 1,
                st_ctime_ns=info.st_ctime_ns,
            )
        return info

    monkeypatch.setattr(scanner.os, "fstat", changed)
    result = scanner.scan_path(source)
    assert result.coverage["changed_files"] == 1
    assert result.incomplete_reasons == ("file_changed",)
    assert result.bytes_read == 5
    assert result.bytes_scanned == 0
    assert result.findings == ()


def test_non_regular_file_is_explicitly_out_of_scope(tmp_path):
    if not hasattr(os, "mkfifo"):
        pytest.skip("FIFO unavailable")
    os.mkfifo(tmp_path / "pipe.py")
    result = scanner.scan_path(tmp_path)
    assert result.coverage["non_regular_files"] == 1
    assert result.skipped_files == 1
    assert result.bytes_read == 0


def test_invalid_entry_limit_refused(tmp_path):
    with pytest.raises(ValueError, match="max_entries"):
        scanner.scan_path(tmp_path, max_entries=0)
