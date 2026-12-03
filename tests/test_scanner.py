from pathlib import Path

from freepqc.scanner import scan_path


FIXTURES = Path(__file__).parent / "fixtures"


def test_detects_classical_public_key_and_legacy_hash_signals():
    result = scan_path(FIXTURES / "vulnerable.py")
    rule_ids = {finding.rule_id for finding in result.findings}

    assert {"PQC-001", "PQC-002", "PQC-003", "PQC-004", "CRYPTO-001"} <= rule_ids
    assert result.scanned_files == 1


def test_detects_pqc_markers_as_inventory_only():
    result = scan_path(FIXTURES / "pqc_markers.py")
    pqc_findings = [item for item in result.findings if item.rule_id == "PQC-005"]

    assert len(pqc_findings) == 3
    assert all(item.severity == "info" for item in pqc_findings)
    assert any(item.rule_id == "CRYPTO-004" for item in result.findings)


def test_skips_private_key_files_and_ignored_directories(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "src" / "app.py").write_text("print('hello')", encoding="utf-8")
    (tmp_path / "node_modules" / "dep.js").write_text("RSA", encoding="utf-8")
    (tmp_path / "server.pem").write_text("RSA PRIVATE KEY", encoding="utf-8")

    result = scan_path(tmp_path)

    assert result.scanned_files == 1
    assert result.skipped_files == 1
    assert result.findings == ()


def test_supports_exclude_globs(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("rsa.generate_private_key()", encoding="utf-8")
    (tmp_path / "tests.py").write_text("rsa.generate_private_key()", encoding="utf-8")

    result = scan_path(tmp_path, excludes=["src/*"])

    assert result.scanned_files == 1
    assert all(item.file == "tests.py" for item in result.findings)


def test_rejects_missing_target(tmp_path):
    missing = tmp_path / "does-not-exist"

    try:
        scan_path(missing)
    except FileNotFoundError:
        return
    raise AssertionError("Expected FileNotFoundError")


def test_rejects_invalid_max_file_size(tmp_path):
    try:
        scan_path(tmp_path, max_file_bytes=0)
    except ValueError:
        return
    raise AssertionError("Expected ValueError")


def test_evidence_does_not_leak_adjacent_secrets(tmp_path):
    source = tmp_path / "auth.py"
    source.write_text('from cryptography.hazmat.primitives.asymmetric import rsa, ec  # token="do-not-print-this"', encoding="utf-8")

    result = scan_path(source)
    payload = result.to_dict()

    assert any(item.evidence == "rsa" for item in result.findings)
    assert "do-not-print-this" not in str(payload)


def test_skips_files_over_size_limit(tmp_path):
    source = tmp_path / "large.py"
    source.write_text("x" * 100, encoding="utf-8")

    result = scan_path(source, max_file_bytes=10)

    assert result.scanned_files == 0
    assert result.skipped_files == 1


def test_file_count_limit_marks_scan_incomplete(tmp_path):
    (tmp_path / "one.py").write_text("print('one')", encoding="utf-8")
    (tmp_path / "two.py").write_text("print('two')", encoding="utf-8")

    result = scan_path(tmp_path, max_files=1)

    assert result.scanned_files == 1
    assert result.truncated is True


def test_total_byte_limit_marks_scan_incomplete(tmp_path):
    (tmp_path / "one.py").write_text("print('one')", encoding="utf-8")
    (tmp_path / "two.py").write_text("print('two')", encoding="utf-8")

    result = scan_path(tmp_path, max_total_bytes=12)

    assert result.bytes_scanned <= 12
    assert result.truncated is True


def test_finding_limit_marks_scan_incomplete(tmp_path):
    source = tmp_path / "crypto.py"
    source.write_text("rsa.generate_private_key()\nrsa.generate_private_key()\n", encoding="utf-8")

    result = scan_path(source, max_findings=1)

    assert len(result.findings) == 1
    assert result.truncated is True


def test_report_root_is_portable_and_does_not_leak_absolute_path(tmp_path):
    import json
    from freepqc.report import to_json, to_markdown

    (tmp_path / "app.py").write_text("rsa.generate_private_key()", encoding="utf-8")
    result = scan_path(tmp_path)

    assert result.root == tmp_path.name
    assert str(tmp_path) not in to_json(result)
    assert str(tmp_path) not in to_markdown(result)


def test_single_file_exclude_supports_relative_parent_glob(tmp_path, monkeypatch):
    project = tmp_path / "project"
    source_dir = project / "src"
    source_dir.mkdir(parents=True)
    source = source_dir / "secret.py"
    source.write_text("rsa.generate_private_key()", encoding="utf-8")
    monkeypatch.chdir(project)

    result = scan_path(Path("src") / "secret.py", excludes=["src/*"])
    assert result.scanned_files == 0
    assert result.findings == ()
