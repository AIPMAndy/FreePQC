"""Independent positive, negative and failure-path fixtures for AST mode."""

import json
import os
import stat

from freepqc.cli import main
from freepqc.python_ast import analyze_python
from freepqc.scanner import scan_path


def test_resolves_aliased_imports_and_literal_algorithms(tmp_path):
    source = tmp_path / "auth.py"
    source.write_text(
        'from cryptography.hazmat.primitives.asymmetric import rsa as keygen\n'
        'from cryptography.hazmat.primitives.asymmetric import ed25519 as ed\n'
        'import hashlib as digest\n'
        'import jwt as tokens\n'
        'keygen.generate_private_key(public_exponent=65537, key_size=2048)\n'
        'ed.Ed25519PrivateKey.generate()\n'
        'digest.new("sha1", b"not-exported")\n'
        'tokens.encode({}, "do-not-export", algorithm="RS256")\n',
        encoding="utf-8",
    )
    result = scan_path(source, python_mode="ast")
    found = {(item.line, item.rule_id) for item in result.findings}
    assert {(5, "PQC-001"), (6, "PQC-004"), (7, "CRYPTO-001"), (8, "PQC-006")} <= found
    assert all(item.analysis_method == "python-ast" for item in result.findings)
    assert "do-not-export" not in json.dumps(result.to_dict())
    assert "not-exported" not in json.dumps(result.to_dict())
    assert result.python_ast_files == 1
    assert not result.truncated


def test_comment_docstring_and_unrelated_code_do_not_create_ast_risk(tmp_path):
    source = tmp_path / "notes.py"
    source.write_text(
        '"""RSA migration notes: ECDSA, RS256."""\n'
        '# rsa.generate_private_key()\n'
        'label = "RS256"\n'
        'class Dummy:\n'
        '    def generate_private_key(self): pass\n'
        'rsa = Dummy()\n'
        'rsa.generate_private_key()\n',
        encoding="utf-8",
    )
    assert any(item.severity == "high" for item in scan_path(source).findings)
    result = scan_path(source, python_mode="ast")
    assert not result.findings
    assert result.python_ast_files == 1


def test_shadowed_import_is_not_resolved():
    signals = analyze_python(
        'import hashlib as h\n'
        'def f(h):\n'
        '    return h.sha1(b"demo")\n'
    )
    assert signals is not None
    assert all(item.rule_id != "CRYPTO-001" for item in signals)


def test_nested_import_not_mistaken_for_global():
    signals = analyze_python(
        'def f():\n'
        '    import hashlib as h\n'
        'h.sha1(b"demo")\n'
    )
    assert signals is not None
    assert all(item.rule_id != "CRYPTO-001" for item in signals)


def test_python_parse_error_reports_text_fallback_and_incomplete(tmp_path):
    source = tmp_path / "broken.py"
    source.write_text("rsa.generate_private_key(\n", encoding="utf-8")
    result = scan_path(source, python_mode="ast")
    assert result.python_ast_fallbacks == 1
    assert result.python_ast_files == 0
    assert result.truncated
    assert any(item.rule_id == "PQC-001" and item.analysis_method == "text"
               for item in result.findings)
    assert main(["scan", str(source), "--python-mode", "ast", "--fail-on-truncated"]) == 3


def test_ast_character_limit():
    from freepqc.python_ast import MAX_AST_CHARS
    assert analyze_python("#" * (MAX_AST_CHARS + 1)) is None


def test_ast_mode_still_scans_non_python_configuration(tmp_path):
    (tmp_path / "settings.yaml").write_text("jwt: RS256", encoding="utf-8")
    result = scan_path(tmp_path, python_mode="ast")
    assert result.python_ast_files == 0
    assert any(item.rule_id == "PQC-006" and item.analysis_method == "text"
               for item in result.findings)


def test_ast_findings_respect_limit(tmp_path):
    source = tmp_path / "auth.py"
    source.write_text(
        "import hashlib\nhashlib.md5(b'a')\nhashlib.sha1(b'b')\n", encoding="utf-8"
    )
    result = scan_path(source, python_mode="ast", max_findings=1)
    assert len(result.findings) == 1
    assert result.truncated


def test_report_file_is_owner_only_on_posix(tmp_path):
    source = tmp_path / "auth.py"
    source.write_text("import hashlib\n", encoding="utf-8")
    report = tmp_path / "output.json"
    assert main(["scan", str(source), "--format", "json", "--output", str(report)]) == 0
    if os.name == "posix":
        assert stat.S_IMODE(report.stat().st_mode) & 0o077 == 0


def test_markdown_escapes_scan_root_and_html(tmp_path):
    from freepqc.report import to_markdown
    project = tmp_path / "[click](evil)"
    project.mkdir()
    (project / "<unsafe>.py").write_text("rsa.generate_private_key()", encoding="utf-8")
    report = to_markdown(scan_path(project))
    assert "[click](evil)" not in report
    assert "<unsafe>" not in report
