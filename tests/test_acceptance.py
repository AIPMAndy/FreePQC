"""Independent acceptance cases: reproduce failures before applying fixes."""

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from freepqc.scanner import scan_path
from freepqc.report import to_markdown
from freepqc.planning import to_plan
from freepqc.sarif import to_sarif


def run_cli(*args):
    return subprocess.run(
        [sys.executable, "-m", "freepqc", *map(str, args)],
        capture_output=True, text=True, timeout=15,
    )


def test_acceptance_never_overwrites_existing_source(tmp_path):
    source = tmp_path / "service.py"
    original = "rsa.generate_private_key()\n"
    source.write_text(original, encoding="utf-8")

    completed = run_cli("scan", source, "--output", source)
    assert source.read_text(encoding="utf-8") == original
    assert completed.returncode != 0


def test_acceptance_does_not_follow_report_symlink(tmp_path):
    source = tmp_path / "service.py"
    original = "rsa.generate_private_key()\n"
    source.write_text(original, encoding="utf-8")
    report = tmp_path / "report.md"
    try:
        report.symlink_to(source)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")

    completed = run_cli("scan", source, "--output", report)
    assert source.read_text(encoding="utf-8") == original
    assert completed.returncode != 0


def test_acceptance_exclude_applies_to_explicit_file(tmp_path):
    source = tmp_path / "secret.py"
    source.write_text("rsa.generate_private_key()", encoding="utf-8")

    result = scan_path(source, excludes=["secret.py"])
    assert result.scanned_files == 0
    assert not result.findings


def test_acceptance_java_and_node_spacing_variants(tmp_path):
    java = tmp_path / "Crypto.java"
    java.write_text(
        'KeyPairGenerator.getInstance( "RSA", "do-not-export-this" );\n'
        'KeyAgreement.getInstance( "DH" );\n',
        encoding="utf-8",
    )
    node = tmp_path / "crypto.js"
    node.write_text(
        "crypto.generateKeyPairSync( 'rsa-pss', {} );\n",
        encoding="utf-8",
    )
    result = scan_path(tmp_path)
    expected = {
        ("Crypto.java", 1, "PQC-001"),
        ("Crypto.java", 2, "PQC-002"),
        ("crypto.js", 1, "PQC-001"),
    }
    assert expected <= {(f.file, f.line, f.rule_id) for f in result.findings}
    assert "do-not-export-this" not in json.dumps(result.to_dict())


def test_acceptance_rsa_signature_is_not_labeled_ecdsa(tmp_path):
    java = tmp_path / "Signature.java"
    java.write_text('Signature.getInstance("SHA256withRSA");', encoding="utf-8")
    findings = scan_path(java).findings
    assert any(f.rule_id == "PQC-006" for f in findings)
    assert any(f.algorithm == "RSA signatures" for f in findings if f.rule_id == "PQC-006")


def test_acceptance_markdown_escapes_untrusted_file_path(tmp_path):
    # Path text may be adversarial; no source path should produce a raw link.
    source = tmp_path / "[click](evil).py"
    source.write_text("rsa.generate_private_key()", encoding="utf-8")
    result = scan_path(tmp_path)
    for report in (to_markdown(result), to_plan(result)):
        assert "[click](evil)" not in report
        assert "click" in report


def test_acceptance_directory_walk_error_cannot_look_complete(tmp_path, monkeypatch):
    from freepqc import scanner

    def failed_walk(*args, **kwargs):
        if kwargs.get("onerror"):
            kwargs["onerror"](PermissionError("test traversal error"))
        return iter(())

    monkeypatch.setattr(scanner.os, "walk", failed_walk)
    result = scan_path(tmp_path)
    assert result.truncated
    assert result.scanned_files == 0


def test_acceptance_sarif_has_no_absolute_local_root(tmp_path):
    source = tmp_path / "a.py"
    source.write_text("rsa.generate_private_key()", encoding="utf-8")
    payload = json.loads(to_sarif(scan_path(tmp_path)))
    assert str(tmp_path) not in json.dumps(payload)
    location = payload["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == "a.py"


def test_acceptance_scan_real_mixed_project(tmp_path):
    files = {
        "service.py": "import hashlib\nhashlib.sha1(b'demo')\n",
        "auth.js": "const alg = 'RS256';\n",
        "settings.yaml": "group: X25519MLKEM768\n",
        "safe.txt": "Hello world.\n",
        "secrets.json": '{"token":"not-for-export","alg":"RS256"}',
    }
    for path, body in files.items():
        (tmp_path / path).write_text(body, encoding="utf-8")
    completed = run_cli("scan", tmp_path, "--format", "json")
    assert completed.returncode == 0, completed.stderr
    payload = json.loads(completed.stdout)
    assert payload["scanned_files"] == 4
    assert payload["skipped_files"] == 1
    assert {"PQC-006", "PQC-005", "CRYPTO-001"} <= {f["rule_id"] for f in payload["findings"]}
    assert all(f["file"] != "safe.txt" for f in payload["findings"])
    assert all(f["file"] != "secrets.json" for f in payload["findings"])
    assert "not-for-export" not in completed.stdout


def test_acceptance_ecdsa_signature_stays_in_ecdsa_rule(tmp_path):
    source = tmp_path / "Signature.java"
    source.write_text('Signature.getInstance("SHA256withECDSA");', encoding="utf-8")
    findings = scan_path(source).findings
    assert any(f.rule_id == "PQC-004" for f in findings)
    assert not any(f.rule_id == "PQC-006" for f in findings)


def test_acceptance_ssh_rsa_is_classified_as_signature(tmp_path):
    source = tmp_path / "sshd.conf"
    source.write_text("HostKeyAlgorithms ssh-rsa", encoding="utf-8")
    findings = scan_path(source).findings
    assert any(item.rule_id == "PQC-006" for item in findings)
    assert not any(item.rule_id == "PQC-001" for item in findings)
