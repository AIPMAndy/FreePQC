import json
import os
from pathlib import Path

from freepqc import __version__
from freepqc.cli import main
from freepqc.scanner import scan_path
from freepqc.planning import to_plan
from freepqc.sarif import to_sarif


def test_sarif_rule_ids_and_relative_uri(tmp_path):
    source = tmp_path / "a file.py"
    source.write_text("rsa.generate_private_key()\n", encoding="utf-8")
    result = scan_path(tmp_path)
    payload = json.loads(to_sarif(result))
    run = payload["runs"][0]
    assert payload["version"] == "2.1.0"
    assert run["tool"]["driver"]["version"] == __version__
    item = run["results"][0]
    assert item["ruleId"] == "PQC-001"
    assert item["level"] == "warning"
    loc = item["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "a%20file.py"
    assert loc["region"]["startLine"] == 1
    assert "security-severity" not in run["tool"]["driver"]["rules"][0]["properties"]


def test_plan_groups_by_rule_and_file(tmp_path):
    (tmp_path / "auth.py").write_text(
        "rsa.generate_private_key()\nrsa.generate_private_key()\n", encoding="utf-8"
    )
    plan = to_plan(scan_path(tmp_path))
    assert "| high | PQC-001 | auth.py | 1, 2 | Unassigned / verify |" in plan
    assert "not a security audit" in plan
    assert "scenarios, not forecasts" in plan


def test_ec_and_java_signature_markers_do_not_capture_adjacent_secret(tmp_path):
    source = tmp_path / "Crypto.java"
    source.write_text(
        'KeyPairGenerator.getInstance("RSA", "secret-value");\n'
        'Signature.getInstance("SHA256withECDSA", "secret-value");\n',
        encoding="utf-8",
    )
    result = scan_path(source)
    assert {"PQC-001", "PQC-004"} <= {item.rule_id for item in result.findings}
    assert "secret-value" not in json.dumps(result.to_dict())


def test_node_and_jwt_markers(tmp_path):
    source = tmp_path / "auth.js"
    source.write_text(
        "crypto.generateKeyPairSync('rsa', {});\n"
        "const alg = 'RS256';\nconst ecAlg = 'ES256';\n",
        encoding="utf-8",
    )
    found = scan_path(source).findings
    assert any(item.rule_id == "PQC-001" and item.line == 1 for item in found)
    assert any(item.rule_id == "PQC-006" and item.line == 2 for item in found)
    assert any(item.rule_id == "PQC-004" and item.line == 3 for item in found)


def test_skip_embedded_private_key_and_env_file(tmp_path):
    (tmp_path / "config.json").write_text(
        '{"key":"-----BEGIN PRIVATE KEY----- FAKE -----END PRIVATE KEY-----",'
        '"algorithm":"RS256"}', encoding="utf-8"
    )
    (tmp_path / ".env.local").write_text("JWT_ALG=RS256", encoding="utf-8")
    result = scan_path(tmp_path)
    assert result.findings == ()
    assert result.skipped_files == 2


def test_skip_named_pipe(tmp_path):
    if not hasattr(os, "mkfifo"):
        return
    os.mkfifo(tmp_path / "blocked.py")
    result = scan_path(tmp_path)
    assert result.skipped_files == 1
    assert result.scanned_files == 0


def test_binary_bytes_count_against_total_budget(tmp_path):
    (tmp_path / "a.py").write_bytes(b"\x00" * 10)
    (tmp_path / "b.py").write_text("rsa.generate_private_key()", encoding="utf-8")
    result = scan_path(tmp_path, max_total_bytes=20)
    assert result.bytes_read == 10
    assert result.bytes_scanned == 0
    assert result.truncated


def test_cli_new_formats(tmp_path, capsys):
    (tmp_path / "a.py").write_text("rsa.generate_private_key()", encoding="utf-8")
    assert main(["scan", str(tmp_path), "--format", "sarif"]) == 0
    assert json.loads(capsys.readouterr().out)["version"] == "2.1.0"
    assert main(["scan", str(tmp_path), "--format", "plan"]) == 0
    assert "migration worklist" in capsys.readouterr().out


def test_skipped_oversized_file_is_incomplete(tmp_path):
    (tmp_path / "a.py").write_text("x" * 100, encoding="utf-8")
    assert scan_path(tmp_path, max_file_bytes=10).truncated


def test_rsa_signature_uses_dedicated_rule(tmp_path):
    source = tmp_path / "Signature.java"
    source.write_text('Signature.getInstance("SHA256withRSA");', encoding="utf-8")
    findings = scan_path(source).findings
    assert any(item.rule_id == "PQC-006" for item in findings)
    assert not any(item.rule_id == "PQC-004" for item in findings)
