"""Inventory contract, privacy and hostile filename regression tests."""

from collections import Counter
import json
import os

import pytest

from freepqc.cli import main
from freepqc.inventory import REVIEW_TRACKS, build_inventory, to_inventory
from freepqc.planning import to_plan
from freepqc.report import to_json, to_markdown
from freepqc.rules import RULES
from freepqc.sarif import to_sarif
from freepqc.scanner import scan_path


def test_inventory_contract_and_grouping(tmp_path):
    (tmp_path / "app.py").write_text(
        'rsa.generate_private_key()\nrsa.generate_private_key()\n# RS256 and ES256\n',
        encoding="utf-8",
    )
    result = scan_path(tmp_path)
    payload = json.loads(to_inventory(result))
    assert set(payload) == {
        "schema_version", "tool", "tool_version", "inventory_kind", "scan_scope",
        "marker_count", "group_count", "groups", "limitations",
    }
    assert payload["schema_version"] == "1.0"
    assert payload["tool"] == "FreePQC inventory"
    assert payload["inventory_kind"] == "unverified-source-marker-groups"
    assert payload["marker_count"] == len(result.findings)
    assert payload["group_count"] == len(payload["groups"])
    assert sum(group["marker_count"] for group in payload["groups"]) == len(result.findings)
    assert set(payload["scan_scope"]) == {
        "truncated", "incomplete_reasons", "coverage", "limits", "scope_fingerprint",
        "scanned_files", "skipped_files", "python_mode", "python_ast_files", "python_ast_fallbacks",
    }
    rsa = next(g for g in payload["groups"] if g["rule_id"] == "PQC-001")
    assert set(rsa) == {
        "group_id", "rule_id", "file", "category", "algorithm_signal", "review_priority",
        "review_track", "review_status", "marker_count", "locations", "suggested_review",
        "review_fields",
    }
    assert rsa["file"] == "app.py"
    assert rsa["marker_count"] == 2
    assert rsa["review_track"] == "public-key-purpose-unconfirmed"
    assert [loc["line"] for loc in rsa["locations"]] == [1, 2]
    assert all(set(loc) == {"line", "analysis_method", "confidence", "count"}
               for group in payload["groups"] for loc in group["locations"])
    assert rsa["review_status"] == "unverified"
    assert all(value is None for group in payload["groups"] for value in group["review_fields"].values())
    assert rsa["review_fields"]["business_migration_priority"] is None
    assert rsa["review_fields"]["data_confidentiality_months"] is None
    assert rsa["review_fields"]["signature_trust_months"] is None
    assert set(REVIEW_TRACKS) == {rule.rule_id for rule in RULES}


def test_inventory_ids_stable_across_line_shift(tmp_path):
    path = tmp_path / "app.py"
    path.write_text("RS256\n", encoding="utf-8")
    first = build_inventory(scan_path(tmp_path))["groups"][0]
    path.write_text("# unrelated\nRS256\n", encoding="utf-8")
    second = build_inventory(scan_path(tmp_path))["groups"][0]
    assert first["group_id"] == second["group_id"]
    assert first["locations"][0]["line"] == 1
    assert second["locations"][0]["line"] == 2
    path.rename(tmp_path / "renamed.py")
    third = build_inventory(scan_path(tmp_path))["groups"][0]
    assert third["group_id"] != first["group_id"]


def test_inventory_preserves_review_tracks_without_claiming_use(tmp_path):
    path = tmp_path / "config.txt"
    path.write_text("Diffie-Hellman\nRS256\nX25519MLKEM768\nMD5\nTLSv1.3\nAES256\n",
                    encoding="utf-8")
    groups = build_inventory(scan_path(tmp_path))["groups"]
    tracks = {g["rule_id"]: g["review_track"] for g in groups}
    assert tracks["PQC-002"] == "key-establishment-review"
    assert tracks["PQC-006"] == "signature-review"
    assert tracks["PQC-005"] == "pqc-implementation-verification"
    assert tracks["CRYPTO-001"] == "legacy-hash-review"
    assert tracks["CRYPTO-002"] == "protocol-configuration-review"
    assert tracks["CRYPTO-004"] == "symmetric-or-hash-review"
    assert all(g["review_fields"]["deployment_verified"] is None for g in groups)


def test_inventory_ast_locations_and_counts(tmp_path):
    path = tmp_path / "auth.py"
    path.write_text(
        'import jwt\njwt.encode({}, "private-value", algorithm="RS256")\n',
        encoding="utf-8",
    )
    result = scan_path(path, python_mode="ast")
    payload = build_inventory(result)
    group = next(g for g in payload["groups"] if g["rule_id"] == "PQC-006")
    assert group["locations"][0]["analysis_method"] == "python-ast"
    assert group["locations"][0]["line"] == 2
    assert payload["scan_scope"]["python_ast_files"] == 1
    counts = Counter((f.rule_id, f.file) for f in result.findings)
    assert all(sum(loc["count"] for loc in g["locations"]) == counts[(g["rule_id"], g["file"])]
               for g in payload["groups"])


def test_inventory_privacy_and_determinism(tmp_path):
    path = tmp_path / "auth.py"
    path.write_text('jwt_alg = "RS256" # adjacent-private-token\n', encoding="utf-8")
    (tmp_path / ".env").write_text("private-credential", encoding="utf-8")
    (tmp_path / "hidden.py").write_text("RS256", encoding="utf-8")
    options = {"excludes": ["hidden.py"]}
    a = to_inventory(scan_path(tmp_path, **options))
    b = to_inventory(scan_path(tmp_path, **options))
    assert a == b
    for secret in (str(tmp_path), "adjacent-private-token", "private-credential", "hidden.py", ".env"):
        assert secret not in a
    assert all("evidence" not in group for group in json.loads(a)["groups"])


def test_inventory_empty_scan_does_not_imply_ready(tmp_path):
    payload = build_inventory(scan_path(tmp_path))
    assert payload["groups"] == []
    assert payload["marker_count"] == payload["group_count"] == 0
    assert any("does not establish readiness" in message for message in payload["limitations"])


def test_inventory_incomplete_scan_and_cli_exit(tmp_path, capsys):
    (tmp_path / "a.py").write_text("RS256", encoding="utf-8")
    (tmp_path / "b.py").write_text("RS256", encoding="utf-8")
    assert main(["scan", str(tmp_path), "--format", "inventory",
                 "--max-files", "1", "--fail-on-truncated"]) == 3
    payload = json.loads(capsys.readouterr().out)
    assert payload["scan_scope"]["truncated"] is True
    assert payload["scan_scope"]["incomplete_reasons"] == ["file_limit"]
    assert main(["scan", str(tmp_path), "--format", "inventory", "--fail-on", "high"]) == 2


def test_inventory_output_is_exclusive(tmp_path):
    source = tmp_path / "a.py"
    source.write_text("RS256", encoding="utf-8")
    output = tmp_path / "inventory.json"
    args = ["scan", str(source), "--format", "inventory", "--output", str(output)]
    assert main(args) == 0
    original = output.read_bytes()
    assert json.loads(original)["group_count"] == 1
    assert main(args) == 1
    assert output.read_bytes() == original


@pytest.mark.skipif(os.name != "posix", reason="POSIX-only hostile filename fixtures")
@pytest.mark.parametrize("name", [b"bad\xff.py", b"bad\n.py", b"bad\x1b.py", b"bad\\name.py", b"C:bad.py"])
def test_unrepresentable_path_is_skipped_before_read(tmp_path, name):
    path = os.path.join(os.fsencode(tmp_path), name)
    with open(path, "wb") as stream:
        stream.write(b"RS256")
    result = scan_path(tmp_path)
    assert result.truncated
    assert result.incomplete_reasons == ("unrepresentable_path",)
    assert result.coverage["unrepresentable_paths"] == 1
    assert result.skipped_files == 1
    assert result.scanned_files == result.bytes_read == 0
    for report in (to_json(result), to_markdown(result), to_sarif(result),
                   to_plan(result), to_inventory(result)):
        report.encode("utf-8")
        assert "unrepresentable_path" in report
        assert "bad" not in report


@pytest.mark.skipif(os.name != "posix", reason="POSIX-only hostile filename fixtures")
def test_unrepresentable_root_label_does_not_break_reports(tmp_path):
    root = tmp_path / "bad\nroot"
    root.mkdir()
    (root / "safe.py").write_text("RS256", encoding="utf-8")
    result = scan_path(root)
    assert result.scanned_files == 1
    assert result.root == "[nonportable scan root]"
    assert "bad\nroot" not in to_json(result)
    assert "bad\nroot" not in to_markdown(result)


def test_portable_unicode_filename_supported(tmp_path):
    (tmp_path / "认证.py").write_text("RS256", encoding="utf-8")
    result = scan_path(tmp_path)
    assert result.findings[0].file == "认证.py"
    assert not result.truncated
    assert json.loads(to_inventory(result))["groups"][0]["file"] == "认证.py"
    assert "%E8%AE%A4%E8%AF%81.py" in to_sarif(result)
