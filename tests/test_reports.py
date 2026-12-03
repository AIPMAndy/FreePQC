import json
from pathlib import Path

from freepqc.report import to_json, to_markdown
from freepqc.scanner import scan_path


FIXTURE = Path(__file__).parent / "fixtures" / "vulnerable.py"


def test_json_report_has_schema_and_evidence():
    result = scan_path(FIXTURE)
    payload = json.loads(to_json(result))

    assert payload["schema_version"] == "1.0"
    assert payload["tool"] == "FreePQC"
    assert payload["findings_count"] > 0
    assert payload["findings"][0]["evidence"]


def test_markdown_report_has_limitations_and_locations():
    report = to_markdown(scan_path(FIXTURE))

    assert "# FreePQC readiness report" in report
    assert "Location:" in report
    assert "Bytes scanned:" in report
    assert "Scan truncated: no" in report
    assert "not a cryptographic audit" in report
    assert "Source code is not uploaded" in report
