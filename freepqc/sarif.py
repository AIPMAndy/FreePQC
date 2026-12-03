"""SARIF 2.1.0 output for engineering review, not vulnerability certification."""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import quote

from freepqc import __version__
from freepqc.rules import RULES
from freepqc.scanner import ScanResult


def to_sarif(result: ScanResult) -> str:
    """Export stable rule IDs and repository-relative artifact locations."""
    root = Path(result.root)
    source_root = root.parent if root.is_file() else root
    base_uri = source_root.as_uri().rstrip("/") + "/"
    rules = [
        {
            "id": rule.rule_id,
            "name": rule.title.replace(" ", ""),
            "shortDescription": {"text": rule.title},
            "fullDescription": {"text": rule.message},
            "help": {"text": rule.recommendation},
            "defaultConfiguration": {
                "level": "warning" if rule.severity in ("high", "medium") else "note"
            },
            "properties": {
                "tags": ["cryptography-inventory", "post-quantum-readiness"],
                "precision": "medium" if rule.confidence == "high" else "low",
                "problem.severity": "warning" if rule.severity == "high" else "recommendation",
            },
        }
        for rule in RULES
    ]
    results = [
        {
            "ruleId": item.rule_id,
            "level": "warning" if item.severity in ("high", "medium") else "note",
            "message": {
                "text": item.title + " — migration review marker, not proof of exploitability. "
                + item.recommendation
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": quote(item.file, safe="/"),
                            "uriBaseId": "%SRCROOT%",
                        },
                        "region": {"startLine": item.line},
                    }
                }
            ],
            "properties": {"reviewPriority": item.severity},
        }
        for item in result.findings
    ]
    return json.dumps(
        {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "FreePQC",
                            "version": __version__,
                            "informationUri": "https://github.com/AIPMAndy/FreePQC",
                            "rules": rules,
                        }
                    },
                    "originalUriBaseIds": {"%SRCROOT%": {"uri": base_uri}},
                    "results": results,
                    "properties": {
                        "scanTruncated": result.truncated,
                        "scannedFiles": result.scanned_files,
                        "skippedFiles": result.skipped_files,
                    },
                }
            ],
        },
        indent=2,
        ensure_ascii=False,
    ) + "\n"
