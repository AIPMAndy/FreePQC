"""Machine-readable source-marker review worklist; no runtime claims."""

from __future__ import annotations

from collections import Counter, defaultdict
import hashlib
import json

from freepqc import __version__
from freepqc.scanner import Finding, ScanResult


# Review tracks, not claims about actual deployed use or business urgency.
REVIEW_TRACKS = {
    "PQC-001": "public-key-purpose-unconfirmed",
    "PQC-002": "key-establishment-review",
    "PQC-003": "public-key-purpose-unconfirmed",
    "PQC-004": "signature-review",
    "PQC-006": "signature-review",
    "PQC-005": "pqc-implementation-verification",
    "CRYPTO-001": "legacy-hash-review",
    "CRYPTO-002": "protocol-configuration-review",
    "CRYPTO-003": "dependency-review",
    "CRYPTO-004": "symmetric-or-hash-review",
}
PRIORITIES = {"high": 0, "medium": 1, "info": 2}


def _group_id(rule_id: str, file: str) -> str:
    # Stable within a project across line shifts. Not a repository identity,
    # finding fingerprint, signature, or authentication mechanism.
    encoded = json.dumps([rule_id, file], ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("ascii")).hexdigest()


def _review_fields() -> dict:
    # Never infer business context from an algorithm marker.
    return {
        "system": None,
        "owner": None,
        "deployment_verified": None,
        "cryptographic_purpose": None,
        "protocol": None,
        "dependency_version": None,
        "vendor_support": None,
        "business_criticality": None,
        "data_confidentiality_months": None,
        "signature_trust_months": None,
        "migration_lead_months": None,
        "interoperability_requirements": None,
        "rollback_requirements": None,
        "business_migration_priority": None,
    }


def build_inventory(result: ScanResult) -> dict:
    grouped: dict[tuple[str, str], list[Finding]] = defaultdict(list)
    for item in result.findings:
        grouped[(item.rule_id, item.file)].append(item)

    rows = []
    for (rule_id, file), findings in sorted(
        grouped.items(),
        key=lambda pair: (PRIORITIES[pair[1][0].severity], pair[0][1], pair[0][0]),
    ):
        first = findings[0]
        locations = Counter((item.line, item.analysis_method, item.confidence) for item in findings)
        rows.append({
            "group_id": _group_id(rule_id, file),
            "rule_id": rule_id,
            "file": file,
            "category": first.category,
            "algorithm_signal": first.algorithm,
            "review_priority": first.severity,
            "review_track": REVIEW_TRACKS[rule_id],
            "review_status": "unverified",
            "marker_count": len(findings),
            "locations": [
                {"line": line, "analysis_method": method, "confidence": confidence, "count": count}
                for (line, method, confidence), count in sorted(locations.items())
            ],
            "suggested_review": first.recommendation,
            "review_fields": _review_fields(),
        })

    return {
        "schema_version": "1.0",
        "tool": "FreePQC inventory",
        "tool_version": __version__,
        "inventory_kind": "unverified-source-marker-groups",
        "scan_scope": {
            "truncated": result.truncated,
            "incomplete_reasons": list(result.incomplete_reasons),
            "coverage": dict(result.coverage),
            "limits": dict(result.limits),
            "scope_fingerprint": result.scope_fingerprint,
            "scanned_files": result.scanned_files,
            "skipped_files": result.skipped_files,
            "python_mode": result.python_mode,
            "python_ast_files": result.python_ast_files,
            "python_ast_fallbacks": result.python_ast_fallbacks,
        },
        "marker_count": len(result.findings),
        "group_count": len(rows),
        "groups": rows,
        "limitations": [
            "Source-marker review groups, not a verified cryptographic asset or deployment inventory.",
            "Review priority is a rule-level triage hint, not business migration urgency.",
            "All review fields start null; qualified reviewers must establish actual deployment and context.",
            "For confidentiality, evaluate data lifetime and migration lead time against hypothetical risk horizons, not forecasts.",
            "Assess signature trust lifetime separately; never infer it from a confidentiality horizon.",
            "Group IDs are stable for a rule and relative file within a project; they do not authenticate a project or track individual markers.",
            "Incomplete scans may omit groups or locations; a clean scan does not establish readiness.",
            "Report contains relative path metadata; keep locally and review before sharing.",
        ],
    }


def to_inventory(result: ScanResult) -> str:
    return json.dumps(build_inventory(result), indent=2, ensure_ascii=True) + "\n"
