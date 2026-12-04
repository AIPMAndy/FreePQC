"""Offline comparison of compatible, reviewed FreePQC JSON reports."""

from __future__ import annotations

from collections import Counter, defaultdict
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import stat

from freepqc import __version__
from freepqc.rules import RULES
from freepqc.scanner import (
    COVERAGE_KEYS, SENSITIVE_DIRECTORIES, _identity, _is_linklike, _is_sensitive,
)

MAX_REPORT_BYTES = 32_000_000
MAX_REPORT_FINDINGS = 50_000
PRIORITIES = {rule.rule_id: rule.severity for rule in RULES}
METHODS = {"text", "python-ast"}


def _no_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key in report.")
        result[key] = value
    return result


def load_report(path: str | Path) -> dict:
    """Read an explicitly selected regular JSON report, with a fixed size bound."""
    path = Path(path).expanduser()
    try:
        before = path.lstat()
        if _is_linklike(before) or not stat.S_ISREG(before.st_mode):
            raise ValueError("Report input must be a regular, non-link file.")
        resolved = path.resolve(strict=True)
        if path.suffix.lower() != ".json" or any(
            _is_sensitive(p)
            or any(part.lower() in SENSITIVE_DIRECTORIES for part in p.parent.parts)
            for p in (path.absolute(), resolved)
        ):
            raise ValueError("Report input must be a non-sensitive JSON file.")
        if before.st_size > MAX_REPORT_BYTES:
            raise ValueError("Report exceeds the comparison input size limit.")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or _identity(before) != _identity(info):
                raise ValueError("Report changed before reading.")
            raw = stream.read(MAX_REPORT_BYTES + 1)
            if (len(raw) > MAX_REPORT_BYTES or len(raw) != info.st_size
                    or _identity(info) != _identity(os.fstat(stream.fileno()))):
                raise ValueError("Report changed during reading or exceeds the input size limit.")
    except OSError:
        raise ValueError("Unable to read selected report.") from None
    if b"-----BEGIN " in raw and b"PRIVATE KEY-----" in raw:
        raise ValueError("Report appears to contain private-key material.")
    try:
        payload = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_no_duplicate_keys)
    except (UnicodeError, ValueError, RecursionError):
        raise ValueError("Invalid or excessively nested JSON report.") from None
    if not isinstance(payload, dict):
        raise ValueError("Expected a FreePQC JSON report object.")
    return payload


def _validate(report: dict) -> Counter:
    if not isinstance(report, dict):
        raise ValueError("Expected a FreePQC JSON report object.")
    if (report.get("tool") != "FreePQC" or report.get("schema_version") != "1.0"
            or report.get("tool_version") != __version__):
        raise ValueError("Reports must use the current FreePQC version and schema; re-scan both.")
    if report.get("truncated") is not False or report.get("incomplete_reasons") != []:
        raise ValueError("Incomplete scans cannot be compared.")
    signature = report.get("scope_fingerprint")
    if not isinstance(signature, str) or not re.fullmatch(r"[0-9a-f]{64}", signature):
        raise ValueError("Report has no supported scope fingerprint; re-scan both.")
    coverage = report.get("coverage")
    if (not isinstance(coverage, dict) or set(coverage) != set(COVERAGE_KEYS)
            or any(type(value) is not int or value < 0 for value in coverage.values())):
        raise ValueError("Invalid coverage metadata.")
    for field in ("scanned_files", "skipped_files", "python_ast_fallbacks"):
        if type(report.get(field)) is not int or report[field] < 0:
            raise ValueError("Invalid coverage metadata.")
    if (coverage["candidate_files"] != report["scanned_files"] + report["skipped_files"]
            or any(coverage[field] for field in ("read_errors", "traversal_errors",
                   "changed_files", "oversized_files", "byte_budget_files"))
            or report["python_ast_fallbacks"]):
        raise ValueError("Inconsistent or incomplete coverage metadata.")
    findings = report.get("findings")
    if (not isinstance(findings, list) or len(findings) > MAX_REPORT_FINDINGS
            or type(report.get("findings_count")) is not int
            or report["findings_count"] != len(findings)):
        raise ValueError("Invalid report finding count or comparison finding limit exceeded.")
    counts = Counter()
    for item in findings:
        if not isinstance(item, dict):
            raise ValueError("Invalid finding object.")
        rule_id = item.get("rule_id")
        method = item.get("analysis_method")
        path = item.get("file")
        marker = item.get("evidence")
        line = item.get("line")
        if (not isinstance(rule_id, str) or rule_id not in PRIORITIES
                or item.get("severity") != PRIORITIES[rule_id]
                or not isinstance(method, str) or method not in METHODS
                or type(line) is not int or line < 1
                or not isinstance(marker, str) or not 0 < len(marker) <= 256
                or not isinstance(path, str) or not 0 < len(path) <= 4096):
            raise ValueError("Invalid finding metadata.")
        # Reports contain relative POSIX paths; reject ambiguous/unsafe input
        # instead of interpreting it as a path or echoing arbitrary input.
        if (not path or any(part in {"", ".", ".."} for part in path.split("/"))
                or PurePosixPath(path).is_absolute() or PureWindowsPath(path).drive
                or "\\" in path or any(not char.isprintable() for char in path)):
            raise ValueError("Invalid finding path.")
        counts[(rule_id, path, method, marker)] += 1
    return counts


def compare_reports(previous: dict, current: dict) -> dict:
    """Compare multisets, ignoring line shifts but preserving marker multiplicity.

    This compares visible source signals, not vulnerabilities or actual deployment.
    Both reports must come from the same user-reviewed project and scan scope.
    """
    old = _validate(previous)
    new = _validate(current)
    if previous["scope_fingerprint"] != current["scope_fingerprint"]:
        raise ValueError("Scan scope differs; re-scan both with identical settings.")
    added = new - old
    removed = old - new
    unchanged = old & new
    groups = defaultdict(lambda: {"added": 0, "removed": 0, "unchanged": 0})
    for label, values in (("added", added), ("removed", removed), ("unchanged", unchanged)):
        for (rule_id, path, method, _marker), count in values.items():
            groups[(rule_id, path, method)][label] += count
    changes = [
        {"rule_id": rule, "severity": PRIORITIES[rule], "file": path,
         "analysis_method": method, **counts}
        for (rule, path, method), counts in sorted(groups.items())
        if counts["added"] or counts["removed"]
    ]
    return {
        "schema_version": "1.0",
        "tool": "FreePQC compare",
        "tool_version": __version__,
        "scope_fingerprint": current["scope_fingerprint"],
        "added": sum(added.values()),
        "removed": sum(removed.values()),
        "unchanged": sum(unchanged.values()),
        "changes": changes,
        "coverage_delta": {
            field: current["coverage"][field] - previous["coverage"][field]
            for field in COVERAGE_KEYS
        },
        "limitations": [
            "Source-signal comparison only; not a vulnerability or migration audit.",
            "Use reviewed reports from the same project; scope matching does not authenticate provenance.",
            "Line shifts are ignored; identical markers are counted, not individually tracked.",
            "Renames, exclusions, skipped inputs and marker changes can appear as additions/removals.",
            "A removed marker does not prove remediation; zero additions does not prove safety.",
            "Coverage deltas describe observed counts only; review changes in skipped or excluded input.",
            "Reports and comparison results contain sensitive relative path metadata.",
        ],
    }
