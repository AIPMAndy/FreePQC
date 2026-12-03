"""Markdown and JSON report renderers."""

from __future__ import annotations

from collections import Counter
import html
import json
import re

from freepqc.scanner import ScanResult


def _escape_markdown(value: str) -> str:
    """Escape untrusted file paths and marker text before Markdown rendering."""
    value = html.escape(value.replace("\r", " ").replace("\n", " "), quote=False)
    return re.sub(r"([\\`*_{}\[\]<>()#+.!|])", r"\\\1", value)


def to_json(result: ScanResult) -> str:
    return json.dumps(result.to_dict(), indent=2, ensure_ascii=False) + "\n"


def to_markdown(result: ScanResult) -> str:
    counts = Counter(item.severity for item in result.findings)
    lines = [
        "# FreePQC readiness report",
        "",
        "> Automated pattern-based triage. This report is not a cryptographic audit, "
        "compliance certification, or proof of post-quantum readiness.",
        "",
        f"- Scan target: {_escape_markdown(result.root)}",
        f"- Files scanned: {result.scanned_files}",
        f"- Files skipped: {result.skipped_files}",
        f"- Bytes scanned: {result.bytes_scanned}",
        f"- Bytes read: {result.bytes_read}",
        f"- Scan truncated: {'yes' if result.truncated else 'no'}",
        f"- Findings: {len(result.findings)}",
        f"- Python mode: {result.python_mode}; AST files: {result.python_ast_files}; "
        f"AST fallbacks: {result.python_ast_fallbacks}",
        f"- High: {counts.get('high', 0)} · Medium: {counts.get('medium', 0)} · "
        f"Info: {counts.get('info', 0)}",
        "",
    ]

    if not result.findings:
        lines.extend([
            "## Result",
            "",
            "No configured pattern matches were found. This does **not** prove "
            "that the project is post-quantum ready.",
            "",
        ])
    else:
        lines.extend(["## Findings", ""])
        for index, finding in enumerate(result.findings, start=1):
            evidence = _escape_markdown(finding.evidence)
            safe_file = _escape_markdown(finding.file)
            lines.extend([
                f"### {index}. [{finding.severity.upper()}] {finding.rule_id}: {finding.title}",
                "",
                f"- **Category:** {finding.category}",
                f"- **Algorithm / signal:** {finding.algorithm}",
                f"- **Location:** {safe_file}:{finding.line}",
                f"- **Confidence:** {finding.confidence}",
                f"- **Analysis method:** {finding.analysis_method}",
                f"- **Evidence:** {evidence}",
                "",
                finding.message,
                "",
                f"**Suggested next step:** {finding.recommendation}",
                "",
            ])

    lines.extend([
        "## Important limitations",
        "",
        "- High means migration-review priority, not proof of an exploitable vulnerability.",
        "- Pattern matching can produce false positives and false negatives.",
        "- Dynamic algorithm selection, generated code, binaries, vendored code, "
        "runtime configuration, and external services may not be covered.",
        "- A PQC algorithm name is not proof of a correct or validated implementation.",
        "- Do not change cryptographic algorithms by search-and-replace. Validate "
        "protocol compatibility, implementation quality, key lifecycle, and rollback.",
        "- Have qualified security engineers review important findings.",
    ])
    if result.truncated:
        lines.append(
            "- A configured limit, read/traversal error, or Python AST fallback occurred; this report is incomplete."
        )
    lines.extend([
        "",
        "Generated locally by FreePQC. Source code is not uploaded; only matched markers "
        "are included as evidence.",
        "",
    ])
    return "\n".join(lines)
