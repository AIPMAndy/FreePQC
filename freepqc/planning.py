"""Build a local, evidence-linked migration review worklist."""

from __future__ import annotations

from collections import defaultdict

from freepqc.scanner import Finding, ScanResult
from freepqc.report import coverage_lines


def _text(value: str) -> str:
    # File paths are untrusted text. Avoid introducing HTML or Markdown links.
    return (
        value.replace("\\", "\\\\").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        .replace("|", "\\|").replace("[", "\\[").replace("]", "\\]")
        .replace("(", "\\(").replace(")", "\\)")
        .replace("`", "\\`").replace("\r", " ").replace("\n", " ")
    )


def to_plan(result: ScanResult) -> str:
    groups: dict[tuple[str, str], list[Finding]] = defaultdict(list)
    for finding in result.findings:
        groups[(finding.rule_id, finding.file)].append(finding)
    ordered = sorted(
        groups.values(),
        key=lambda rows: ({"high": 0, "medium": 1, "info": 2}[rows[0].severity],
                          rows[0].file, rows[0].rule_id),
    )
    lines = [
        "# FreePQC migration worklist",
        "",
        "This is a planning aid based on visible source markers, not a security audit, "
        "certification, verified deployment inventory, or quantum-computer forecast.",
        "",
        f"- Files scanned: {result.scanned_files}",
        f"- Files skipped: {result.skipped_files}",
        f"- Scan incomplete: {'yes' if result.truncated else 'no'}",
        f"- Review groups (rule and file): {len(ordered)}",
        f"- Python mode: {result.python_mode}; AST files: {result.python_ast_files}; "
        f"AST fallbacks: {result.python_ast_fallbacks}",
        "",
        *coverage_lines(result),
        "## 1. Evidence-linked worklist",
        "",
        "| Review priority | Rule | File | Lines | Owner / status |",
        "|---|---|---|---|---|",
    ]
    for rows in ordered:
        item = rows[0]
        locations = ", ".join(str(n) for n in sorted({row.line for row in rows}))
        lines.append(
            f"| {item.severity} | {item.rule_id} | {_text(item.file)} | "
            f"{locations} | Unassigned / verify |"
        )
    if not ordered:
        lines.append("| — | — | — | — | No configured markers; coverage remains limited |")
    lines.extend([
        "",
        "## 2. Validate the actual deployment before ranking migration urgency",
        "",
        "- Identify the protocol, cryptographic purpose, dependency versions, and runtime configuration.",
        "- Record the system owner, business criticality, affected data, and required confidentiality lifetime.",
        "- Estimate migration lead time, vendor dependencies, interoperability and rollback constraints.",
        "- For confidentiality, compare data lifetime plus migration lead time with several hypothetical "
        "quantum-risk horizons. These are scenarios, not forecasts. Handle signature lifetimes and "
        "trust-chain requirements separately.",
        "- Prioritize validated long-lived sensitive data and critical systems. Rule priority is not "
        "a business-risk score.",
        "",
        "## 3. Review the migration route",
        "",
        "- Key establishment: evaluate ML-KEM (FIPS 203) and supported hybrid protocol profiles.",
        "- Digital signatures: evaluate ML-DSA (FIPS 204) or SLH-DSA (FIPS 205), as appropriate.",
        "- Symmetric algorithms and hashes: assess key sizes, mode, use case and security margins separately.",
        "- Do not replace algorithms by search-and-replace. Select maintained libraries, verify applicable "
        "standards and protocol support, and obtain qualified security review.",
        "",
        "## 4. Acceptance checklist",
        "",
        "- [ ] Confirm each source marker against deployed behavior.",
        "- [ ] Assign owners, identify vendor support and dependencies, and agree on a migration order.",
        "- [ ] Test interoperability, performance, failure behavior, key lifecycle and rollback.",
        "- [ ] Verify all previously skipped and out-of-scope systems separately.",
        "- [ ] Re-run inventory after changes and retain evidence.",
        "",
        "References: https://csrc.nist.gov/projects/post-quantum-cryptography and "
        "https://csrc.nist.gov/pubs/ir/8547/final",
        "",
    ])
    return "\n".join(lines)
