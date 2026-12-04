# Reviewed baseline comparison / 基线对比

Use two trusted JSON scan reports from the same project and equivalent scan settings:

    freepqc scan /checkout --format json --output /reports/baseline.json --fail-on-truncated
    freepqc scan /checkout --format json --output /reports/current.json --fail-on-truncated
    freepqc compare /reports/baseline.json /reports/current.json --fail-on-new high

Run the second scan after a code change. Keep reports outside the scanned source tree.
Review the baseline with a qualified engineer. Store reports with restricted access.

Comparison is offline and compares multisets of (rule ID, relative file, analysis
method, exact matched marker). Line numbers are not identity; adding identical
markers increases the count. A change of marker, analysis method or file name
can appear as both an addition and a removal. Results are grouped by rule, file,
and analysis method, and omit raw markers. Consult the original current report
for line numbers. Coverage deltas show changes in observed scope and skip counts;
review these before interpreting disappeared markers. Contradictory coverage
metadata is rejected. Do not treat disappearance as verified remediation.

Inputs must use the current tool version and report schema, be complete within
their configured scope, and have the same scope fingerprint. The fingerprint
covers root type, sorted/deduplicated explicit excludes, limits, Python mode,
platform family and (for AST mode) Python major/minor. It does not authenticate
the reports, identify a project, prove identical checkout contents, prove the
same files were scanned, or guarantee identical behavior across machines. Do not
use untrusted reports as a CI baseline. Raw exclusion patterns are not exported;
the fingerprint is not encryption. Re-scan both snapshots after upgrading.

Only explicit regular non-link JSON files are accepted; known sensitive input
names/directories and embedded PEM key markers are refused. Input is bounded to
32 MB and 50,000 findings per report; malformed fields, duplicate JSON keys and
ambiguous paths are rejected. Reports are not executed. Filesystem checks do not
provide a sandbox against concurrent modification. Relative paths can still
contain sensitive information. Review before sharing. The comparison writes JSON to stdout; use a restricted
output directory and secure permissions if redirecting it to a file.

Exit 0: comparison succeeded, no configured new-marker gate was triggered.
Exit 1: unreadable, invalid, incomplete, or incompatible report.
Exit 2: newly observed markers meet the configured review-priority threshold.
Without --fail-on-new, additions do not change exit status.

This is a source-signal gate, not a vulnerability gate. Exclusions, ignored or
unsupported files, runtime behavior and dynamic algorithms remain outside its
guarantees. Comparing reports does not rescan the original code. Review scope and
coverage separately before accepting changes.

中文：仅比较同一项目、同版本、同设置的可信完整报告。比较的是线索数量变化，
而非已验证漏洞；行号移动不会导致新增，但文件重命名或匹配标记变化可能产生
新增及消失。错误或不完整报告返回 1；满足新增优先级门禁返回 2。
