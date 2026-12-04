# Scan scope and completeness / 扫描范围与完整性

FreePQC distinguishes intentional exclusions from incomplete processing. A scan that
finishes within scope is not proof of a safe or fully inventoried repository.

## Budgets

    python -m freepqc scan . --max-entries 100000 --max-files 2000 --fail-on-truncated

The default limits are 100,000 filesystem entries, 2,000 candidate files, 1 MB per
file, 32 MB of actual input reads, and 5,000 findings. Directory enumeration is
bounded before sorting observed entries. If the entry budget is exceeded inside a
directory, the observed subset can depend on filesystem enumeration order; the report
is explicitly incomplete. These limits do not guarantee a wall-clock deadline or
a fixed total process-memory ceiling.

## Report fields

JSON adds coverage, limits, and incomplete_reasons to the existing schema 1.0
fields. SARIF exposes equivalent metadata in run.properties (coverage, limits,
incompleteReasons). Markdown and plan include the same coverage counts and limits. Inventory includes them in scan_scope.

- entries_seen: number of observed directory entries, or one explicit file.
  The scan root directory itself is not counted. A lookahead beyond the budget
  establishes truncation but is not counted.
- candidate_files: files actually accepted into the candidate budget.
  This equals scanned_files plus skipped_files. A file whose findings were capped
  may still count as scanned; consult incomplete_reasons.
- excluded_files, excluded_directories: observed entries matching explicit excludes.
- ignored_directories, sensitive_directories: pruned directory entries.
- symlink_entries: skipped symlinks and, on Windows, observed reparse points.
- unsupported_files: observed entries outside supported extensions/names during
  directory scans. An explicit regular file may be scanned regardless of extension,
  except when the sensitive-input policy excludes it.
- sensitive_files, non_regular_files, binary_files, embedded_private_key_files:
  intentionally skipped candidates. Binary detection is a NUL-byte heuristic.
- oversized_files, byte_budget_files, changed_files, read_errors: candidates
  not processed because of limits, file identity/metadata changes or read errors.
- unrepresentable_paths: skipped candidates whose relative locations cannot be safely represented across reports (nonprintable characters, ambiguous separators or drive syntax). Their contents are not opened.
- traversal_errors: directory enumeration/classification failures; this counts
  errors, not a known number of missing files.

Pruned directories are not opened to count descendants. Skipped paths, exclude
patterns and raw exception messages are not included in coverage metadata. Scope
counts can be partial when an incomplete reason is present. The existing
skipped_files count covers candidates only, not every excluded directory entry.

## Incomplete reasons

- entry_limit, file_limit, per_file_byte_limit, total_byte_limit, finding_limit
- traversal_error, read_error, file_changed, unrepresentable_path
- python_ast_fallback (the requested syntax analysis could not be completed)

Any of these makes truncated true; --fail-on-truncated returns exit code 3.
Intentional policy exclusions are reported separately and do not set truncated.

## Sensitive-input boundaries

Common credential and private-key file names/extensions and sensitive directory
names are excluded. An explicit target inside a known sensitive directory is
refused, checking both the supplied and resolved path. Only regular files are read;
a stable symlink/reparse point is not followed during directory enumeration.
File identity, size and timestamps are checked around each read.

This is not a complete secret detector or an OS sandbox. Metadata checks do not
guarantee protection against a concurrently malicious process changing directory
paths or file contents. Use an isolated, stable checkout with least privilege.
The scanner does not execute target code. Reports still contain relative paths
and matched markers; review them before sharing.

中文：覆盖统计只计算已经观察到的条目，不能作为全仓库扫描覆盖率百分比。
超限、读取异常、文件变化或 AST 降级会明确标记不完整。排除目录不遍历其子文件。
请在隔离、稳定的代码副本中以最小权限执行扫描。

JSON includes a scope_fingerprint for offline baseline comparison. It hashes scan settings, not repository contents; it does not authenticate provenance or establish identical file coverage. See [baseline comparison](BASELINE.md).
