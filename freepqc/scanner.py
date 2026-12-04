"""Local source and configuration scanner for post-quantum readiness signals."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import fnmatch
import hashlib
import json
import os
import sys
import stat
from pathlib import Path, PurePosixPath, PureWindowsPath

from freepqc import __version__
from freepqc.rules import COMPILED_RULES, RULES
from freepqc.python_ast import analyze_python


DEFAULT_IGNORES = {
    ".git", ".hg", ".svn", ".venv", "venv", "__pycache__", ".pytest_cache",
    ".mypy_cache", ".ruff_cache", "node_modules", "vendor", "dist", "build",
    "target", ".next", ".turbo", "coverage", ".idea",
}

SENSITIVE_DIRECTORIES = {"secrets", "credentials", "keys", ".ssh", ".aws", ".gnupg", ".kube"}
DEFAULT_MAX_ENTRIES = 100_000
COVERAGE_KEYS = (
    "entries_seen", "candidate_files", "excluded_files", "excluded_directories",
    "ignored_directories", "sensitive_directories", "symlink_entries",
    "unsupported_files", "sensitive_files", "non_regular_files", "oversized_files",
    "binary_files", "embedded_private_key_files", "changed_files", "read_errors",
    "traversal_errors", "byte_budget_files", "unrepresentable_paths",
)

SENSITIVE_SUFFIXES = {
    ".pem", ".key", ".p12", ".pfx", ".p7b", ".p7c", ".jks",
    ".keystore", ".der", ".crt", ".cer", ".ppk", ".gpg", ".asc", ".kdb",
    ".p8", ".pkcs8", ".pkcs12",
}
SENSITIVE_NAMES = {
    "id_rsa", "id_ed25519", "id_ecdsa", "private.key", "server.key",
    ".env", "credentials.json", "secrets.json", "service-account.json",
    ".envrc", ".netrc", "_netrc", ".npmrc", ".pypirc", "id_dsa",
}

SUPPORTED_SUFFIXES = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".java",
    ".kt", ".kts", ".rs", ".c", ".h", ".cc", ".cpp", ".hpp", ".cs",
    ".php", ".rb", ".swift", ".scala", ".yaml", ".yml", ".toml", ".json",
    ".xml", ".properties", ".conf", ".ini", ".tf", ".tfvars", ".sh",
    ".txt", ".lock", ".gradle",
}
SUPPORTED_NAMES = {
    "Dockerfile", "Makefile", "Gemfile", "Gemfile.lock", "Pipfile",
    "Pipfile.lock", "requirements.txt", "go.mod", "Cargo.toml", "Cargo.lock",
    "package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock",
    "poetry.lock", "pom.xml", "build.gradle", "composer.json",
    "composer.lock", "mix.exs",
}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    severity: str
    category: str
    algorithm: str
    confidence: str
    file: str
    line: int
    evidence: str
    message: str
    recommendation: str
    analysis_method: str = "text"

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class ScanResult:
    root: str
    scanned_files: int
    skipped_files: int
    bytes_scanned: int
    bytes_read: int
    truncated: bool
    findings: tuple[Finding, ...]
    python_mode: str = "text"
    python_ast_files: int = 0
    python_ast_fallbacks: int = 0
    coverage: dict[str, int] = field(default_factory=dict)
    limits: dict[str, int] = field(default_factory=dict)
    incomplete_reasons: tuple[str, ...] = ()
    scope_fingerprint: str = ""

    def to_dict(self) -> dict:
        return {
            "schema_version": "1.0",
            "tool": "FreePQC",
            "tool_version": __version__,
            "root": self.root,
            "scanned_files": self.scanned_files,
            "skipped_files": self.skipped_files,
            "bytes_scanned": self.bytes_scanned,
            "bytes_read": self.bytes_read,
            "truncated": self.truncated,
            "python_mode": self.python_mode,
            "python_ast_files": self.python_ast_files,
            "python_ast_fallbacks": self.python_ast_fallbacks,
            "coverage": dict(self.coverage),
            "limits": dict(self.limits),
            "scope_fingerprint": self.scope_fingerprint,
            "incomplete_reasons": list(self.incomplete_reasons),
            "findings_count": len(self.findings),
            "findings": [finding.to_dict() for finding in self.findings],
            "limitations": [
                "Static source triage only; not a cryptographic audit or certification.",
                "Optional Python AST mode resolves selected literal calls and unambiguous module-level imports only.",
                "No finding does not prove post-quantum readiness.",
                "Dynamic, generated, binary, vendored, runtime, and external-service "
                "cryptography may not be detected.",
                "Coverage counts describe observed entries, not an estimate of all repository contents.",
                "Pruned directory descendants are not enumerated; exclusions and unsupported input are out of scope.",
                "Configured limits, file-system errors, file changes, unrepresentable paths or AST fallbacks may make a scan incomplete.",
            ],
        }


def _portable_report_path(path: str) -> bool:
    """Use only unambiguous, printable relative POSIX paths in report locations."""
    return bool(path) and not (
        any(part in {"", ".", ".."} for part in path.split("/"))
        or PurePosixPath(path).is_absolute()
        or PureWindowsPath(path).drive
        or "\\" in path
        or any(not char.isprintable() for char in path)
    )


def _is_sensitive(path: Path) -> bool:
    name = path.name.lower()
    return (
        path.suffix.lower() in SENSITIVE_SUFFIXES
        or name in SENSITIVE_NAMES
        or name.startswith(".env.")
    )


def _is_supported(path: Path) -> bool:
    return path.name in SUPPORTED_NAMES or path.suffix.lower() in SUPPORTED_SUFFIXES


def _matches_exclude(relative_path: str, patterns: list[str]) -> bool:
    return any(
        fnmatch.fnmatch(relative_path, pattern)
        or fnmatch.fnmatch(Path(relative_path).name, pattern)
        for pattern in patterns
    )


def _is_linklike(info: os.stat_result) -> bool:
    # On Windows conservatively skip reparse points (including junctions).
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0)
        & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    )


def _identity(info: os.stat_result) -> tuple:
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _candidate_paths(
    root: Path, root_is_file: bool, excludes: list[str], max_entries: int,
    coverage: dict[str, int], incomplete_reasons: set[str],
):
    """Enumerate bounded directory entries without following stable links."""
    if root_is_file:
        coverage["entries_seen"] += 1
        candidates = {root.name, root.as_posix()}
        try:
            candidates.add(root.relative_to(Path.cwd()).as_posix())
        except ValueError:
            pass
        if any(_matches_exclude(candidate, excludes) for candidate in candidates):
            coverage["excluded_files"] += 1
        else:
            yield root
        return

    pending = [root]
    while pending:
        current = pending.pop()
        entries = []
        try:
            info = current.lstat()
            if _is_linklike(info) or not stat.S_ISDIR(info.st_mode):
                raise OSError("Directory changed before enumeration")
            # Unlike os.walk, do not enumerate an unbounded directory before
            # the caller can enforce its budget. Only collect observed entries.
            with os.scandir(current) as iterator:
                for entry in iterator:
                    if coverage["entries_seen"] >= max_entries:
                        incomplete_reasons.add("entry_limit")
                        break
                    coverage["entries_seen"] += 1
                    entries.append(entry)
        except OSError:
            coverage["traversal_errors"] += 1
            incomplete_reasons.add("traversal_error")

        directories = []
        files = []
        for entry in sorted(entries, key=lambda item: item.name):
            candidate = current / entry.name
            relative = candidate.relative_to(root).as_posix()
            try:
                if entry.is_symlink() or (
                    os.name == "nt" and _is_linklike(entry.stat(follow_symlinks=False))
                ):
                    coverage["symlink_entries"] += 1
                    continue
                is_directory = entry.is_dir(follow_symlinks=False)
            except OSError:
                coverage["traversal_errors"] += 1
                incomplete_reasons.add("traversal_error")
                continue
            if is_directory:
                if entry.name.lower() in SENSITIVE_DIRECTORIES:
                    coverage["sensitive_directories"] += 1
                elif entry.name in DEFAULT_IGNORES:
                    coverage["ignored_directories"] += 1
                elif _matches_exclude(relative, excludes):
                    coverage["excluded_directories"] += 1
                else:
                    directories.append(candidate)
            elif _matches_exclude(relative, excludes):
                coverage["excluded_files"] += 1
            elif _is_supported(candidate) or _is_sensitive(candidate):
                files.append(candidate)
            else:
                coverage["unsupported_files"] += 1

        yield from files
        if "entry_limit" in incomplete_reasons:
            break
        pending.extend(reversed(directories))


def scan_path(
    target: str | Path,
    *,
    excludes: list[str] | None = None,
    max_files: int = 2_000,
    max_entries: int = DEFAULT_MAX_ENTRIES,
    max_file_bytes: int = 1_000_000,
    max_total_bytes: int = 32_000_000,
    max_findings: int = 5_000,
    python_mode: str = "text",
) -> ScanResult:
    """Scan a file or directory locally, with bounded resource use."""
    if python_mode not in {"text", "ast"}:
        raise ValueError("python_mode must be text or ast")
    root = Path(target).expanduser()
    info = root.lstat()
    if _is_linklike(info):
        raise ValueError("Refusing to scan a symbolic link or reparse point as the scan root.")
    root_is_file = stat.S_ISREG(info.st_mode)
    if not root_is_file and not stat.S_ISDIR(info.st_mode):
        raise ValueError("Scan target must be a regular file or directory.")
    supplied_root = root.absolute()
    root = root.resolve(strict=True)
    for candidate in (supplied_root, root):
        directory_parts = candidate.parent.parts if root_is_file else candidate.parts
        if any(part.lower() in SENSITIVE_DIRECTORIES for part in directory_parts):
            raise ValueError("Refusing to scan an explicit target inside a sensitive directory.")

    limits = {
        "max_files": max_files,
        "max_entries": max_entries,
        "max_file_bytes": max_file_bytes,
        "max_total_bytes": max_total_bytes,
        "max_findings": max_findings,
    }
    for name, value in limits.items():
        if value < 1:
            raise ValueError(f"{name} must be at least 1")

    exclude_patterns = list(excludes or [])
    # Fingerprint the effective settings without exporting raw exclude patterns.
    # This is not an identity or authentication token for the repository.
    scope_settings = {
        "root_kind": "file" if root_is_file else "directory",
        "excludes": sorted(set(exclude_patterns)),
        "limits": limits,
        "python_mode": python_mode,
        "platform": os.name,
        "python_parser": list(sys.version_info[:2]) if python_mode == "ast" else None,
    }
    scope_fingerprint = hashlib.sha256(
        json.dumps(scope_settings, sort_keys=True, ensure_ascii=True).encode("utf-8")
    ).hexdigest()
    scanned_files = 0
    skipped_files = 0
    bytes_scanned = 0
    bytes_read = 0
    coverage = dict.fromkeys(COVERAGE_KEYS, 0)
    incomplete_reasons: set[str] = set()
    python_ast_files = 0
    python_ast_fallbacks = 0
    findings: list[Finding] = []
    rule_by_id = {rule.rule_id: rule for rule in RULES}

    def skip(reason: str, incomplete: str | None = None) -> None:
        nonlocal skipped_files
        skipped_files += 1
        coverage[reason] += 1
        if incomplete:
            incomplete_reasons.add(incomplete)

    for path in _candidate_paths(
        root, root_is_file, exclude_patterns, max_entries, coverage, incomplete_reasons
    ):
        if coverage["candidate_files"] >= max_files:
            incomplete_reasons.add("file_limit")
            break
        coverage["candidate_files"] += 1

        if _is_sensitive(path):
            skip("sensitive_files")
            continue
        relative_path = path.relative_to(root.parent if root_is_file else root).as_posix()
        if not _portable_report_path(relative_path):
            # A POSIX filename can contain invalid UTF-8, control characters,
            # or Windows path separators. Never silently produce an unusable
            # SARIF location or write unsafe path text into another report.
            skip("unrepresentable_paths", "unrepresentable_path")
            continue
        try:
            before = path.lstat()
            if _is_linklike(before):
                skip("changed_files", "file_changed")
                continue
            if not stat.S_ISREG(before.st_mode):
                skip("non_regular_files")
                continue
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            fd = os.open(path, flags)
            with os.fdopen(fd, "rb") as stream:
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode) or _identity(before) != _identity(info):
                    skip("changed_files", "file_changed")
                    continue
                file_size = info.st_size
                if file_size > max_file_bytes:
                    skip("oversized_files", "per_file_byte_limit")
                    continue
                remaining = max_total_bytes - bytes_read
                if file_size > remaining:
                    skip("byte_budget_files", "total_byte_limit")
                    break
                raw = stream.read(min(max_file_bytes, remaining))
                bytes_read += len(raw)
                after = os.fstat(stream.fileno())
                if _identity(info) != _identity(after) or len(raw) != file_size:
                    skip("changed_files", "file_changed")
                    continue
        except OSError:
            skip("read_errors", "read_error")
            continue

        # Intentional scope exclusions, not proof that excluded data is safe.
        if b"-----BEGIN " in raw and b"PRIVATE KEY-----" in raw:
            skip("embedded_private_key_files")
            continue
        if b"\x00" in raw:
            skip("binary_files")
            continue
        try:
            content = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            content = raw.decode("latin-1")

        scanned_files += 1
        bytes_scanned += len(raw)

        if python_mode == "ast" and path.suffix.lower() == ".py":
            signals = analyze_python(content)
            if signals is not None:
                python_ast_files += 1
                for signal in signals:
                    if len(findings) >= max_findings:
                        incomplete_reasons.add("finding_limit")
                        break
                    rule = rule_by_id[signal.rule_id]
                    findings.append(Finding(
                        rule_id=rule.rule_id, title=rule.title, severity=rule.severity,
                        category=rule.category, algorithm=rule.algorithm,
                        confidence=rule.confidence, file=relative_path, line=signal.line,
                        evidence=signal.evidence, message=rule.message,
                        recommendation=rule.recommendation, analysis_method="python-ast",
                    ))
                if "finding_limit" in incomplete_reasons:
                    break
                continue
            # Syntax errors, unsupported syntax and parser limits must be visible.
            python_ast_fallbacks += 1
            incomplete_reasons.add("python_ast_fallback")

        stop_scan = False
        for line_number, line in enumerate(content.splitlines(), start=1):
            if not line.strip():
                continue
            for rule, pattern in COMPILED_RULES:
                match = pattern.search(line)
                if not match:
                    continue
                if len(findings) >= max_findings:
                    incomplete_reasons.add("finding_limit")
                    stop_scan = True
                    break
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        category=rule.category,
                        algorithm=rule.algorithm,
                        confidence=rule.confidence,
                        file=relative_path,
                        line=line_number,
                        # Store only the matched marker, not the full source line.
                        evidence=next((value for value in match.groupdict().values() if value), match.group(0))[:80],
                        message=rule.message,
                        recommendation=rule.recommendation,
                    )
                )
            if stop_scan:
                break
        if stop_scan:
            break

    findings.sort(
        key=lambda item: (
            {"high": 0, "medium": 1, "info": 2}.get(item.severity, 3),
            item.file,
            item.line,
            item.rule_id,
        )
    )
    return ScanResult(
        # Keep reports portable and avoid leaking a developer workstation path.
        root=root.name if _portable_report_path(root.name) else "[nonportable scan root]",
        scanned_files=scanned_files,
        skipped_files=skipped_files,
        bytes_scanned=bytes_scanned,
        bytes_read=bytes_read,
        truncated=bool(incomplete_reasons),
        findings=tuple(findings),
        python_mode=python_mode,
        python_ast_files=python_ast_files,
        python_ast_fallbacks=python_ast_fallbacks,
        coverage=coverage,
        limits=limits,
        incomplete_reasons=tuple(sorted(incomplete_reasons)),
        scope_fingerprint=scope_fingerprint,
    )
