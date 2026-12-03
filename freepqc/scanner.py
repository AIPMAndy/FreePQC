"""Local source and configuration scanner for post-quantum readiness signals."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import fnmatch
import os
from pathlib import Path

from freepqc.rules import COMPILED_RULES


DEFAULT_IGNORES = {
    ".git", ".hg", ".svn", ".venv", "venv", "__pycache__", ".pytest_cache",
    ".mypy_cache", ".ruff_cache", "node_modules", "vendor", "dist", "build",
    "target", ".next", ".turbo", "coverage", ".idea", "secrets", "credentials",
    "keys", ".ssh", ".aws",
}

SENSITIVE_SUFFIXES = {
    ".pem", ".key", ".p12", ".pfx", ".p7b", ".p7c", ".jks",
    ".keystore", ".der", ".crt", ".cer", ".ppk", ".gpg", ".asc", ".kdb",
}
SENSITIVE_NAMES = {
    "id_rsa", "id_ed25519", "id_ecdsa", "private.key", "server.key",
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

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class ScanResult:
    root: str
    scanned_files: int
    skipped_files: int
    bytes_scanned: int
    truncated: bool
    findings: tuple[Finding, ...]

    def to_dict(self) -> dict:
        return {
            "schema_version": "1.0",
            "tool": "FreePQC",
            "tool_version": "0.1.0",
            "root": self.root,
            "scanned_files": self.scanned_files,
            "skipped_files": self.skipped_files,
            "bytes_scanned": self.bytes_scanned,
            "truncated": self.truncated,
            "findings_count": len(self.findings),
            "findings": [finding.to_dict() for finding in self.findings],
            "limitations": [
                "Pattern-based triage only; not a cryptographic audit or certification.",
                "No finding does not prove post-quantum readiness.",
                "Dynamic, generated, binary, vendored, runtime, and external-service "
                "cryptography may not be detected.",
                "Configured file, byte, and finding limits may truncate a scan.",
            ],
        }


def _is_sensitive(path: Path) -> bool:
    return path.suffix.lower() in SENSITIVE_SUFFIXES or path.name.lower() in SENSITIVE_NAMES


def _is_supported(path: Path) -> bool:
    return path.name in SUPPORTED_NAMES or path.suffix.lower() in SUPPORTED_SUFFIXES


def _matches_exclude(relative_path: str, patterns: list[str]) -> bool:
    return any(
        fnmatch.fnmatch(relative_path, pattern)
        or fnmatch.fnmatch(Path(relative_path).name, pattern)
        for pattern in patterns
    )


def _candidate_paths(root: Path, excludes: list[str]):
    if root.is_file():
        yield root
        return

    for current, directories, filenames in os.walk(root, topdown=True, followlinks=False):
        current_path = Path(current)
        kept = []
        for directory in directories:
            candidate = current_path / directory
            relative = candidate.relative_to(root).as_posix()
            if directory in DEFAULT_IGNORES or candidate.is_symlink():
                continue
            if _matches_exclude(relative, excludes):
                continue
            kept.append(directory)
        directories[:] = kept

        for filename in filenames:
            candidate = current_path / filename
            if candidate.is_symlink():
                continue
            relative = candidate.relative_to(root).as_posix()
            if _matches_exclude(relative, excludes):
                continue
            # Include sensitive files only so the scanner can count them as skipped;
            # their contents are never opened or read.
            if _is_supported(candidate) or _is_sensitive(candidate):
                yield candidate


def scan_path(
    target: str | Path,
    *,
    excludes: list[str] | None = None,
    max_files: int = 2_000,
    max_file_bytes: int = 1_000_000,
    max_total_bytes: int = 32_000_000,
    max_findings: int = 5_000,
) -> ScanResult:
    """Scan a file or directory locally, with bounded resource use."""
    root = Path(target).expanduser()
    if not root.exists():
        raise FileNotFoundError(f"Scan target does not exist: {root}")
    if root.is_symlink():
        raise ValueError("Refusing to scan a symbolic link as the scan root.")
    if not root.is_file() and not root.is_dir():
        raise ValueError("Scan target must be a regular file or directory.")
    root = root.resolve()

    for name, value in (
        ("max_files", max_files),
        ("max_file_bytes", max_file_bytes),
        ("max_total_bytes", max_total_bytes),
        ("max_findings", max_findings),
    ):
        if value < 1:
            raise ValueError(f"{name} must be at least 1")

    exclude_patterns = list(excludes or [])
    scanned_files = 0
    skipped_files = 0
    bytes_scanned = 0
    truncated = False
    visited_files = 0
    findings: list[Finding] = []

    for path in _candidate_paths(root, exclude_patterns):
        if visited_files >= max_files:
            truncated = True
            break
        visited_files += 1

        if _is_sensitive(path):
            skipped_files += 1
            continue
        try:
            file_size = path.stat().st_size
            if file_size > max_file_bytes:
                skipped_files += 1
                continue
            if bytes_scanned + file_size > max_total_bytes:
                truncated = True
                break
            # Cap the read itself as well as checking stat size to avoid an
            # unexpectedly growing file causing an unbounded read.
            with path.open("rb") as stream:
                raw = stream.read(max_file_bytes + 1)
            if len(raw) > max_file_bytes:
                skipped_files += 1
                continue
            if bytes_scanned + len(raw) > max_total_bytes:
                truncated = True
                break
        except OSError:
            skipped_files += 1
            continue

        if b"\x00" in raw:
            skipped_files += 1
            continue
        try:
            content = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            try:
                content = raw.decode("latin-1")
            except UnicodeDecodeError:
                skipped_files += 1
                continue

        scanned_files += 1
        bytes_scanned += len(raw)
        relative_path = path.relative_to(root if root.is_dir() else root.parent).as_posix()

        stop_scan = False
        for line_number, line in enumerate(content.splitlines(), start=1):
            if not line.strip():
                continue
            for rule, pattern in COMPILED_RULES:
                match = pattern.search(line)
                if not match:
                    continue
                if len(findings) >= max_findings:
                    truncated = True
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
                        evidence=match.group(0)[:80],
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
        root=str(root),
        scanned_files=scanned_files,
        skipped_files=skipped_files,
        bytes_scanned=bytes_scanned,
        truncated=truncated,
        findings=tuple(findings),
    )
