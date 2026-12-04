"""Command-line interface for FreePQC."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys

from freepqc import __version__
from freepqc.baseline import compare_reports, load_report
from freepqc.report import to_json, to_markdown
from freepqc.sarif import to_sarif
from freepqc.planning import to_plan
from freepqc.inventory import to_inventory
from freepqc.scanner import DEFAULT_MAX_ENTRIES, scan_path


SEVERITY_ORDER = {"info": 1, "medium": 2, "high": 3}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="freepqc",
        description="Inventory cryptographic signals and prepare for post-quantum migration.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser("scan", help="Scan a source tree or a single file.")
    scan.add_argument("path", nargs="?", default=".", help="File or directory to scan.")
    scan.add_argument(
        "--format",
        choices=("markdown", "json", "sarif", "plan", "inventory"),
        default="markdown",
        help="Report format (default: markdown).",
    )
    scan.add_argument(
        "--output",
        type=Path,
        help="Create a new report file; never overwrite an existing path. If omitted, print to stdout.",
    )
    scan.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="Exclude a path or glob. Can be supplied more than once.",
    )
    scan.add_argument(
        "--python-mode", choices=("text", "ast"), default="text",
        help="Optional Python syntax analysis; other languages retain text scanning.",
    )
    scan.add_argument(
        "--max-files",
        type=int,
        default=2_000,
        help="Maximum candidate files to inspect (default: 2000).",
    )
    scan.add_argument(
        "--max-entries",
        type=int,
        default=DEFAULT_MAX_ENTRIES,
        help="Maximum filesystem entries to enumerate (default: 100000).",
    )
    scan.add_argument(
        "--max-file-bytes",
        type=int,
        default=1_000_000,
        help="Skip files larger than this size (default: 1000000).",
    )
    scan.add_argument(
        "--max-total-bytes",
        type=int,
        default=32_000_000,
        help="Maximum total source bytes to read (default: 32000000).",
    )
    scan.add_argument(
        "--max-findings",
        type=int,
        default=5_000,
        help="Maximum findings to collect (default: 5000).",
    )
    scan.add_argument(
        "--fail-on-truncated",
        action="store_true",
        help="Exit with code 3 if the scan is incomplete due to limits, errors, changes, unrepresentable paths or AST fallback.",
    )
    scan.add_argument(
        "--fail-on",
        choices=("none", "info", "medium", "high"),
        default="none",
        help="Exit with code 2 if a finding at this severity or higher is present.",
    )
    compare = subparsers.add_parser("compare", help="Compare two compatible, reviewed JSON scan reports.")
    compare.add_argument("previous", type=Path, help="Reviewed baseline JSON report.")
    compare.add_argument("current", type=Path, help="Current JSON report from the same project.")
    compare.add_argument("--fail-on-new", choices=("none", "info", "medium", "high"),
                         default="none", help="Exit 2 on new markers at or above this priority.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "compare":
        try:
            comparison = compare_reports(load_report(args.previous), load_report(args.current))
            sys.stdout.write(json.dumps(comparison, indent=2, ensure_ascii=True) + "\n")
        except (OSError, ValueError) as exc:
            print(f"FreePQC compare error: {exc}", file=sys.stderr)
            return 1
        if args.fail_on_new != "none":
            threshold = SEVERITY_ORDER[args.fail_on_new]
            if any(item["added"] and SEVERITY_ORDER[item["severity"]] >= threshold
                   for item in comparison["changes"]):
                return 2
        return 0

    if args.command != "scan":
        parser.error("Unknown command.")

    try:
        result = scan_path(
            args.path,
            excludes=args.exclude,
            max_files=args.max_files,
            max_entries=args.max_entries,
            max_file_bytes=args.max_file_bytes,
            max_total_bytes=args.max_total_bytes,
            max_findings=args.max_findings,
            python_mode=args.python_mode,
        )
        render = {"markdown": to_markdown, "json": to_json, "sarif": to_sarif,
                  "plan": to_plan, "inventory": to_inventory}
        report = render[args.format](result)
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            # Exclusive creation refuses existing files, hard links, and symlinks.
            fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(report)
            print(f"FreePQC report written to {args.output}")
        else:
            sys.stdout.write(report)

    except (OSError, ValueError) as exc:
        print(f"FreePQC error: {exc}", file=sys.stderr)
        return 1

    if args.fail_on_truncated and result.truncated:
        return 3

    if args.fail_on != "none":
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER.get(item.severity, 0) >= threshold for item in result.findings):
            return 2
    return 0
