"""Command-line interface for envdoctor."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .parser import parse_env_file
from .scanner import AuditReport, Diagnostic, Severity, audit_project, scan_secrets
from .syncer import sync_example_file


def _format_text(report: AuditReport) -> str:
    if not report.diagnostics:
        files = ", ".join(report.checked_files)
        return f"OK: no issues found ({files})."

    lines: list[str] = []
    for diag in report.diagnostics:
        loc = f"{diag.file}:{diag.line}" if diag.line else diag.file
        tag = diag.severity.value.upper()
        lines.append(f"[{tag}] {diag.code} ({loc}): {diag.message}")
    lines.append(f"\nSummary: {report.error_count} error(s), {report.warning_count} warning(s).")
    return "\n".join(lines)


def _format_github(report: AuditReport) -> str:
    lines: list[str] = []
    for diag in report.diagnostics:
        level = "error" if diag.severity == Severity.ERROR else "warning"
        line_part = f",line={diag.line}" if diag.line else ""
        lines.append(f"::{level} file={diag.file}{line_part},title={diag.code}::{diag.message}")
    return "\n".join(lines)


def _emit_report(report: AuditReport, fmt: str) -> int:
    if fmt == "json":
        print(json.dumps(report.to_dict(), indent=2))
    elif fmt == "github":
        out = _format_github(report)
        if out:
            print(out)
    else:
        print(_format_text(report))
    return 0 if report.ok else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="envdoctor",
        description="Zero-dependency .env linter, schema validator, secret-leak guard, and .env.example syncer.",
    )
    parser.add_argument("--version", action="version", version=f"envdoctor {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="Audit .env against .env.example, rules, secrets, and .gitignore.")
    p_check.add_argument("--env", default=".env", help="Path to local .env file (default: .env)")
    p_check.add_argument("--example", default=".env.example", help="Path to template file (default: .env.example)")
    p_check.add_argument("--strict", action="store_true", help="Treat undocumented extra variables as errors")
    p_check.add_argument("--no-gitignore", action="store_true", help="Skip .gitignore safety check")
    p_check.add_argument("--format", choices=["text", "json", "github"], default="text", help="Output format")

    p_scan = sub.add_parser("scan", help="Scan one or more env files for leaked credentials.")
    p_scan.add_argument("files", nargs="+", help="Files to scan (e.g. .env.example)")
    p_scan.add_argument("--format", choices=["text", "json", "github"], default="text", help="Output format")

    p_sync = sub.add_parser("sync", help="Generate or update .env.example from .env with automatic redaction.")
    p_sync.add_argument("--env", default=".env", help="Source .env file (default: .env)")
    p_sync.add_argument("--example", default=".env.example", help="Target template file (default: .env.example)")
    p_sync.add_argument("--write", action="store_true", help="Write changes to the target file (otherwise dry-run)")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "check":
        report = audit_project(
            env_path=args.env,
            example_path=args.example,
            strict=args.strict,
            check_gitignore=not args.no_gitignore,
        )
        return _emit_report(report, args.format)

    if args.command == "scan":
        report = AuditReport()
        for raw_file in args.files:
            p = Path(raw_file)
            if not p.exists():
                report.diagnostics.append(
                    Diagnostic(
                        code="ENV000",
                        severity=Severity.ERROR,
                        message=f"File not found: {raw_file}",
                        file=raw_file,
                    )
                )
                continue
            doc = parse_env_file(p)
            report.checked_files.append(str(p))
            report.diagnostics.extend(scan_secrets(doc, severity=Severity.ERROR))
        return _emit_report(report, args.format)

    if args.command == "sync":
        if not Path(args.env).exists():
            print(f"[ERROR] Source file not found: {args.env}", file=sys.stderr)
            return 1
        text, added = sync_example_file(env_path=args.env, example_path=args.example, write=args.write)
        if args.write:
            print(f"Updated {args.example}: added {len(added)} key(s): {', '.join(added) if added else 'none'}")
        else:
            print(text, end="")
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
