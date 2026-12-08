"""Auditing, schema validation, and secret-leak scanning for .env projects."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from urllib.parse import urlparse

from .parser import EnvDocument, EnvEntry, FieldRule, parse_env_file


class Severity(str, Enum):
    ERROR = "error"
    WARNING = "warning"


@dataclass(frozen=True)
class Diagnostic:
    code: str
    severity: Severity
    message: str
    file: str
    line: int | None = None
    key: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "code": self.code,
            "severity": self.severity.value,
            "message": self.message,
            "file": self.file,
            "line": self.line,
            "key": self.key,
        }


@dataclass
class AuditReport:
    diagnostics: list[Diagnostic] = field(default_factory=list)
    checked_files: list[str] = field(default_factory=list)

    @property
    def error_count(self) -> int:
        return sum(1 for d in self.diagnostics if d.severity == Severity.ERROR)

    @property
    def warning_count(self) -> int:
        return sum(1 for d in self.diagnostics if d.severity == Severity.WARNING)

    @property
    def ok(self) -> bool:
        return self.error_count == 0

    def to_dict(self) -> dict[str, object]:
        return {
            "ok": self.ok,
            "errors": self.error_count,
            "warnings": self.warning_count,
            "checked_files": self.checked_files,
            "diagnostics": [d.to_dict() for d in self.diagnostics],
        }


SECRET_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("SEC001", "AWS Access Key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("SEC002", "GitHub Personal Access Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b")),
    ("SEC003", "Stripe Secret Key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{24,}\b")),
    ("SEC004", "Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,48}\b")),
    ("SEC005", "Anthropic API Key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("SEC006", "OpenAI API Key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b")),
    ("SEC007", "Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("SEC008", "JWT Token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
)

PLACEHOLDER_HINTS = (
    "your_",
    "changeme",
    "change_me",
    "replace_me",
    "example",
    "placeholder",
    "dummy",
    "xxxx",
    "todo",
    "<",
)

EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
BOOL_VALUES = {"true", "false", "1", "0", "yes", "no", "on", "off"}


def is_placeholder(value: str) -> bool:
    """Return True if value looks like an intentional non-secret template placeholder."""
    low = value.strip().lower()
    if not low:
        return True
    return any(hint in low for hint in PLACEHOLDER_HINTS)


def scan_secrets(doc: EnvDocument, *, severity: Severity = Severity.ERROR) -> list[Diagnostic]:
    """Scan all values in an EnvDocument for known credential/secret formats."""
    findings: list[Diagnostic] = []
    for entry in doc.entries:
        if not entry.value or is_placeholder(entry.value):
            continue
        for code, label, pattern in SECRET_PATTERNS:
            if pattern.search(entry.value):
                findings.append(
                    Diagnostic(
                        code=code,
                        severity=severity,
                        message=f"Potential leaked {label} detected in {entry.key!r}.",
                        file=doc.path,
                        line=entry.line,
                        key=entry.key,
                    )
                )
                break
    return findings


def _validate_value_rule(entry: EnvEntry, rule: FieldRule, file_path: str) -> list[Diagnostic]:
    issues: list[Diagnostic] = []
    val = entry.value.strip()

    if rule.required and not val:
        issues.append(
            Diagnostic(
                code="VAL001",
                severity=Severity.ERROR,
                message=f"Required variable {entry.key!r} is empty.",
                file=file_path,
                line=entry.line,
                key=entry.key,
            )
        )
        return issues

    if not val:
        return issues

    vtype = rule.value_type
    if vtype == "int":
        try:
            int(val)
        except ValueError:
            issues.append(
                Diagnostic(
                    code="VAL002",
                    severity=Severity.ERROR,
                    message=f"{entry.key!r} expected an integer, got {val!r}.",
                    file=file_path,
                    line=entry.line,
                    key=entry.key,
                )
            )
    elif vtype == "port":
        try:
            port = int(val)
            if not (1 <= port <= 65535):
                raise ValueError
        except ValueError:
            issues.append(
                Diagnostic(
                    code="VAL003",
                    severity=Severity.ERROR,
                    message=f"{entry.key!r} expected a valid TCP/UDP port (1-65535), got {val!r}.",
                    file=file_path,
                    line=entry.line,
                    key=entry.key,
                )
            )
    elif vtype == "bool":
        if val.lower() not in BOOL_VALUES:
            issues.append(
                Diagnostic(
                    code="VAL004",
                    severity=Severity.ERROR,
                    message=f"{entry.key!r} expected a boolean (true/false/1/0), got {val!r}.",
                    file=file_path,
                    line=entry.line,
                    key=entry.key,
                )
            )
    elif vtype == "url":
        parsed = urlparse(val)
        if parsed.scheme not in {"http", "https", "postgres", "postgresql", "redis", "rediss", "mongodb", "mongodb+srv", "mysql", "amqp", "amqps"} or not parsed.netloc:
            issues.append(
                Diagnostic(
                    code="VAL005",
                    severity=Severity.ERROR,
                    message=f"{entry.key!r} expected a valid URL with scheme and host, got {val!r}.",
                    file=file_path,
                    line=entry.line,
                    key=entry.key,
                )
            )
    elif vtype == "email":
        if not EMAIL_PATTERN.match(val):
            issues.append(
                Diagnostic(
                    code="VAL006",
                    severity=Severity.ERROR,
                    message=f"{entry.key!r} expected a valid email address, got {val!r}.",
                    file=file_path,
                    line=entry.line,
                    key=entry.key,
                )
            )

    if rule.regex:
        try:
            if not re.search(rule.regex, val):
                issues.append(
                    Diagnostic(
                        code="VAL007",
                        severity=Severity.ERROR,
                        message=f"{entry.key!r} value did not match pattern /{rule.regex}/.",
                        file=file_path,
                        line=entry.line,
                        key=entry.key,
                    )
                )
        except re.error as exc:
            issues.append(
                Diagnostic(
                    code="VAL008",
                    severity=Severity.WARNING,
                    message=f"{entry.key!r} has an invalid @regex rule ({exc}).",
                    file=file_path,
                    line=entry.line,
                    key=entry.key,
                )
            )

    return issues


def _check_gitignore(root: Path, env_path: Path) -> list[Diagnostic]:
    gitignore = root / ".gitignore"
    env_name = env_path.name
    if not gitignore.exists():
        return [
            Diagnostic(
                code="GIT001",
                severity=Severity.WARNING,
                message=f"No .gitignore found in {root}; ensure {env_name!r} is never committed.",
                file=str(gitignore),
            )
        ]

    lines = [ln.strip() for ln in gitignore.read_text(encoding="utf-8").splitlines() if ln.strip() and not ln.strip().startswith("#")]
    ignored = any(
        pattern in {env_name, f"/{env_name}", "*.env", ".env*", f"**/{env_name}"}
        for pattern in lines
    )
    if not ignored:
        return [
            Diagnostic(
                code="GIT002",
                severity=Severity.ERROR,
                message=f"{env_name!r} is not listed in .gitignore — risk of committing local secrets.",
                file=str(gitignore),
            )
        ]
    return []


def audit_project(
    *,
    env_path: Path | str = ".env",
    example_path: Path | str = ".env.example",
    strict: bool = False,
    check_gitignore: bool = True,
) -> AuditReport:
    """Run full audit comparing .env against .env.example, rules, secrets, and .gitignore."""
    report = AuditReport()
    env_p = Path(env_path)
    ex_p = Path(example_path)

    env_doc: EnvDocument | None = None
    ex_doc: EnvDocument | None = None

    if ex_p.exists():
        ex_doc = parse_env_file(ex_p)
        report.checked_files.append(str(ex_p))
        for issue in ex_doc.issues:
            report.diagnostics.append(
                Diagnostic(
                    code=issue.code,
                    severity=Severity.ERROR,
                    message=issue.message,
                    file=issue.file,
                    line=issue.line,
                )
            )
        # Real secrets must NEVER appear inside .env.example
        report.diagnostics.extend(scan_secrets(ex_doc, severity=Severity.ERROR))

    if env_p.exists():
        env_doc = parse_env_file(env_p)
        report.checked_files.append(str(env_p))
        for issue in env_doc.issues:
            report.diagnostics.append(
                Diagnostic(
                    code=issue.code,
                    severity=Severity.ERROR,
                    message=issue.message,
                    file=issue.file,
                    line=issue.line,
                )
            )
        if check_gitignore:
            report.diagnostics.extend(_check_gitignore(env_p.parent, env_p))

    if env_doc is None and ex_doc is None:
        report.diagnostics.append(
            Diagnostic(
                code="ENV000",
                severity=Severity.ERROR,
                message=f"Neither {env_p} nor {ex_p} was found.",
                file=str(env_p),
            )
        )
        return report

    if env_doc is not None and ex_doc is not None:
        env_map = env_doc.by_key()
        ex_map = ex_doc.by_key()

        for key, ex_entry in ex_map.items():
            if key not in env_map:
                report.diagnostics.append(
                    Diagnostic(
                        code="DRIFT001",
                        severity=Severity.ERROR,
                        message=f"Variable {key!r} is defined in {ex_p.name} but missing from {env_p.name}.",
                        file=str(env_p),
                        key=key,
                    )
                )
            else:
                report.diagnostics.extend(_validate_value_rule(env_map[key], ex_entry.rule, str(env_p)))

        for key, env_entry in env_map.items():
            if key not in ex_map:
                report.diagnostics.append(
                    Diagnostic(
                        code="DRIFT002",
                        severity=Severity.ERROR if strict else Severity.WARNING,
                        message=f"Variable {key!r} exists in {env_p.name} but is undocumented in {ex_p.name}.",
                        file=str(env_p),
                        line=env_entry.line,
                        key=key,
                    )
                )
            else:
                # Also honor rules written directly inside .env if any
                if env_entry.rule != FieldRule():
                    report.diagnostics.extend(_validate_value_rule(env_entry, env_entry.rule, str(env_p)))
    elif env_doc is not None:
        for entry in env_doc.entries:
            report.diagnostics.extend(_validate_value_rule(entry, entry.rule, str(env_p)))

    return report
