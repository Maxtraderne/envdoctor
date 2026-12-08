"""Parser for .env and annotated .env.example files."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

KEY_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
ANNOTATION_PATTERN = re.compile(r"@([a-zA-Z_]+)(?:=([^\s]+))?")


@dataclass(frozen=True)
class FieldRule:
    """Validation rules attached to an environment variable via comments."""

    required: bool = False
    value_type: str | None = None
    regex: str | None = None
    secret: bool = False


@dataclass(frozen=True)
class EnvEntry:
    """Single key/value assignment parsed from a .env file."""

    key: str
    value: str
    line: int
    raw_line: str
    quoted: bool = False
    rule: FieldRule = field(default_factory=FieldRule)


@dataclass
class ParseIssue:
    """Syntax or structural issue encountered while parsing."""

    code: str
    message: str
    line: int
    file: str


@dataclass
class EnvDocument:
    """Parsed representation of a .env file."""

    path: str
    entries: list[EnvEntry] = field(default_factory=list)
    issues: list[ParseIssue] = field(default_factory=list)

    def by_key(self) -> dict[str, EnvEntry]:
        """Return mapping of key -> last EnvEntry (matching dotenv override semantics)."""
        return {entry.key: entry for entry in self.entries}


def _strip_inline_comment(raw_value: str) -> str:
    """Strip unquoted inline `# ...` comments while preserving `#` inside quotes."""
    for idx, ch in enumerate(raw_value):
        if ch == "#" and (idx == 0 or raw_value[idx - 1].isspace()):
            return raw_value[:idx].rstrip()
    return raw_value.rstrip()


def _parse_value(raw_value: str) -> tuple[str, bool, str | None]:
    """Parse raw value string. Returns (value, quoted, error_message)."""
    val = raw_value.strip()
    if not val:
        return "", False, None

    if val[0] in ('"', "'"):
        quote = val[0]
        escaped = False
        chars: list[str] = []
        closed_at = -1
        for idx in range(1, len(val)):
            ch = val[idx]
            if quote == '"' and ch == "\\" and not escaped:
                escaped = True
                continue
            if escaped:
                escape_map = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\"}
                chars.append(escape_map.get(ch, ch))
                escaped = False
                continue
            if ch == quote:
                closed_at = idx
                break
            chars.append(ch)
        if closed_at == -1:
            return "".join(chars), True, f"Unterminated {quote} quote in value."
        trailing = val[closed_at + 1 :].strip()
        if trailing and not trailing.startswith("#"):
            return "".join(chars), True, f"Unexpected trailing characters after closing quote: {trailing!r}"
        return "".join(chars), True, None

    return _strip_inline_comment(val), False, None


def _parse_rule_comments(comments: list[str]) -> FieldRule:
    required = False
    value_type: str | None = None
    regex: str | None = None
    secret = False

    for line in comments:
        for match in ANNOTATION_PATTERN.finditer(line):
            name = match.group(1).lower()
            arg = match.group(2)
            if name == "required":
                required = True
            elif name == "secret":
                secret = True
            elif name == "type" and arg:
                value_type = arg.lower()
            elif name == "regex" and arg:
                regex = arg

    return FieldRule(required=required, value_type=value_type, regex=regex, secret=secret)


def parse_env_text(text: str, path: str = "<memory>") -> EnvDocument:
    """Parse dotenv content into an EnvDocument."""
    doc = EnvDocument(path=path)
    seen_lines: dict[str, int] = {}
    pending_comments: list[str] = []

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            pending_comments.clear()
            continue
        if stripped.startswith("#"):
            pending_comments.append(stripped)
            continue

        body = stripped
        if body.startswith("export ") and len(body) > 7:
            body = body[7:].lstrip()

        if "=" not in body:
            doc.issues.append(
                ParseIssue(
                    code="ENV001",
                    message=f"Invalid line (missing '='): {stripped!r}",
                    line=line_no,
                    file=path,
                )
            )
            pending_comments.clear()
            continue

        key_part, raw_val = body.split("=", 1)
        key = key_part.strip()
        if not KEY_PATTERN.match(key):
            doc.issues.append(
                ParseIssue(
                    code="ENV002",
                    message=f"Invalid variable name {key!r}; expected [A-Za-z_][A-Za-z0-9_]*.",
                    line=line_no,
                    file=path,
                )
            )
            pending_comments.clear()
            continue

        if key in seen_lines:
            doc.issues.append(
                ParseIssue(
                    code="ENV003",
                    message=f"Duplicate key {key!r} (previously defined on line {seen_lines[key]}).",
                    line=line_no,
                    file=path,
                )
            )
        seen_lines[key] = line_no

        value, quoted, val_err = _parse_value(raw_val)
        if val_err:
            doc.issues.append(
                ParseIssue(
                    code="ENV004",
                    message=f"{key}: {val_err}",
                    line=line_no,
                    file=path,
                )
            )

        rule = _parse_rule_comments(pending_comments)
        pending_comments.clear()
        doc.entries.append(
            EnvEntry(
                key=key,
                value=value,
                line=line_no,
                raw_line=raw_line,
                quoted=quoted,
                rule=rule,
            )
        )

    return doc


def parse_env_file(path: Path | str) -> EnvDocument:
    """Read and parse a .env file from disk."""
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    return parse_env_text(text, path=str(p))
