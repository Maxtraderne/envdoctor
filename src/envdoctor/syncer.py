"""Safe .env -> .env.example synchronization with automatic secret redaction."""

from __future__ import annotations

from pathlib import Path

from .parser import parse_env_file
from .scanner import SECRET_PATTERNS

SENSITIVE_KEY_TOKENS = (
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "PWD",
    "API_KEY",
    "APIKEY",
    "PRIVATE",
    "CREDENTIAL",
    "AUTH",
    "DSN",
    "DATABASE_URL",
    "REDIS_URL",
    "WEBHOOK",
    "SIGNING",
    "ACCESS_KEY",
)


def _is_sensitive_key(key: str) -> bool:
    upper = key.upper()
    return any(tok in upper for tok in SENSITIVE_KEY_TOKENS)


def _looks_like_secret_value(value: str) -> bool:
    return any(pattern.search(value) for _, _, pattern in SECRET_PATTERNS)


def redact_value(key: str, value: str) -> str:
    """Return a safe placeholder for sensitive keys/values, or preserve harmless defaults."""
    if not value:
        return ""
    if _is_sensitive_key(key) or _looks_like_secret_value(value):
        return f"your_{key.lower()}_here"
    return value


def generate_example_text(env_path: Path | str, existing_example: Path | str | None = None) -> str:
    """Build synchronized .env.example content from .env while preserving existing comments."""
    env_doc = parse_env_file(env_path)
    existing_keys: set[str] = set()
    lines: list[str] = []

    if existing_example and Path(existing_example).exists():
        ex_path = Path(existing_example)
        existing_doc = parse_env_file(ex_path)
        existing_keys = set(existing_doc.by_key().keys())
        lines = ex_path.read_text(encoding="utf-8").splitlines()
        while lines and not lines[-1].strip():
            lines.pop()

    new_entries = [entry for entry in env_doc.entries if entry.key not in existing_keys]
    if not lines:
        lines.append("# Auto-generated template by envdoctor — safe to commit")

    if new_entries and len(lines) > 1:
        lines.append("")
        lines.append("# Synced from .env")

    for entry in new_entries:
        safe_val = redact_value(entry.key, entry.value)
        if " " in safe_val:
            lines.append(f'{entry.key}="{safe_val}"')
        else:
            lines.append(f"{entry.key}={safe_val}")

    return "\n".join(lines) + "\n"


def sync_example_file(
    *,
    env_path: Path | str = ".env",
    example_path: Path | str = ".env.example",
    write: bool = False,
) -> tuple[str, list[str]]:
    """Return (generated_text, added_keys) and optionally write example_path."""
    ex_p = Path(example_path)
    existing_keys = set(parse_env_file(ex_p).by_key().keys()) if ex_p.exists() else set()
    env_doc = parse_env_file(env_path)
    added = [entry.key for entry in env_doc.entries if entry.key not in existing_keys]

    text = generate_example_text(env_path, ex_p if ex_p.exists() else None)
    if write:
        ex_p.write_text(text, encoding="utf-8")
    return text, added
