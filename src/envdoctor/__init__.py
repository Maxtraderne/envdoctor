"""envdoctor — Zero-dependency .env auditor, validator, and sync tool."""

from .parser import EnvDocument, EnvEntry, FieldRule, parse_env_file, parse_env_text
from .scanner import AuditReport, Diagnostic, Severity, audit_project, scan_secrets
from .syncer import generate_example_text, sync_example_file

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "AuditReport",
    "Diagnostic",
    "EnvDocument",
    "EnvEntry",
    "FieldRule",
    "Severity",
    "audit_project",
    "generate_example_text",
    "parse_env_file",
    "parse_env_text",
    "scan_secrets",
    "sync_example_file",
]
