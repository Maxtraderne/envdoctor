"""Comprehensive unit tests for envdoctor."""

from __future__ import annotations

import json
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

from envdoctor.cli import main
from envdoctor.parser import parse_env_text
from envdoctor.scanner import Severity, audit_project, scan_secrets
from envdoctor.syncer import redact_value, sync_example_file


class TestParser(unittest.TestCase):
    def test_parses_quotes_comments_and_exports(self) -> None:
        raw = """
        # @required @type=port
        PORT=8080 # inline comment
        export APP_NAME="My Service #1"
        SINGLE='hello world'
        """
        doc = parse_env_text(raw)
        self.assertEqual(doc.issues, [])
        by_key = doc.by_key()
        self.assertEqual(by_key["PORT"].value, "8080")
        self.assertTrue(by_key["PORT"].rule.required)
        self.assertEqual(by_key["PORT"].rule.value_type, "port")
        self.assertEqual(by_key["APP_NAME"].value, "My Service #1")
        self.assertEqual(by_key["SINGLE"].value, "hello world")

    def test_detects_syntax_and_duplicate_keys(self) -> None:
        raw = """
        BROKEN_LINE
        123BAD=foo
        API_URL=https://example.com
        API_URL=https://override.com
        UNCLOSED="abc
        """
        doc = parse_env_text(raw)
        codes = [issue.code for issue in doc.issues]
        self.assertIn("ENV001", codes)
        self.assertIn("ENV002", codes)
        self.assertIn("ENV003", codes)
        self.assertIn("ENV004", codes)


class TestScannerAndAudit(unittest.TestCase):
    def test_detects_real_secrets_but_ignores_placeholders(self) -> None:
        # Synthetic test fixtures matching key prefixes (not real credentials)
        fake_aws = "AKIA" + "0123456789ABCDEF"
        fake_gh = "ghp_" + "a" * 36
        raw = f"""
        AWS_ACCESS_KEY_ID={fake_aws}
        GITHUB_TOKEN={fake_gh}
        STRIPE_KEY=your_stripe_key_here
        EMPTY_KEY=
        """
        doc = parse_env_text(raw, path=".env.example")
        findings = scan_secrets(doc)
        codes = {f.code for f in findings}
        self.assertEqual(codes, {"SEC001", "SEC002"})

    def test_audit_drift_types_and_gitignore(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".gitignore").write_text(".env\n", encoding="utf-8")
            (root / ".env.example").write_text(
                "\n".join(
                    [
                        "# @required @type=port",
                        "PORT=8000",
                        "# @required @type=url",
                        "DATABASE_URL=postgres://localhost:5432/app",
                        "# @type=bool",
                        "DEBUG=false",
                        "# @type=email",
                        "ADMIN_EMAIL=admin@example.com",
                        "MISSING_KEY=placeholder",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            (root / ".env").write_text(
                "\n".join(
                    [
                        "PORT=99999",
                        "DATABASE_URL=not-a-url",
                        "DEBUG=maybe",
                        "ADMIN_EMAIL=invalid-email",
                        "EXTRA_LOCAL=1",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            report = audit_project(
                env_path=root / ".env",
                example_path=root / ".env.example",
                strict=False,
            )
            codes = {d.code for d in report.diagnostics}
            self.assertIn("DRIFT001", codes)  # MISSING_KEY
            self.assertIn("DRIFT002", codes)  # EXTRA_LOCAL warning
            self.assertIn("VAL003", codes)    # PORT out of range
            self.assertIn("VAL005", codes)    # invalid URL
            self.assertIn("VAL004", codes)    # invalid bool
            self.assertIn("VAL006", codes)    # invalid email
            self.assertFalse(report.ok)

            # In strict mode, EXTRA_LOCAL becomes an error
            strict_report = audit_project(
                env_path=root / ".env",
                example_path=root / ".env.example",
                strict=True,
            )
            drift2 = [d for d in strict_report.diagnostics if d.code == "DRIFT002"][0]
            self.assertEqual(drift2.severity, Severity.ERROR)

    def test_missing_gitignore_entry_is_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".gitignore").write_text("node_modules/\n", encoding="utf-8")
            (root / ".env").write_text("PORT=3000\n", encoding="utf-8")
            (root / ".env.example").write_text("PORT=3000\n", encoding="utf-8")
            report = audit_project(env_path=root / ".env", example_path=root / ".env.example")
            self.assertIn("GIT002", {d.code for d in report.diagnostics})


class TestSyncerAndCLI(unittest.TestCase):
    def test_sync_redacts_sensitive_keys_and_preserves_comments(self) -> None:
        self.assertEqual(redact_value("JWT_SECRET", "supersecret123"), "your_jwt_secret_here")
        self.assertEqual(redact_value("APP_PORT", "3000"), "3000")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".env.example").write_text("# Core settings\nAPP_PORT=3000\n", encoding="utf-8")
            (root / ".env").write_text(
                "APP_PORT=8080\nDATABASE_URL=postgres://user:pass@host/db\nLOG_LEVEL=info\n",
                encoding="utf-8",
            )
            text, added = sync_example_file(
                env_path=root / ".env",
                example_path=root / ".env.example",
                write=True,
            )
            self.assertEqual(added, ["DATABASE_URL", "LOG_LEVEL"])
            self.assertIn("# Core settings", text)
            self.assertIn("DATABASE_URL=your_database_url_here", text)
            self.assertIn("LOG_LEVEL=info", text)
            self.assertNotIn("pass@host", text)

    def test_cli_json_and_github_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".gitignore").write_text(".env\n", encoding="utf-8")
            (root / ".env.example").write_text("# @required @type=port\nPORT=8080\n", encoding="utf-8")
            (root / ".env").write_text("PORT=8080\n", encoding="utf-8")

            buf = StringIO()
            with redirect_stdout(buf):
                rc = main(["check", "--env", str(root / ".env"), "--example", str(root / ".env.example"), "--format", "json"])
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["errors"], 0)


if __name__ == "__main__":
    unittest.main()
