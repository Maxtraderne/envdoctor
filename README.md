# envdoctor

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](pyproject.toml)

**Zero-dependency `.env` linter, schema validator, secret-leak guard, and `.env.example` sync tool for developers and CI/CD pipelines.**

Stop shipping broken deploys caused by missing environment variables, typoed ports, undocumented keys, or accidentally committed API secrets.

## Why envdoctor?

- **Zero dependencies** — Pure Python 3.9+ standard library. Fast startup, safe for any CI container.
- **Drift detection** — Compares `.env` against `.env.example` to catch missing (`DRIFT001`) and undocumented (`DRIFT002`) variables.
- **Inline comment schema validation** — Annotate `.env.example` with `# @required`, `# @type=port|int|bool|url|email`, or `# @regex=...` without maintaining a separate config file.
- **Secret-leak scanner** — Flags real AWS, GitHub, Stripe, Slack, OpenAI, Anthropic, JWT, and PEM private keys before they enter `.env.example` or git history.
- **`.gitignore` guard** — Warns/fails if `.env` is not ignored by Git.
- **Safe `.env.example` sync** — Automatically appends newly added keys from `.env` to `.env.example` while redacting sensitive values (`SECRET`, `TOKEN`, `KEY`, `PASSWORD`, `DATABASE_URL`, etc.).
- **CI-native output** — Supports `text`, `json`, and native `github` Actions annotations (`::error`, `::warning`).

## Installation

```bash
pip install -e .
```

Or run directly from source without installing:

```bash
PYTHONPATH=src python -m envdoctor.cli --help
```

## Quick Start

### 1. Annotate your `.env.example`

```dotenv
# @required @type=port
PORT=8080

# @required @type=url
DATABASE_URL=postgres://localhost:5432/app

# @type=bool
DEBUG=false

# @required @type=email
SUPPORT_EMAIL=dev@example.com

# @secret
API_SECRET_KEY=your_api_secret_key_here
```

### 2. Audit your project

```bash
envdoctor check
```

Strict mode (fail CI on undocumented variables too) with GitHub Actions annotations:

```bash
envdoctor check --strict --format github
```

JSON output for scripts and tooling:

```bash
envdoctor check --format json
```

### 3. Scan template files for accidental credential leaks

```bash
envdoctor scan .env.example
```

### 4. Sync new variables to `.env.example` safely

Preview changes (dry-run):

```bash
envdoctor sync
```

Apply changes in place (sensitive values are automatically redacted):

```bash
envdoctor sync --write
```

## Diagnostic Codes

| Code | Severity | Meaning |
| --- | --- | --- |
| `ENV001`–`ENV004` | Error | Syntax issues (missing `=`, invalid key name, duplicate key, unterminated quote) |
| `DRIFT001` | Error | Key exists in `.env.example` but is missing in `.env` |
| `DRIFT002` | Warning / Error (`--strict`) | Key exists in `.env` but is undocumented in `.env.example` |
| `VAL001`–`VAL007` | Error | Schema rule violation (`@required`, `int`, `port`, `bool`, `url`, `email`, `@regex`) |
| `SEC001`–`SEC008` | Error | Potential leaked credential detected |
| `GIT001`–`GIT002` | Warning / Error | Missing `.gitignore` or `.env` not ignored |

## GitHub Actions Integration

```yaml
- name: Audit .env.example for leaked secrets
  run: envdoctor scan .env.example --format github
```

## Running Tests

```bash
python -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE).
