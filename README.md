# envguard

[![CI](https://github.com/anjalisrgi/envguard/actions/workflows/ci.yml/badge.svg)](https://github.com/anjalisrgi/envguard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Validate `.env` files, detect configuration drift, and generate masked environment templates before anything hits Git (`envguard`).

## Why `envguard` vs Existing Tools?

- **Why not `dotenv-linter` or `gitleaks` separately?** `dotenv-linter` checks syntax formatting without secret detection or safe example generation; Git history secret scanners miss `.env` vs `.env.example` schema drift and missing `.gitignore` entries. `envguard` combines **syntax + secret masking + schema parity + template generation** in one zero-dependency Python CLI.
- **Who should use it:** Python/backend teams, CI maintainers, and AI app builders sharing `.env.example` contracts cleanly without risking key leaks.

## Features

- **Secret detection (full redaction by default):** Flags real-looking credentials for Anthropic, OpenAI, Hugging Face, npm, Azure Storage, GitHub, AWS, Google Cloud, Stripe, Slack tokens and incoming webhook URLs, Mailgun API keys, GitLab, SendGrid, Twilio Account SIDs, and generic high-risk token prefixes while ignoring common placeholders (`changeme`, `your_api_key_here`, `<YOUR_KEY>`, etc.). Twilio Account SIDs are identifiers rather than authentication secrets, but are masked as potentially sensitive configuration. Detected credentials default to `[REDACTED]` (with optional opt-in `--mask-mode partial`).
- **Typed configuration validation (`--schema`):** Validates `.env` entries against strict YAML or JSON environment schemas (`required`, `requires`/`depends_on` cross-variable dependencies, `schema_version`, exact `Decimal`/`int` precision for `integer`/`number`/`port` bounds and `allowed` lists beyond float53, `min_length`/`max_length`, `pattern`, `allow_extra: false`, duplicate-key rejection, unsupported-YAML rejection) without leaking raw values in error messages.
- **Environment drift & schema evolution (`drift`, `schema-diff`, `diff`):** Detects missing/extra/empty keys between staging and production `.env` files (`drift`), compares `.env` against `.env.example` (`diff`), and classifies breaking vs compatible schema transitions across versions (`schema-diff`).
- **Safe template generation (`generate-example`):** Turns an existing `.env` file into a clean `.env.example`, redacting secrets and sensitive keys (`*_KEY`, `*_SECRET`, `*_TOKEN`, `*PASSWORD*`, credentials-in-URLs) into placeholders while preserving safe defaults.
- **Syntax & hygiene checks:** Detects duplicate keys, malformed lines, unquoted values with inline `#` comments, empty values, and checks whether `.env` is ignored in `.gitignore`.
- **CI & pre-commit native:** Supports `--json`, `--format github` workflow annotations, `--format sarif` (SARIF 2.1.0 for GitHub Code Scanning), `--strict`, multi-file scanning, `.pre-commit-hooks.yaml`, and a composite GitHub Action (`action.yml`). SARIF output always fully redacts detected secrets, even when partial masking is selected for terminal output.
- **Zero runtime dependencies:** Uses only the Python 3.10+ standard library.

## Installation

*(PyPI package name: `envfile-guard` via [publish.yml](.github/workflows/publish.yml); CLI command: `envguard`)*

```bash
pip install envfile-guard
```

Or install directly from the `v0.3.0` GitHub Release:

```bash
pip install git+https://github.com/anjalisrgi/envguard.git@v0.3.0
```

Or run without installing globally via `uvx`:

```bash
uvx --from git+https://github.com/anjalisrgi/envguard.git@v0.3.0 envguard --help
```

From a local checkout:

```bash
pip install -e .
```

## Quick Start (CLI)

### Run a full audit on `.env` (with optional `.env.example` & typed schema)
```bash
envguard check --env .env --example .env.example --schema env.schema.yaml --gitignore .gitignore
```

Example typed `env.schema.yaml`:

```yaml
environment: production
variables:
  DATABASE_URL:
    required: true
    type: url
  TIMEOUT_SECONDS:
    required: true
    type: integer
    minimum: 1
    maximum: 60
  DEBUG:
    type: boolean
    allowed: [false]
```

### Compare `.env` against `.env.example` or detect environment drift
```bash
envguard diff --env .env --example .env.example
envguard diff --env .env --example .env.example --format github
envguard diff --env .env --example .env.example --format sarif > diff.sarif
envguard drift --source .env.staging --target .env.production --schema env.schema.yaml
envguard schema-diff --old schema.v1.yaml --new schema.v2.yaml --json
```

The `diff` formats report key names only, never values. Missing keys are errors; extra and empty keys are warnings. Use `--strict` to fail on warnings too. `--json` remains an alias for `--format json`.

### Scan one or more dotenv/example files for real-looking secrets
```bash
envguard scan-secrets .env.example .env.staging --strict --json
```

### Export a SARIF report for GitHub Code Scanning
```bash
envguard check --env .env --example .env.example --format sarif > audit.sarif
```

Upload `audit.sarif` with `github/codeql-action/upload-sarif` and grant the job `security-events: write` permission. SARIF messages use full `[REDACTED]` masking so secret fragments are not sent to the code-scanning service.

Artifact locations normally use paths relative to the current directory. On Windows, files on another drive or UNC share use an absolute `file:` URI when a relative path cannot be formed.

### Generate a redacted `.env.example` from `.env`
```bash
envguard generate-example --env .env --out .env.example
```

### Working Demo & CI Failure Output

Running `envguard check --env .env --example .env.example` catches leaked secrets alongside missing or undocumented keys while masking secret values:

```text
[ERROR] (line 1) SECRET_OPENAI_KEY: Potential OpenAI API key detected in 'OPENAI_API_KEY' ([REDACTED]).
[ERROR] (global) MISSING_REQUIRED_KEY: Key 'DATABASE_URL' is defined in .env.example but missing from .env.
[WARNING] (global) UNDOCUMENTED_KEY: Key 'DEBUG' exists in .env but is not documented in .env.example.
```

Sample CI workflow annotation output (`envguard check --format github`):

```text
::error file=.env,line=1::[SECRET_GITHUB_TOKEN] Potential GitHub personal access token detected in 'GITHUB_TOKEN' ([REDACTED]).
::error file=.env::[MISSING_REQUIRED_KEY] Key 'DATABASE_URL' is defined in .env.example but missing from .env.
```

### Docker Integration Example

Validate production environment files in a lightweight CI container before starting Docker Compose services:

```dockerfile
FROM python:3.12-slim
RUN pip install --no-cache-dir git+https://github.com/anjalisrgi/envguard.git@v0.3.0
WORKDIR /app
COPY .env.example .gitignore ./
```

```bash
docker run --rm -v "$PWD:/app:ro" my-envguard-image envguard check --env .env --example .env.example --strict
```

## Architecture

```mermaid
flowchart LR
    CLI["cli.py (check / diff / scan-secrets / generate-example)"] --> PARSER["parser.py (syntax, duplicate keys, quotes, inline comments)"]
    PARSER --> RULES["rules.py (secret patterns, entropy/prefix checks, .gitignore & parity diff)"]
    RULES --> REPORT["AuditReport (masked findings, text / json / github annotations)"]
```

## Dotenv Dialect & Compatibility Policy

`envguard` uses an explicit, non-executing dotenv parser (never mutating `os.environ` or running shell interpolation):

| Syntax Example | Parsed Value | Rule / Notes |
|---|---|---|
| `export API_KEY="example"` | `"example"` | Optional `export ` prefix is stripped before key parsing |
| `EMPTY=` | `""` | Valid key with empty string (`EMPTY_VALUE` warning during `audit_env`) |
| `URL=https://example.com/path#section` | `"https://example.com/path#section"` | Unquoted `#` without preceding whitespace is preserved |
| `HOST=localhost # local dev` | `"localhost"` | Whitespace + `#` in unquoted values starts an inline comment (`INLINE_COMMENT` info) |
| `MESSAGE="hello\nworld"` | `"hello\nworld"` (real newline) | Double-quoted strings decode `\n`, `\r`, `\t`, `\"`, and `\\` in a single pass and support multiline blocks |
| `PASSWORD='abc#123'` | `"abc#123"` | Single-quoted strings preserve `#`, spaces, and escapes literally (including multiline blocks) |
| UTF-8 BOM & CRLF (`\ufeff...\r\n`) | Stripped cleanly | Leading BOM and `\r\n` line endings are normalized across platforms |
| Duplicate `KEY` definitions | Last value wins | Emits `DUPLICATE_KEY` warning referencing the prior line number |
| `CFG="ok" extra` | `"ok"` | Emits `TRAILING_CHARACTERS` warning without echoing trailing text; redacted in `generate-example` |

## Design Decisions & Limitations

- **Zero runtime dependencies:** Uses Python 3.10+ standard library only so CI and pre-commit hooks run with fast cold start and zero supply-chain bloat.
- **Pattern + placeholder filtering:** Built-in detectors cover common provider prefixes while ignoring explicit placeholders (`changeme`, `your_api_key_here`, `<YOUR_KEY>`); project-specific internal token formats that don't match known prefixes or `*KEY`/`*SECRET`/`*TOKEN` heuristics are out of scope unless flagged via schema parity.
- **Full secret redaction by default:** `mask_secret()` returns `[REDACTED]` by default across terminal output, JSON reports, GitHub Actions annotations, generated `.env.example` templates, and error/exception messages so short/medium secret fragments are never leaked unless `--mask-mode partial` is explicitly opted into. `generate_example()` also redacts entries with `UNCLOSED_QUOTE`, `TRAILING_CHARACTERS`, or embedded unanchored secret tokens, and `INVALID_KEY` redacts secret-like invalid names (`key=None`).

## Performance & Test Coverage

Measured locally on Python 3.12.10 (Windows 11, 3 warmup + 20 timed trials):

| Metric | Measured Result |
|---|---|
| Unit test suite (`python -X warn_default_encoding -W error::EncodingWarning -W error::ResourceWarning -m unittest discover -s tests -v`) | **53 passed in 1.33s** |
| 500-key `.env` full audit | **median 8.77 ms** (`p95 9.07 ms`) |

## Pre-commit Hook

Add to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/anjalisrgi/envguard
    rev: v0.3.0
    hooks:
      - id: envguard-scan-secrets
```

## GitHub Actions

Run directly in any workflow:

```yaml
- uses: anjalisrgi/envguard@v0.3.0
  with:
    mode: scan-secrets
    files: .env.example
    strict: "true"
```

## Python Library Usage

```python
from pathlib import Path
from envguard import audit_env, diff_env_files, generate_example, scan_for_secrets

report = audit_env(
    env_path=Path(".env"),
    example_path=Path(".env.example"),
    gitignore_path=Path(".gitignore"),
)

for finding in report.findings:
    print(f"[{finding.severity}] line {finding.line}: {finding.code} - {finding.message}")

template_text = generate_example(Path(".env"))
```

## Running Tests

```bash
python -m unittest discover -s tests -v
```

## Contributing

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.

## License

MIT License — see [LICENSE](LICENSE) for details.
