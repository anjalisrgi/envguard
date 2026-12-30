# Changelog

All notable changes to `envguard` are documented in this file.

## [Unreleased]

### Added
- Secret detection rules for Hugging Face, npm, and Azure Storage account keys/SAS tokens, with placeholder exemptions and redacted output.

## [0.3.0] - 2026-12-29

### Added
- Typed environment schema validation (`envguard check --schema`, `load_env_schema`, `validate_against_schema`) supporting both YAML and JSON specs (`required`, `type`: `string`/`integer`/`number`/`boolean`/`url`/`port`, `minimum`/`maximum`, `min_length`/`max_length`, `pattern`, `allowed`, and `allow_extra: false`) without leaking raw values on failure.
- Explicit `--mask-mode {redact,partial}` CLI option (defaulting to `redact`) across `check` and `scan-secrets`, plus `schema-file` input in `action.yml`.

### Security
- Changed `mask_secret()` default output to full `"[REDACTED]"` (previously revealed up to 10 characters of 11-character secrets in `prefix...suffix` form) and added `test_default_mask_never_exposes_fragments`.

## [0.2.1] - 2026-12-22

### Added
- UTF-8 BOM (`\ufeff`) and CRLF support in `parse_env_file` and `parse_env_text`.
- Explicit **Dotenv Dialect & Compatibility Policy** documentation in `README.md`.
- Expanded regression tests (`29` total) verifying secret redaction across JSON reports, GitHub Actions annotations, exception messages, and generated templates, plus quoted `#`, escaped quotes inside multiline values, and large malformed inputs.
- Updated GitHub Actions workflows to `actions/checkout@v7` and `actions/setup-python@v7` with `-X warn_default_encoding -W error::EncodingWarning`.

### Fixed
- Single-pass double-quoted escape decoding (`_unescape_double_quoted`) so escaped backslashes preceding `n`/`r`/`t`/`"` decode accurately.
- Sanitized UTF-8 decoding `ValueError` in `parse_env_file` to avoid exposing raw file lines in exception messages.
- Linear-time multiline `.env` parsing (`chunks.append` + `"\n".join`) merged from `ca3512d`.

## [0.2.0] - 2026-12-17

### Added
- Secret scanning with masked output, `.env` vs `.env.example` parity diff, `generate-example`, pre-commit hook, and GitHub Action (`action.yml`).
