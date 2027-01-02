# Changelog

All notable changes to `envguard` are documented in this file.

## [Unreleased]

### Fixed
- **Template secret redaction (`rules.py`)**: redact entries containing `UNCLOSED_QUOTE`, `TRAILING_CHARACTERS`, or embedded unanchored known secret tokens inside `generate_example()` so malformed or multiline values cannot leak secrets into `.env.example`.
- **Quoted trailing-text warning & invalid-key redaction (`parser.py`)**: emit `TRAILING_CHARACTERS` warning when unexpected non-comment text follows a closing quote without echoing the trailing text, and redact secret-like invalid variable names (`_SECRET_KEY_LIKE_RE` / credentialed URIs) as `'[REDACTED]'` with `key=None` in `INVALID_KEY`.
- **CI**: add explicit `permissions: contents: read` and `windows-latest` matrix coverage alongside `ubuntu-latest` in `.github/workflows/ci.yml` (`fail-fast: false`, Python `3.10`–`3.13`).
- **Packaging**: migrate `pyproject.toml` to PEP 639 (`setuptools>=77.0.0`, `license = "MIT"`, `license-files = ["LICENSE"]`, remove deprecated license classifier).

## [0.4.0] - 2026-12-31

### Changed
- **Modular schema architecture**: split `schema.py` into `_schema_models.py`, `_schema_parser.py`, `_schema_validator.py`, and `_schema_compat.py` with `schema.py` preserved as the full public facade.
- **Configuration compatibility engine (`diff_env_schemas`)**: distinguishes required variable removal (`breaking` even with `allow_extra: true`), required variable additions with vs without `default`, `potentially_breaking` enum restrictions/removals (`--strict` on `schema-diff`), and variable renames with vs without migration `aliases` (`SCHEMA_VAR_RENAMED_WITHOUT_ALIAS` / `SCHEMA_VAR_ALIASED`).

### Added
- Dedicated synthetic credential redaction suite verifying zero secret leakage across every supported CLI output channel (`tests/test_redaction_channels.py`).
- Compatibility matrix and module-boundary regression tests (`tests/test_schema_compat_matrix.py`).
- Secret detection rules for Hugging Face, npm, and Azure Storage account keys/SAS tokens, with placeholder exemptions and redacted output (carried forward from `main` since `v0.3.0`).
- Community contributions:
  - Cross-drive Windows SARIF `file:` URI fallback (#8, @ywxy12138).
  - `--format text|json|github|sarif` support on `envguard diff` (#9, @9jaDevo).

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
