"""Security and parity audit rules for dotenv files."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re

from envguard.parser import EnvEntry, Finding, ParseResult, parse_env_file
from envguard.schema import EnvSchema, validate_against_schema

_SECRET_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("ANTHROPIC_KEY", "Anthropic API key", re.compile(r"^sk-ant-[A-Za-z0-9_-]{16,}$")),
    ("OPENAI_KEY", "OpenAI API key", re.compile(r"^sk-(?:proj-)?[A-Za-z0-9_-]{20,}$")),
    ("GITHUB_TOKEN", "GitHub personal access token", re.compile(r"^(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})$")),
    ("AWS_ACCESS_KEY", "AWS access key ID", re.compile(r"^AKIA[0-9A-Z]{16}$")),
    ("GOOGLE_API_KEY", "Google API key", re.compile(r"^AIza[0-9A-Za-z_-]{30,}$")),
    ("STRIPE_SECRET_KEY", "Stripe secret key", re.compile(r"^(?:sk|rk)_live_[0-9A-Za-z]{16,}$")),
    ("SLACK_TOKEN", "Slack token", re.compile(r"^xox[baprs]-[0-9A-Za-z-]{16,}$")),
    (
        "SLACK_WEBHOOK_URL",
        "Slack incoming webhook URL",
        re.compile(r"^https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,}$"),
    ),
    ("MAILGUN_API_KEY", "Mailgun API key", re.compile(r"^key-[0-9a-f]{32}$")),
    # Match documented GitLab and SendGrid token lengths; Twilio account
    # identifiers are treated as potentially sensitive configuration.
    ("GITLAB_TOKEN", "GitLab access token", re.compile(r"^glpat-[A-Za-z0-9_-]{20}$")),
    ("SENDGRID_KEY", "SendGrid API key", re.compile(r"^SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}$")),
    ("TWILIO_ACCOUNT_SID", "Twilio Account SID", re.compile(r"^AC[0-9a-fA-F]{32}$")),
    ("HUGGINGFACE_TOKEN", "Hugging Face token", re.compile(r"^hf_[A-Za-z0-9]{20,}$")),
    ("NPM_TOKEN", "npm access token", re.compile(r"^npm_[A-Za-z0-9]{20,}$")),
    ("AZURE_STORAGE_KEY", "Azure Storage account key", re.compile(r"^(?:AccountKey=)?[A-Za-z0-9+/]{86}==$")),
    (
        "AZURE_SAS_TOKEN",
        "Azure Storage SAS token",
        re.compile(
            r"^(?=.*(?:^|[?&])sv=\d{4}-\d{2}-\d{2})"
            r"(?=.*(?:^|[?&])sig=[A-Za-z0-9%+/=]{20,})[^\s]+$"
        ),
    ),
)

_PLACEHOLDER_MARKERS = (
    "example",
    "placeholder",
    "changeme",
    "replace_me",
    "replace-with",
    "your_",
    "your-",
    "<your",
    "dummy",
    "sample",
    "test_key",
)


@dataclass(frozen=True)
class DiffResult:
    """Comparison between a .env file and a .env.example template."""

    missing_in_env: list[str]
    extra_in_env: list[str]
    empty_in_env: list[str]

    def to_dict(self) -> dict[str, list[str]]:
        """Serialize diff result to a JSON-compatible dictionary."""
        return {
            "missing_in_env": self.missing_in_env,
            "extra_in_env": self.extra_in_env,
            "empty_in_env": self.empty_in_env,
        }


@dataclass(frozen=True)
class EnvironmentDriftReport:
    """Comparison between two environment files (e.g. staging vs production)."""

    source_name: str
    target_name: str
    missing_in_target: list[str]
    extra_in_target: list[str]
    empty_in_target: list[str]
    findings: list[Finding] = field(default_factory=list)

    @property
    def has_errors(self) -> bool:
        return any(f.severity == "error" for f in self.findings)

    @property
    def has_warnings_or_errors(self) -> bool:
        return any(f.severity in ("error", "warning") for f in self.findings)

    def to_dict(self) -> dict[str, object]:
        return {
            "source": self.source_name,
            "target": self.target_name,
            "missing_in_target": self.missing_in_target,
            "extra_in_target": self.extra_in_target,
            "empty_in_target": self.empty_in_target,
            "findings": [f.to_dict() for f in self.findings],
            "summary": {
                "errors": sum(1 for f in self.findings if f.severity == "error"),
                "warnings": sum(1 for f in self.findings if f.severity == "warning"),
                "info": sum(1 for f in self.findings if f.severity == "info"),
            },
        }


@dataclass
class AuditReport:
    """Combined audit report for a .env project setup."""

    findings: list[Finding] = field(default_factory=list)
    diff: DiffResult | None = None

    @property
    def has_errors(self) -> bool:
        """Return True if any finding has error severity."""
        return any(f.severity == "error" for f in self.findings)

    @property
    def has_warnings_or_errors(self) -> bool:
        """Return True if any finding has warning or error severity."""
        return any(f.severity in ("error", "warning") for f in self.findings)

    def to_dict(self) -> dict[str, object]:
        """Serialize full report to a JSON-compatible dictionary."""
        return {
            "findings": [f.to_dict() for f in self.findings],
            "diff": self.diff.to_dict() if self.diff is not None else None,
            "summary": {
                "errors": sum(1 for f in self.findings if f.severity == "error"),
                "warnings": sum(1 for f in self.findings if f.severity == "warning"),
                "info": sum(1 for f in self.findings if f.severity == "info"),
            },
        }


def mask_secret(value: str, *, mode: str = "redact") -> str:
    """Mask a secret value safely (full ``[REDACTED]`` by default; ``partial`` is opt-in)."""
    if not value:
        return ""
    if mode == "partial":
        if len(value) <= 10:
            return "*" * len(value)
        return f"{value[:4]}...{value[-2:]}"
    if mode != "redact":
        raise ValueError(f"Unsupported mask mode: {mode!r} (expected 'redact' or 'partial')")
    return "[REDACTED]"


def is_placeholder(value: str) -> bool:
    """Return True if a value looks like an intentional template placeholder."""
    lowered = value.strip().lower()
    if not lowered:
        return True
    if any(marker in lowered for marker in _PLACEHOLDER_MARKERS):
        return True
    return len(set(lowered)) <= 2 and len(lowered) >= 4


def scan_entry_for_secret(entry: EnvEntry, *, mask_mode: str = "redact") -> Finding | None:
    """Check a single parsed entry against known credential patterns."""
    val = entry.value.strip()
    if is_placeholder(val):
        return None

    for rule_code, label, pattern in _SECRET_RULES:
        if pattern.match(val):
            masked = mask_secret(val, mode=mask_mode)
            return Finding(
                code=f"SECRET_{rule_code}",
                severity="error",
                message=f"Potential {label} detected in '{entry.key}' ({masked}).",
                line=entry.line,
                key=entry.key,
            )
    return None


def scan_for_secrets(path: Path, *, mask_mode: str = "redact") -> list[Finding]:
    """Scan a dotenv file and return all potential secret findings."""
    parsed = parse_env_file(path)
    findings = list(parsed.findings)
    for entry in parsed.ordered_entries:
        secret_finding = scan_entry_for_secret(entry, mask_mode=mask_mode)
        if secret_finding is not None:
            findings.append(secret_finding)
    return findings


def diff_env_files(env_path: Path, example_path: Path) -> DiffResult:
    """Compare keys in .env against .env.example."""
    env_parsed = parse_env_file(env_path)
    example_parsed = parse_env_file(example_path)

    env_keys = set(env_parsed.entries.keys())
    example_keys = set(example_parsed.entries.keys())

    missing = sorted(example_keys - env_keys)
    extra = sorted(env_keys - example_keys)
    empty = sorted(
        key for key, entry in env_parsed.entries.items() if not entry.value.strip()
    )
    return DiffResult(missing_in_env=missing, extra_in_env=extra, empty_in_env=empty)


def diff_environments(
    source_env_path: Path,
    target_env_path: Path,
    *,
    schema: EnvSchema | None = None,
) -> EnvironmentDriftReport:
    """Detect configuration drift between two environment files (e.g. staging vs production)."""
    source_parsed = parse_env_file(source_env_path)
    target_parsed = parse_env_file(target_env_path)

    source_keys = set(source_parsed.entries.keys())
    target_keys = set(target_parsed.entries.keys())

    missing = sorted(source_keys - target_keys)
    extra = sorted(target_keys - source_keys)
    empty = sorted(
        key for key, entry in target_parsed.entries.items() if not entry.value.strip()
    )

    findings: list[Finding] = []
    findings.extend(target_parsed.findings)

    for key in missing:
        is_optional = (
            schema is not None
            and key in schema.variables
            and not schema.variables[key].required
        )
        findings.append(
            Finding(
                code="DRIFT_MISSING_KEY",
                severity="warning" if is_optional else "error",
                message=(
                    f"Key '{key}' exists in {source_env_path.name} "
                    f"but is missing from {target_env_path.name}."
                ),
                key=key,
            )
        )
    for key in extra:
        findings.append(
            Finding(
                code="DRIFT_EXTRA_KEY",
                severity="warning",
                message=(
                    f"Key '{key}' exists in {target_env_path.name} "
                    f"but not in {source_env_path.name}."
                ),
                line=target_parsed.entries[key].line,
                key=key,
            )
        )
    for key in empty:
        findings.append(
            Finding(
                code="DRIFT_EMPTY_VALUE",
                severity="warning",
                message=f"Key '{key}' has an empty value in {target_env_path.name}.",
                line=target_parsed.entries[key].line,
                key=key,
            )
        )

    if schema is not None:
        findings.extend(validate_against_schema(target_parsed, schema))

    return EnvironmentDriftReport(
        source_name=source_env_path.name,
        target_name=target_env_path.name,
        missing_in_target=missing,
        extra_in_target=extra,
        empty_in_target=empty,
        findings=findings,
    )


def is_env_gitignored(gitignore_path: Path, env_filename: str = ".env") -> bool:
    """Check whether .gitignore contains a rule ignoring the target env file."""
    if not gitignore_path.exists():
        return False

    target = env_filename.strip()
    for raw_line in gitignore_path.read_text(encoding="utf-8").splitlines():
        rule = raw_line.strip()
        if not rule or rule.startswith("#") or rule.startswith("!"):
            continue
        normalized = rule.lstrip("/")
        if normalized in (target, f"{target}*", ".env*"):
            return True
    return False


def _collect_empty_value_findings(parsed: ParseResult) -> list[Finding]:
    """Emit warnings for keys defined with empty values."""
    return [
        Finding(
            code="EMPTY_VALUE",
            severity="warning",
            message=f"Key '{entry.key}' has an empty value.",
            line=entry.line,
            key=entry.key,
        )
        for entry in parsed.ordered_entries
        if not entry.value.strip()
    ]


def audit_env(
    env_path: Path,
    example_path: Path | None = None,
    gitignore_path: Path | None = None,
    schema: EnvSchema | None = None,
    *,
    mask_mode: str = "redact",
) -> AuditReport:
    """Run a comprehensive audit on a .env file and optional template/schema/.gitignore."""
    report = AuditReport()
    if not env_path.exists():
        report.findings.append(
            Finding(
                code="ENV_FILE_MISSING",
                severity="error",
                message=f"Environment file not found: {env_path}",
            )
        )
        return report

    parsed = parse_env_file(env_path)
    report.findings.extend(parsed.findings)
    report.findings.extend(_collect_empty_value_findings(parsed))

    for entry in parsed.ordered_entries:
        secret = scan_entry_for_secret(entry, mask_mode=mask_mode)
        if secret is not None:
            report.findings.append(secret)

    if schema is not None:
        report.findings.extend(validate_against_schema(parsed, schema))

    if example_path is not None:
        if not example_path.exists():
            report.findings.append(
                Finding(
                    code="EXAMPLE_FILE_MISSING",
                    severity="warning",
                    message=f"Example file not found: {example_path}",
                )
            )
        else:
            diff = diff_env_files(env_path, example_path)
            report.diff = diff
            for missing_key in diff.missing_in_env:
                report.findings.append(
                    Finding(
                        code="MISSING_REQUIRED_KEY",
                        severity="error",
                        message=f"Key '{missing_key}' is defined in {example_path.name} but missing from {env_path.name}.",
                        key=missing_key,
                    )
                )
            for extra_key in diff.extra_in_env:
                report.findings.append(
                    Finding(
                        code="UNDOCUMENTED_KEY",
                        severity="warning",
                        message=f"Key '{extra_key}' exists in {env_path.name} but is not documented in {example_path.name}.",
                        key=extra_key,
                    )
                )

    if gitignore_path is not None and not is_env_gitignored(gitignore_path, env_path.name):
        report.findings.append(
            Finding(
                code="ENV_NOT_GITIGNORED",
                severity="error",
                message=f"'{env_path.name}' is not ignored in {gitignore_path}.",
            )
        )

    return report


_SENSITIVE_KEY_PARTS = (
    "SECRET",
    "TOKEN",
    "KEY",
    "PASSWORD",
    "PASSWD",
    "PWD",
    "CREDENTIAL",
    "PRIVATE",
    "AUTH",
    "DSN",
    "SIGNATURE",
    "SALT",
    "WEBHOOK",
)


_EMBEDDED_SECRET_RULES: tuple[re.Pattern[str], ...] = tuple(
    re.compile(pattern.pattern.removeprefix("^").removesuffix("$"))
    for _, _, pattern in _SECRET_RULES
)


def _contains_embedded_secret(value: str) -> bool:
    """Return True if a known credential token appears anywhere inside a value."""
    return any(pat.search(value) is not None for pat in _EMBEDDED_SECRET_RULES)


def _is_sensitive_entry(entry: EnvEntry) -> bool:
    """Return True if an entry holds a credential or a sensitive-sounding key."""
    if scan_entry_for_secret(entry) is not None:
        return True
    val = entry.value.strip()
    if val and not is_placeholder(val) and _contains_embedded_secret(val):
        return True
    upper_key = entry.key.upper()
    if any(part in upper_key for part in _SENSITIVE_KEY_PARTS):
        return True
    return "://" in val and "@" in val  # URLs containing embedded credentials


def generate_example(env_path: Path, keep_safe_values: bool = True) -> str:
    """Generate a redacted .env.example template from an existing .env file."""
    parsed = parse_env_file(env_path)
    unclosed_lines = {
        (f.line, f.key)
        for f in parsed.findings
        if f.code in ("UNCLOSED_QUOTE", "TRAILING_CHARACTERS")
    }
    lines = [
        "# Generated by envguard. Replace placeholder values with your own configuration.",
    ]
    for entry in parsed.ordered_entries:
        if not entry.value.strip():
            lines.append(f"{entry.key}=")
        elif (
            keep_safe_values
            and (entry.line, entry.key) not in unclosed_lines
            and not _is_sensitive_entry(entry)
        ):
            if entry.quoted or any(ch.isspace() or "#" == ch for ch in entry.value):
                escaped = entry.value.replace("\\", "\\\\").replace('"', '\\"')
                lines.append(f'{entry.key}="{escaped}"')
            else:
                lines.append(f"{entry.key}={entry.value}")
        else:
            lines.append(f"{entry.key}=your_{entry.key.lower()}_here")
    return "\n".join(lines) + "\n"
