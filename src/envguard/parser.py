"""Parser for .env configuration files with line-level diagnostics."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re

_KEY_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SECRET_KEY_LIKE_RE = re.compile(
    r"(?:sk-(?:ant-|proj-)?[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}"
    r"|AKIA[0-9A-Z]{8,}|AIza[0-9A-Za-z_-]{10,}|glpat-[A-Za-z0-9_-]{10,}|xox[baprs]-[A-Za-z0-9-]{8,}"
    r"|hf_[A-Za-z0-9]{10,}|npm_[A-Za-z0-9]{10,}|SG\.[A-Za-z0-9_-]{8,})"
)
_EXPORT_PREFIX = "export "


@dataclass(frozen=True)
class EnvEntry:
    """Single parsed key-value entry from a .env file."""

    key: str
    value: str
    line: int
    quoted: bool = False


@dataclass(frozen=True)
class Finding:
    """Diagnostic finding emitted by parsing or auditing a .env file."""

    code: str
    severity: str  # "error" | "warning" | "info"
    message: str
    line: int = 0
    key: str | None = None

    def to_dict(self) -> dict[str, object]:
        """Serialize finding to a JSON-compatible dictionary."""
        return {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
            "line": self.line,
            "key": self.key,
        }


@dataclass
class ParseResult:
    """Result of parsing a .env file or text payload."""

    entries: dict[str, EnvEntry] = field(default_factory=dict)
    ordered_entries: list[EnvEntry] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)


def _strip_unquoted_comment(raw_value: str) -> tuple[str, bool]:
    """Strip an inline # comment preceded by whitespace from an unquoted value."""
    for idx, ch in enumerate(raw_value):
        if ch == "#" and idx > 0 and raw_value[idx - 1].isspace():
            return raw_value[:idx].rstrip(), True
    return raw_value.strip(), False


_ESCAPE_MAP = {
    "n": "\n",
    "r": "\r",
    "t": "\t",
    '"': '"',
    "\\": "\\",
}
_ESCAPE_RE = re.compile(r'\\([nrt"\\])')


def _unescape_double_quoted(value: str) -> str:
    """Decode common escape sequences inside double-quoted dotenv strings in a single pass."""
    return _ESCAPE_RE.sub(lambda m: _ESCAPE_MAP[m.group(1)], value)


def _parse_value(raw_value: str, line_no: int, key: str) -> tuple[str, bool, list[Finding]]:
    """Parse a raw value string and return (value, is_quoted, findings)."""
    stripped = raw_value.strip()
    findings: list[Finding] = []
    if not stripped:
        return "", False, findings

    quote_char = stripped[0]
    if quote_char in ('"', "'"):
        closing_idx = _find_closing_quote(stripped, quote_char)
        if closing_idx == -1:
            findings.append(
                Finding(
                    code="UNCLOSED_QUOTE",
                    severity="error",
                    message=f"Unclosed {quote_char} quote for key '{key}'.",
                    line=line_no,
                    key=key,
                )
            )
            return stripped[1:], True, findings

        inner = stripped[1:closing_idx]
        if quote_char == '"':
            inner = _unescape_double_quoted(inner)
        trailing = stripped[closing_idx + 1 :].lstrip()
        if trailing and not trailing.startswith("#"):
            findings.append(
                Finding(
                    code="TRAILING_CHARACTERS",
                    severity="warning",
                    message=(
                        f"Unexpected trailing text after closing {quote_char} quote "
                        f"for key '{key}'."
                    ),
                    line=line_no,
                    key=key,
                )
            )
        return inner, True, findings

    cleaned, had_comment = _strip_unquoted_comment(stripped)
    if had_comment:
        findings.append(
            Finding(
                code="INLINE_COMMENT",
                severity="info",
                message=f"Unquoted value for '{key}' contains an inline '#' comment.",
                line=line_no,
                key=key,
            )
        )
    return cleaned, False, findings


def _scan_quote_state(
    text: str, quote_char: str, *, start: int = 0, escaped: bool = False
) -> tuple[int, bool]:
    """Scan ``text`` from ``start`` for an unescaped closing quote, tracking escape state."""
    for idx in range(start, len(text)):
        ch = text[idx]
        if quote_char == '"' and ch == "\\" and not escaped:
            escaped = True
            continue
        if ch == quote_char and not escaped:
            return idx, False
        escaped = False
    return -1, escaped


def _find_closing_quote(text: str, quote_char: str) -> int:
    """Find the closing quote index, honoring backslash escapes for double quotes."""
    idx, _ = _scan_quote_state(text, quote_char, start=1, escaped=False)
    return idx


def parse_env_text(text: str) -> ParseResult:
    """Parse dotenv content from a string without mutating os.environ."""
    if text.startswith("\ufeff"):
        text = text.removeprefix("\ufeff")
    result = ParseResult()
    seen_lines: dict[str, int] = {}
    lines = text.splitlines()
    idx = 0

    while idx < len(lines):
        line_no = idx + 1
        raw_line = lines[idx]
        idx += 1
        leading_stripped = raw_line.lstrip()
        if not leading_stripped or leading_stripped.startswith("#"):
            continue

        candidate = (
            leading_stripped[len(_EXPORT_PREFIX) :].lstrip()
            if leading_stripped.startswith(_EXPORT_PREFIX)
            else leading_stripped
        )
        if "=" not in candidate:
            result.findings.append(
                Finding(
                    code="MALFORMED_LINE",
                    severity="error",
                    message="Line does not contain a '=' assignment.",
                    line=line_no,
                )
            )
            continue

        raw_key, raw_value = candidate.split("=", 1)
        key = raw_key.strip()
        if not _KEY_PATTERN.match(key):
            safe_key = "[REDACTED]" if (_SECRET_KEY_LIKE_RE.search(key) or ("://" in key and "@" in key)) else key
            result.findings.append(
                Finding(
                    code="INVALID_KEY",
                    severity="error",
                    message=f"Invalid environment variable name '{safe_key}'.",
                    line=line_no,
                    key=None if safe_key == "[REDACTED]" else (key or None),
                )
            )
            continue

        combined_value = raw_value
        trimmed_val = combined_value.lstrip()
        if trimmed_val and trimmed_val[0] in ('"', "'"):
            quote_char = trimmed_val[0]
            closing, _ = _scan_quote_state(trimmed_val, quote_char, start=1, escaped=False)
            if closing == -1:
                chunks = [combined_value]
                while idx < len(lines):
                    next_line = lines[idx]
                    idx += 1
                    chunks.append(next_line)
                    # Joined newline separates any trailing backslash on the previous line.
                    closing, _ = _scan_quote_state(next_line, quote_char, start=0, escaped=False)
                    if closing != -1:
                        break
                combined_value = "\n".join(chunks)

        value, is_quoted, value_findings = _parse_value(combined_value, line_no, key)
        result.findings.extend(value_findings)

        if key in seen_lines:
            result.findings.append(
                Finding(
                    code="DUPLICATE_KEY",
                    severity="warning",
                    message=f"Duplicate key '{key}' (previously defined on line {seen_lines[key]}).",
                    line=line_no,
                    key=key,
                )
            )
        seen_lines[key] = line_no

        entry = EnvEntry(key=key, value=value, line=line_no, quoted=is_quoted)
        result.entries[key] = entry
        result.ordered_entries.append(entry)

    return result


def parse_env_file(path: Path) -> ParseResult:
    """Read and parse a .env file from disk."""
    try:
        content = path.read_text(encoding="utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError(
            f"Unable to decode '{path.name}' as UTF-8 at byte offset {exc.start}."
        ) from None
    return parse_env_text(content)
