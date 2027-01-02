"""Command-line interface for envguard."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys

from envguard import __version__
from envguard.parser import Finding
from envguard.rules import (
    AuditReport,
    audit_env,
    diff_env_files,
    diff_environments,
    generate_example,
    scan_for_secrets,
)
from envguard.schema import diff_env_schemas, load_env_schema


def _format_findings(findings: list[Finding], file_label: str | None = None) -> str:
    """Format diagnostic findings for terminal output."""
    if not findings:
        return "No issues found."
    prefix = f"{file_label}: " if file_label else ""
    lines = []
    for item in findings:
        loc = f"line {item.line}" if item.line > 0 else "global"
        lines.append(f"{prefix}[{item.severity.upper()}] ({loc}) {item.code}: {item.message}")
    return "\n".join(lines)


def _format_sarif(findings_by_file: list[tuple[str, list[Finding]]]) -> str:
    """Serialize findings as SARIF 2.1.0 without exposing secret fragments."""
    results = []
    rules: dict[str, dict[str, object]] = {}
    level_by_severity = {"error": "error", "warning": "warning", "info": "note"}

    for file_path, findings in findings_by_file:
        try:
            artifact_uri = Path(os.path.relpath(file_path, Path.cwd())).as_posix()
        except ValueError:
            # Windows cannot form a relative path across drives or UNC shares.
            # A file URI preserves the location and escapes spaces and fragments.
            artifact_uri = Path(file_path).absolute().as_uri()
        for item in findings:
            rules.setdefault(
                item.code,
                {"id": item.code, "shortDescription": {"text": item.code.replace("_", " ").title()}},
            )
            location: dict[str, object] = {
                "physicalLocation": {"artifactLocation": {"uri": artifact_uri}}
            }
            if item.line > 0:
                location["physicalLocation"]["region"] = {"startLine": item.line}
            results.append(
                {
                    "ruleId": item.code,
                    "level": level_by_severity.get(item.severity, "warning"),
                    "message": {"text": item.message},
                    "locations": [location],
                }
            )

    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "envguard",
                        "version": __version__,
                        "informationUri": "https://github.com/anjalisrgi/envguard",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(payload, indent=2)


def _escape_github_data(text: str) -> str:
    """Escape GitHub Actions workflow command annotation payload."""
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _escape_markdown_cell(text: str) -> str:
    """Escape pipe characters and newlines for safe Markdown table cells."""
    return text.replace("|", r"\|").replace("\r\n", "<br>").replace("\r", "<br>").replace("\n", "<br>")


def _format_markdown(findings_by_file: list[tuple[str, list[Finding]]]) -> str:
    """Format findings as a redacted Markdown table suitable for PR comments."""
    rows: list[str] = []
    for file_path, findings in findings_by_file:
        escaped_file = _escape_markdown_cell(file_path)
        for item in findings:
            loc = str(item.line) if item.line > 0 else "global"
            code = _escape_markdown_cell(item.code)
            msg = _escape_markdown_cell(item.message)
            rows.append(f"| `{escaped_file}` | `{item.severity.upper()}` | {loc} | `{code}` | {msg} |")
    if not rows:
        return "No issues found."
    header = [
        "| File | Severity | Line | Code | Message |",
        "| --- | --- | --- | --- | --- |",
    ]
    return "\n".join(header + rows)


def _format_github_annotations(findings: list[Finding], file_path: str) -> str:
    """Format findings as GitHub Actions workflow command annotations."""
    lines = []
    escaped_file = file_path.replace("%", "%25").replace(",", "%2C").replace(":", "%3A")
    for item in findings:
        level = "error" if item.severity == "error" else ("warning" if item.severity == "warning" else "notice")
        line_part = f",line={item.line}" if item.line > 0 else ""
        msg = _escape_github_data(f"[{item.code}] {item.message}")
        lines.append(f"::{level} file={escaped_file}{line_part}::{msg}")
    return "\n".join(lines)


def _resolve_output_format(args: argparse.Namespace) -> str:
    """Resolve output format honoring both --json and --format flags."""
    if getattr(args, "json", False):
        return "json"
    return getattr(args, "format", "text")


def _exit_code_for_report(report: AuditReport, strict: bool) -> int:
    """Determine CLI exit code from audit report and strict flag."""
    if strict:
        return 1 if report.has_warnings_or_errors else 0
    return 1 if report.has_errors else 0


def _cmd_check(args: argparse.Namespace) -> int:
    """Execute the 'check' subcommand."""
    schema = None
    if getattr(args, "schema", None):
        schema_path = Path(args.schema)
        if not schema_path.exists():
            print(f"Error: schema file not found: {schema_path}", file=sys.stderr)
            return 2
        try:
            schema = load_env_schema(schema_path)
        except ValueError as exc:
            print(f"Error: invalid schema file {schema_path}: {exc}", file=sys.stderr)
            return 2

    fmt = _resolve_output_format(args)
    report = audit_env(
        env_path=Path(args.env),
        example_path=Path(args.example) if args.example else None,
        gitignore_path=Path(args.gitignore) if args.gitignore else None,
        schema=schema,
        # SARIF and Markdown are commonly posted to shared CI logs or PR comments
        # and must never contain partial secret fragments, even when partial masking is requested.
        mask_mode="redact" if fmt in ("sarif", "markdown") else getattr(args, "mask_mode", "redact"),
    )
    if fmt == "json":
        print(json.dumps(report.to_dict(), indent=2))
    elif fmt == "github":
        annotations = _format_github_annotations(report.findings, str(args.env))
        if annotations:
            print(annotations)
    elif fmt == "sarif":
        print(_format_sarif([(str(args.env), report.findings)]))
    elif fmt == "markdown":
        print(_format_markdown([(str(args.env), report.findings)]))
    else:
        print(_format_findings(report.findings))
    return _exit_code_for_report(report, args.strict)


def _cmd_diff(args: argparse.Namespace) -> int:
    """Execute the 'diff' subcommand."""
    env_path = Path(args.env)
    example_path = Path(args.example)
    if not env_path.exists() or not example_path.exists():
        missing = env_path if not env_path.exists() else example_path
        print(f"Error: file not found: {missing}", file=sys.stderr)
        return 2

    diff = diff_env_files(env_path, example_path)
    fmt = _resolve_output_format(args)
    if fmt == "json":
        print(json.dumps(diff.to_dict(), indent=2))
    elif fmt in ("github", "sarif", "markdown"):
        findings = [
            Finding(
                code="MISSING_REQUIRED_KEY",
                severity="error",
                message=(
                    f"Key '{key}' is defined in {example_path.name} "
                    f"but missing from {env_path.name}."
                ),
                key=key,
            )
            for key in diff.missing_in_env
        ]
        findings.extend(
            Finding(
                code="UNDOCUMENTED_KEY",
                severity="warning",
                message=(
                    f"Key '{key}' exists in {env_path.name} but is not documented "
                    f"in {example_path.name}."
                ),
                key=key,
            )
            for key in diff.extra_in_env
        )
        findings.extend(
            Finding(
                code="EMPTY_VALUE",
                severity="warning",
                message=f"Key '{key}' has an empty value.",
                key=key,
            )
            for key in diff.empty_in_env
        )
        if fmt == "github":
            annotations = _format_github_annotations(findings, str(env_path))
            if annotations:
                print(annotations)
        elif fmt == "markdown":
            print(_format_markdown([(str(env_path), findings)]))
        else:
            print(_format_sarif([(str(env_path), findings)]))
    else:
        print(f"Missing in {env_path.name}: {', '.join(diff.missing_in_env) or 'none'}")
        print(f"Extra in {env_path.name}: {', '.join(diff.extra_in_env) or 'none'}")
        print(f"Empty in {env_path.name}: {', '.join(diff.empty_in_env) or 'none'}")

    if diff.missing_in_env or (args.strict and (diff.extra_in_env or diff.empty_in_env)):
        return 1
    return 0


def _cmd_drift(args: argparse.Namespace) -> int:
    """Execute the 'drift' subcommand comparing two environment files."""
    source_path = Path(args.source)
    target_path = Path(args.target)
    if not source_path.exists() or not target_path.exists():
        missing = source_path if not source_path.exists() else target_path
        print(f"Error: file not found: {missing}", file=sys.stderr)
        return 2

    schema = None
    if getattr(args, "schema", None):
        schema_path = Path(args.schema)
        if not schema_path.exists():
            print(f"Error: schema file not found: {schema_path}", file=sys.stderr)
            return 2
        try:
            schema = load_env_schema(schema_path)
        except ValueError as exc:
            print(f"Error: invalid schema file {schema_path}: {exc}", file=sys.stderr)
            return 2

    drift = diff_environments(source_path, target_path, schema=schema)
    fmt = _resolve_output_format(args)
    if fmt == "json":
        print(json.dumps(drift.to_dict(), indent=2))
    elif fmt == "github":
        annotations = _format_github_annotations(drift.findings, str(target_path))
        if annotations:
            print(annotations)
    elif fmt == "sarif":
        print(_format_sarif([(str(target_path), drift.findings)]))
    elif fmt == "markdown":
        print(_format_markdown([(str(target_path), drift.findings)]))
    else:
        print(_format_findings(drift.findings))
    if args.strict:
        return 1 if drift.has_warnings_or_errors else 0
    return 1 if drift.has_errors else 0


def _cmd_schema_diff(args: argparse.Namespace) -> int:
    """Execute the 'schema-diff' subcommand classifying schema transitions."""
    old_path = Path(args.old)
    new_path = Path(args.new)
    for path in (old_path, new_path):
        if not path.exists():
            print(f"Error: schema file not found: {path}", file=sys.stderr)
            return 2
    try:
        old_schema = load_env_schema(old_path)
        new_schema = load_env_schema(new_path)
    except ValueError as exc:
        print(f"Error: invalid schema file: {exc}", file=sys.stderr)
        return 2

    report = diff_env_schemas(old_schema, new_schema)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    elif not report.changes:
        print("No schema changes detected.")
    else:
        for ch in report.changes:
            print(f"[{ch.classification.upper()}] {ch.code}: {ch.message}")
    if getattr(args, "strict", False) and report.potentially_breaking_count > 0:
        return 1
    return 0 if report.is_compatible else 1


def _cmd_scan_secrets(args: argparse.Namespace) -> int:
    """Execute the 'scan-secrets' subcommand across one or more files."""
    targets = [Path(p) for p in args.files]
    missing = [t for t in targets if not t.exists()]
    if missing:
        print(f"Error: file not found: {missing[0]}", file=sys.stderr)
        return 2

    fmt = _resolve_output_format(args)
    mask_mode = "redact" if fmt in ("sarif", "markdown") else getattr(args, "mask_mode", "redact")
    per_file: list[tuple[Path, list[Finding]]] = [
        (t, scan_for_secrets(t, mask_mode=mask_mode)) for t in targets
    ]
    all_findings = [item for _, flist in per_file for item in flist]
    if fmt == "json":
        if len(targets) == 1:
            payload = {"findings": [f.to_dict() for f in all_findings]}
        else:
            payload = {
                "findings": [{**f.to_dict(), "file": str(t)} for t, flist in per_file for f in flist],
                "files": [str(t) for t in targets],
            }
        print(json.dumps(payload, indent=2))
    elif fmt == "github":
        chunks = [
            ann for t, flist in per_file if (ann := _format_github_annotations(flist, str(t)))
        ]
        if chunks:
            print("\n".join(chunks))
    elif fmt == "sarif":
        print(_format_sarif([(str(t), flist) for t, flist in per_file]))
    elif fmt == "markdown":
        print(_format_markdown([(str(t), flist) for t, flist in per_file]))
    else:
        if len(targets) == 1:
            print(_format_findings(all_findings))
        elif not all_findings:
            print(f"No issues found across {len(targets)} files.")
        else:
            blocks = [
                _format_findings(flist, file_label=str(t)) for t, flist in per_file if flist
            ]
            print("\n".join(blocks))

    has_errors = any(f.severity == "error" for f in all_findings)
    has_warn = any(f.severity in ("error", "warning") for f in all_findings)
    if args.strict:
        return 1 if has_warn else 0
    return 1 if has_errors else 0


def _cmd_generate_example(args: argparse.Namespace) -> int:
    """Execute the 'generate-example' subcommand."""
    env_path = Path(args.env)
    if not env_path.exists():
        print(f"Error: file not found: {env_path}", file=sys.stderr)
        return 2

    content = generate_example(env_path, keep_safe_values=not args.redact_all)
    if args.out is None:
        print(content, end="")
        return 0

    out_path = Path(args.out)
    if out_path.exists() and not args.force:
        print(f"Error: destination already exists (use --force to overwrite): {out_path}", file=sys.stderr)
        return 1
    out_path.write_text(content, encoding="utf-8")
    print(f"Wrote {out_path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="envguard",
        description="Audit .env files, catch leaked secrets, and check .env.example parity.",
    )
    parser.add_argument("--version", action="version", version=f"envguard {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    check_p = subparsers.add_parser("check", help="Run full audit on a .env file.")
    check_p.add_argument("--env", default=".env", help="Path to .env file (default: .env)")
    check_p.add_argument("--example", default=None, help="Optional path to .env.example")
    check_p.add_argument("--schema", default=None, help="Optional YAML/JSON typed validation schema")
    check_p.add_argument("--gitignore", default=None, help="Optional path to .gitignore")
    check_p.add_argument(
        "--mask-mode",
        choices=("redact", "partial"),
        default="redact",
        help="Secret masking mode in diagnostics (default: redact -> [REDACTED])",
    )
    check_p.add_argument("--strict", action="store_true", help="Exit 1 on warnings as well as errors")
    check_p.add_argument("--json", action="store_true", help="Output JSON report")
    check_p.add_argument(
        "--format",
        choices=("text", "json", "github", "sarif", "markdown"),
        default="text",
        help="Output format (default: text)",
    )
    check_p.set_defaults(func=_cmd_check)

    diff_p = subparsers.add_parser("diff", help="Compare keys in .env against .env.example.")
    diff_p.add_argument("--env", default=".env", help="Path to .env file (default: .env)")
    diff_p.add_argument("--example", default=".env.example", help="Path to .env.example (default: .env.example)")
    diff_p.add_argument("--strict", action="store_true", help="Exit 1 on extra or empty keys too")
    diff_p.add_argument("--json", action="store_true", help="Output JSON report")
    diff_p.add_argument(
        "--format",
        choices=("text", "json", "github", "sarif", "markdown"),
        default="text",
        help="Output format (default: text)",
    )
    diff_p.set_defaults(func=_cmd_diff)

    drift_p = subparsers.add_parser(
        "drift",
        help="Compare two environment files (e.g. .env.staging vs .env.production) for drift.",
    )
    drift_p.add_argument("--source", required=True, help="Baseline environment file (e.g. .env.staging)")
    drift_p.add_argument("--target", required=True, help="Target environment file (e.g. .env.production)")
    drift_p.add_argument("--schema", default=None, help="Optional YAML/JSON typed validation schema")
    drift_p.add_argument("--strict", action="store_true", help="Exit 1 on warnings as well as errors")
    drift_p.add_argument("--json", action="store_true", help="Output JSON report")
    drift_p.add_argument(
        "--format",
        choices=("text", "json", "github", "sarif", "markdown"),
        default="text",
        help="Output format (default: text)",
    )
    drift_p.set_defaults(func=_cmd_drift)

    sdiff_p = subparsers.add_parser(
        "schema-diff",
        help="Classify breaking vs compatible changes between two schema versions.",
    )
    sdiff_p.add_argument("--old", required=True, help="Baseline YAML/JSON schema file")
    sdiff_p.add_argument("--new", required=True, help="Candidate YAML/JSON schema file")
    sdiff_p.add_argument(
        "--strict",
        action="store_true",
        help="Exit 1 on potentially breaking changes too",
    )
    sdiff_p.add_argument("--json", action="store_true", help="Output JSON report")
    sdiff_p.set_defaults(func=_cmd_schema_diff)

    scan_p = subparsers.add_parser("scan-secrets", help="Scan one or more files for leaked credentials.")
    scan_p.add_argument("files", nargs="+", help="Path(s) to scan (e.g. .env.example)")
    scan_p.add_argument(
        "--mask-mode",
        choices=("redact", "partial"),
        default="redact",
        help="Secret masking mode in diagnostics (default: redact -> [REDACTED])",
    )
    scan_p.add_argument("--strict", action="store_true", help="Exit 1 on warnings as well as errors")
    scan_p.add_argument("--json", action="store_true", help="Output JSON report")
    scan_p.add_argument(
        "--format",
        choices=("text", "json", "github", "sarif", "markdown"),
        default="text",
        help="Output format (default: text)",
    )
    scan_p.set_defaults(func=_cmd_scan_secrets)

    gen_p = subparsers.add_parser(
        "generate-example",
        help="Generate a redacted .env.example template from a .env file.",
    )
    gen_p.add_argument("--env", default=".env", help="Source .env file (default: .env)")
    gen_p.add_argument("--out", default=None, help="Output file path (prints to stdout if omitted)")
    gen_p.add_argument(
        "--redact-all",
        action="store_true",
        help="Replace all non-empty values with placeholders, not just sensitive keys",
    )
    gen_p.add_argument("--force", action="store_true", help="Overwrite existing --out file")
    gen_p.set_defaults(func=_cmd_generate_example)

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point returning process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
