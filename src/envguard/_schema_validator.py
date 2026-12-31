"""Typed constraint evaluation for parsed dotenv entries."""

from __future__ import annotations

from decimal import Decimal, InvalidOperation
import re
from typing import Any
from urllib.parse import urlsplit

from envguard._schema_models import (
    EnvSchema,
    VariableSchema,
    _BOOL_FALSE,
    _BOOL_TRUE,
    _INT_RE,
    _format_decimal,
    _to_exact_decimal,
)
from envguard.parser import Finding, ParseResult


def _coerce_value(raw_val: str, spec: VariableSchema) -> tuple[Any, str | None]:
    val = raw_val.strip()
    if spec.var_type == "string":
        return raw_val, None
    if spec.var_type in ("integer", "port"):
        if not _INT_RE.match(val):
            return None, "expected integer"
        num = int(val)
        if spec.var_type == "port" and not (1 <= num <= 65535):
            return None, "expected TCP/UDP port in range 1..65535"
        return num, None
    if spec.var_type == "number":
        lowered = val.lower()
        if lowered in _BOOL_TRUE or lowered in _BOOL_FALSE:
            return None, "expected numeric value"
        try:
            dec = Decimal(val)
        except InvalidOperation:
            return None, "expected numeric value"
        if not dec.is_finite():
            return None, "expected finite numeric value"
        return dec, None
    if spec.var_type == "boolean":
        lowered = val.lower()
        if lowered in _BOOL_TRUE:
            return True, None
        if lowered in _BOOL_FALSE:
            return False, None
        return None, "expected boolean (true/false/1/0/yes/no)"
    if spec.var_type == "url":
        parts = urlsplit(val)
        if not parts.scheme or not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*$", parts.scheme):
            return None, "expected valid URL with scheme (e.g. https:// or postgres://)"
        scheme = parts.scheme.lower()
        if spec.schemes is not None and scheme not in spec.schemes:
            return None, f"URL scheme '{scheme}' not in allowed schemes {list(spec.schemes)!r}"
        if scheme not in ("file", "sqlite") and not parts.netloc:
            return None, "expected URL with host/authority component"
        if scheme in ("file", "sqlite") and not (parts.netloc or parts.path):
            return None, "expected URL with target path"
        return val, None
    return raw_val, None


def _matches_allowed(typed_val: Any, spec: VariableSchema) -> bool:
    assert spec.allowed is not None
    if spec.var_type == "boolean":
        normalized: list[bool] = []
        for item in spec.allowed:
            if isinstance(item, bool):
                normalized.append(item)
            elif str(item).strip().lower() in _BOOL_TRUE:
                normalized.append(True)
            elif str(item).strip().lower() in _BOOL_FALSE:
                normalized.append(False)
        return typed_val in normalized
    if spec.var_type in ("integer", "port"):
        target = int(typed_val)
        for item in spec.allowed:
            if isinstance(item, bool):
                continue
            if isinstance(item, int):
                if target == item:
                    return True
                continue
            try:
                dec = _to_exact_decimal(item)
                if dec == dec.to_integral_value() and int(dec) == target:
                    return True
            except ValueError:
                continue
        return False
    if spec.var_type == "number":
        target_dec = _to_exact_decimal(typed_val)
        for item in spec.allowed:
            if isinstance(item, bool):
                continue
            try:
                if target_dec == _to_exact_decimal(item):
                    return True
            except ValueError:
                continue
        return False
    return typed_val in spec.allowed or str(typed_val) in [str(x) for x in spec.allowed]


def validate_against_schema(parsed: ParseResult, schema: EnvSchema) -> list[Finding]:
    """Validate parsed dotenv entries against a typed ``EnvSchema``.

    Error messages intentionally never echo raw values so credentials cannot leak.
    """
    findings: list[Finding] = []
    env_label = f" for environment '{schema.environment}'" if schema.environment else ""

    for key, spec in schema.variables.items():
        entry = parsed.entries.get(key)
        if entry is None or not entry.value.strip():
            if spec.required and spec.default is None:
                findings.append(
                    Finding(
                        code="SCHEMA_MISSING_REQUIRED",
                        severity="error",
                        message=f"Required variable '{key}'{env_label} is missing or empty.",
                        line=entry.line if entry is not None else 0,
                        key=key,
                    )
                )
            continue

        typed_val, type_err = _coerce_value(entry.value, spec)
        if type_err is not None:
            findings.append(
                Finding(
                    code="SCHEMA_INVALID_TYPE",
                    severity="error",
                    message=(
                        f"Variable '{key}'{env_label} failed type check "
                        f"({spec.var_type}): {type_err}."
                    ),
                    line=entry.line,
                    key=key,
                )
            )
            continue

        if spec.var_type in ("integer", "number", "port"):
            numeric = (
                Decimal(typed_val) if isinstance(typed_val, int) else _to_exact_decimal(typed_val)
            )
            if spec.minimum is not None:
                min_dec = _to_exact_decimal(spec.minimum, "minimum")
                if numeric < min_dec:
                    findings.append(
                        Finding(
                            code="SCHEMA_OUT_OF_RANGE",
                            severity="error",
                            message=(
                                f"Variable '{key}'{env_label} must be >= {_format_decimal(min_dec)}."
                            ),
                            line=entry.line,
                            key=key,
                        )
                    )
            if spec.maximum is not None:
                max_dec = _to_exact_decimal(spec.maximum, "maximum")
                if numeric > max_dec:
                    findings.append(
                        Finding(
                            code="SCHEMA_OUT_OF_RANGE",
                            severity="error",
                            message=(
                                f"Variable '{key}'{env_label} must be <= {_format_decimal(max_dec)}."
                            ),
                            line=entry.line,
                            key=key,
                        )
                    )

        if spec.min_length is not None and len(entry.value) < spec.min_length:
            findings.append(
                Finding(
                    code="SCHEMA_INVALID_LENGTH",
                    severity="error",
                    message=f"Variable '{key}'{env_label} length must be >= {spec.min_length}.",
                    line=entry.line,
                    key=key,
                )
            )
        if spec.max_length is not None and len(entry.value) > spec.max_length:
            findings.append(
                Finding(
                    code="SCHEMA_INVALID_LENGTH",
                    severity="error",
                    message=f"Variable '{key}'{env_label} length must be <= {spec.max_length}.",
                    line=entry.line,
                    key=key,
                )
            )

        if spec.pattern is not None and re.search(spec.pattern, entry.value) is None:
            findings.append(
                Finding(
                    code="SCHEMA_PATTERN_MISMATCH",
                    severity="error",
                    message=f"Variable '{key}'{env_label} does not match pattern /{spec.pattern}/.",
                    line=entry.line,
                    key=key,
                )
            )

        if spec.allowed is not None and not _matches_allowed(typed_val, spec):
            findings.append(
                Finding(
                    code="SCHEMA_DISALLOWED_VALUE",
                    severity="error",
                    message=f"Variable '{key}'{env_label} must be one of {list(spec.allowed)!r}.",
                    line=entry.line,
                    key=key,
                )
            )

        for dep in spec.requires:
            dep_entry = parsed.entries.get(dep)
            if dep_entry is None or not dep_entry.value.strip():
                findings.append(
                    Finding(
                        code="SCHEMA_MISSING_DEPENDENCY",
                        severity="error",
                        message=(
                            f"Variable '{key}'{env_label} requires '{dep}' "
                            "to be set and non-empty."
                        ),
                        line=entry.line,
                        key=dep,
                    )
                )

    if not schema.allow_extra:
        for entry in parsed.ordered_entries:
            if entry.key not in schema.variables:
                findings.append(
                    Finding(
                        code="SCHEMA_UNEXPECTED_KEY",
                        severity="error",
                        message=f"Variable '{entry.key}'{env_label} is not declared in schema.",
                        line=entry.line,
                        key=entry.key,
                    )
                )

    return findings
