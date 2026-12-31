"""Strict JSON and indentation-based YAML schema parsing for envguard."""

from __future__ import annotations

import json
import math
from pathlib import Path
import re
from typing import Any

from envguard._schema_models import (
    EnvSchema,
    VariableSchema,
    _INT_RE,
    _SUPPORTED_TYPES,
    _format_decimal,
    _to_exact_decimal,
)

_BLOCK_SCALAR_HEADERS = frozenset({"|", "|-", "|+", ">", ">-", ">+"})


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single and (idx == 0 or line[idx - 1] != "\\"):
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def _reject_unsupported_yaml_value(raw: str, lineno: int) -> None:
    text = raw.strip()
    if not text:
        return
    if text[0] in ("'", '"'):
        if len(text) < 2 or text[-1] != text[0]:
            raise ValueError(f"Line {lineno}: unclosed quoted scalar in schema YAML.")
        return
    if text.startswith(("&", "*", "!")):
        raise ValueError(
            f"Line {lineno}: unsupported YAML anchor, alias, or tag syntax near {text!r}."
        )
    if text in _BLOCK_SCALAR_HEADERS or (
        len(text) > 1
        and text[0] in ("|", ">")
        and text[1] in (" ", "-", "+", "1", "2", "3", "4", "5", "6", "7", "8", "9")
    ):
        raise ValueError(f"Line {lineno}: unsupported YAML multiline block scalar near {text!r}.")
    if text.startswith("{"):
        raise ValueError(f"Line {lineno}: unsupported inline YAML flow mapping near {text!r}.")
    if text.startswith("[") and not text.endswith("]"):
        raise ValueError(f"Line {lineno}: unclosed inline list in schema YAML.")


def _split_inline_list(text: str, lineno: int = 0) -> list[str]:
    items: list[str] = []
    cur: list[str] = []
    in_single = False
    in_double = False
    for idx, ch in enumerate(text):
        if ch == "'" and not in_double:
            in_single = not in_single
            cur.append(ch)
        elif ch == '"' and not in_single and (idx == 0 or text[idx - 1] != "\\"):
            in_double = not in_double
            cur.append(ch)
        elif ch == "," and not in_single and not in_double:
            items.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if in_single or in_double:
        raise ValueError(f"Line {lineno}: unclosed quote inside inline list.")
    if cur:
        items.append("".join(cur).strip())
    return items


def _parse_scalar(raw: str, lineno: int = 0) -> Any:
    text = raw.strip()
    if not text:
        return ""
    if text[0] in ('"', "'"):
        if len(text) >= 2 and text[-1] == text[0]:
            return text[1:-1]
        raise ValueError(f"Line {lineno}: unclosed quoted scalar in schema YAML.")
    _reject_unsupported_yaml_value(text, lineno)
    lowered = text.lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    if lowered in ("null", "~"):
        return None
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        if not inner:
            return []
        return [
            _parse_scalar(part, lineno=lineno) for part in _split_inline_list(inner, lineno=lineno)
        ]
    if _INT_RE.match(text):
        return int(text)
    try:
        num = float(text)
        if math.isfinite(num):
            return num
    except ValueError:
        pass
    return text


def _split_yaml_key_val(content: str, lineno: int = 0) -> tuple[str, str]:
    in_single = False
    in_double = False
    for idx, ch in enumerate(content):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single and (idx == 0 or content[idx - 1] != "\\"):
            in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            if idx + 1 == len(content) or content[idx + 1].isspace():
                raw_key = content[:idx].strip()
                if raw_key and raw_key[0] in ("&", "*", "!", "{", "["):
                    raise ValueError(
                        f"Line {lineno}: unsupported YAML syntax in mapping key {raw_key!r}."
                    )
                if raw_key.startswith(('"', "'")):
                    if len(raw_key) < 2 or raw_key[-1] != raw_key[0]:
                        raise ValueError(f"Line {lineno}: unclosed quote in mapping key.")
                    raw_key = raw_key[1:-1]
                return raw_key, content[idx + 1 :].strip()
    raise ValueError(f"Line {lineno}: expected 'key: value' mapping entry, got: {content!r}")


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    mapping: dict[str, Any] = {}
    for key, value in pairs:
        if key in mapping:
            raise ValueError(f"Duplicate key '{key}' in JSON schema.")
        mapping[key] = value
    return mapping


def _parse_minimal_yaml(text: str) -> Any:
    """Parse indentation-based YAML subset strictly."""
    raw_lines: list[tuple[int, int, str]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped_comment = _strip_yaml_comment(line.rstrip("\r"))
        if not stripped_comment.strip():
            continue
        indent = len(stripped_comment) - len(stripped_comment.lstrip(" "))
        if "\t" in stripped_comment[:indent]:
            raise ValueError(f"Line {lineno}: tabs are not supported for indentation in schema YAML.")
        content = stripped_comment.strip()
        if content in ("---", "...") or content.startswith("--- "):
            raise ValueError(f"Line {lineno}: unsupported multi-document YAML marker {content!r}.")
        raw_lines.append((lineno, indent, content))

    if not raw_lines:
        return {}

    def _parse_block(idx: int, min_indent: int) -> tuple[Any, int]:
        _first_lineno, indent, first = raw_lines[idx]
        if first.startswith("- ") or first == "-":
            items: list[Any] = []
            while idx < len(raw_lines):
                cur_lineno, cur_indent, cur = raw_lines[idx]
                if cur_indent < min_indent or (
                    cur_indent == min_indent and not (cur.startswith("- ") or cur == "-")
                ):
                    break
                if cur_indent != indent:
                    raise ValueError(f"Line {cur_lineno}: unexpected list indentation near {cur!r}.")
                rest = cur[1:].strip() if len(cur) > 1 else ""
                idx += 1
                if rest:
                    items.append(_parse_scalar(rest, lineno=cur_lineno))
                elif idx < len(raw_lines) and raw_lines[idx][1] > indent:
                    nested, idx = _parse_block(idx, raw_lines[idx][1])
                    items.append(nested)
                else:
                    items.append(None)
            return items, idx

        mapping: dict[str, Any] = {}
        while idx < len(raw_lines):
            cur_lineno, cur_indent, cur = raw_lines[idx]
            if cur_indent < indent:
                break
            if cur_indent > indent:
                raise ValueError(f"Line {cur_lineno}: unexpected indentation near {cur!r}.")
            if cur.startswith("- ") or cur == "-":
                break
            key, rest = _split_yaml_key_val(cur, lineno=cur_lineno)
            if key in mapping:
                raise ValueError(f"Line {cur_lineno}: duplicate key '{key}' in schema YAML.")
            idx += 1
            if rest:
                _reject_unsupported_yaml_value(rest, cur_lineno)
                mapping[key] = _parse_scalar(rest, lineno=cur_lineno)
            elif idx < len(raw_lines) and raw_lines[idx][1] > indent:
                child, idx = _parse_block(idx, raw_lines[idx][1])
                mapping[key] = child
            else:
                mapping[key] = {}
        return mapping, idx

    parsed, next_idx = _parse_block(0, raw_lines[0][1])
    if next_idx != len(raw_lines):
        bad_lineno, _, bad_content = raw_lines[next_idx]
        raise ValueError(f"Line {bad_lineno}: unexpected trailing schema content near {bad_content!r}.")
    return parsed


def load_env_schema(path: Path) -> EnvSchema:
    """Load and strictly validate a JSON or YAML typed configuration schema file."""
    text = path.read_text(encoding="utf-8-sig")
    if path.suffix.lower() == ".json":
        raw = json.loads(text, object_pairs_hook=_reject_duplicate_json_keys)
    else:
        stripped = text.lstrip()
        if stripped.startswith("{"):
            raw = json.loads(text, object_pairs_hook=_reject_duplicate_json_keys)
        else:
            raw = _parse_minimal_yaml(text)

    if not isinstance(raw, dict):
        raise ValueError(f"Schema root must be an object/mapping in {path}.")

    environment = raw.get("environment")
    if environment is not None and not isinstance(environment, str):
        raise ValueError("'environment' must be a string when specified.")

    raw_version = raw.get("schema_version", raw.get("version"))
    if raw_version is not None and (
        isinstance(raw_version, bool) or not isinstance(raw_version, str | int | float)
    ):
        raise ValueError("'schema_version' must be a string or number when specified.")
    schema_version = str(raw_version) if raw_version is not None else None

    allow_extra = raw.get("allow_extra", True)
    if not isinstance(allow_extra, bool):
        raise ValueError("'allow_extra' must be a boolean.")

    raw_vars = raw.get("variables")
    if raw_vars is None:
        raw_vars = {}
    if not isinstance(raw_vars, dict):
        raise ValueError("'variables' must be a mapping of variable names to rule objects.")

    variables: dict[str, VariableSchema] = {}
    for var_name, spec in raw_vars.items():
        if not isinstance(spec, dict):
            raise ValueError(f"Rule spec for '{var_name}' must be an object/mapping.")

        raw_req = spec.get("required", False)
        if not isinstance(raw_req, bool):
            raise ValueError(f"'required' for '{var_name}' must be a boolean.")

        var_type = str(spec.get("type", "string")).lower()
        if var_type not in _SUPPORTED_TYPES:
            raise ValueError(
                f"Unsupported type {var_type!r} for '{var_name}'. "
                f"Supported: {', '.join(sorted(_SUPPORTED_TYPES))}."
            )

        pattern = spec.get("pattern")
        if pattern is not None:
            if not isinstance(pattern, str):
                raise ValueError(f"'pattern' for '{var_name}' must be a regex string.")
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(f"Invalid regex pattern for '{var_name}': {exc}") from exc

        minimum = (
            _to_exact_decimal(spec["minimum"], f"'minimum' for '{var_name}'")
            if spec.get("minimum") is not None
            else None
        )
        maximum = (
            _to_exact_decimal(spec["maximum"], f"'maximum' for '{var_name}'")
            if spec.get("maximum") is not None
            else None
        )
        if minimum is not None and maximum is not None and minimum > maximum:
            raise ValueError(
                f"Invalid bounds for '{var_name}': minimum ({_format_decimal(minimum)}) "
                f"> maximum ({_format_decimal(maximum)})."
            )

        min_length_raw = spec.get("min_length")
        max_length_raw = spec.get("max_length")
        for label, raw_len in (("min_length", min_length_raw), ("max_length", max_length_raw)):
            if raw_len is not None:
                if isinstance(raw_len, bool) or not isinstance(raw_len, int):
                    raise ValueError(f"'{label}' for '{var_name}' must be a non-negative integer.")
                if raw_len < 0:
                    raise ValueError(f"'{label}' for '{var_name}' cannot be negative.")
        if (
            min_length_raw is not None
            and max_length_raw is not None
            and min_length_raw > max_length_raw
        ):
            raise ValueError(
                f"Invalid length bounds for '{var_name}': min_length ({min_length_raw}) "
                f"> max_length ({max_length_raw})."
            )

        allowed_raw = spec.get("allowed")
        if allowed_raw is not None and not isinstance(allowed_raw, list):
            raise ValueError(f"'allowed' for '{var_name}' must be a list.")
        allowed = tuple(allowed_raw) if allowed_raw is not None else None

        schemes_raw = spec.get("schemes")
        if schemes_raw is not None and not isinstance(schemes_raw, list):
            raise ValueError(f"'schemes' for '{var_name}' must be a list.")
        schemes = tuple(str(s).lower() for s in schemes_raw) if schemes_raw is not None else None

        requires_raw = spec.get("requires", spec.get("depends_on"))
        if requires_raw is not None and (
            not isinstance(requires_raw, list)
            or not all(isinstance(item, str) and item.strip() for item in requires_raw)
        ):
            raise ValueError(f"'requires' for '{var_name}' must be a list of variable names.")
        requires = tuple(item.strip() for item in requires_raw) if requires_raw is not None else ()

        default_val = spec.get("default")
        if default_val is not None and not isinstance(default_val, str | int | float | bool):
            raise ValueError(f"'default' for '{var_name}' must be a scalar value.")

        aliases_raw = spec.get("aliases")
        if aliases_raw is not None and (
            not isinstance(aliases_raw, list)
            or not all(isinstance(item, str) and item.strip() for item in aliases_raw)
        ):
            raise ValueError(f"'aliases' for '{var_name}' must be a list of variable names.")
        aliases = tuple(item.strip() for item in aliases_raw) if aliases_raw is not None else ()

        variables[str(var_name)] = VariableSchema(
            name=str(var_name),
            required=raw_req,
            var_type=var_type,
            minimum=minimum,
            maximum=maximum,
            min_length=min_length_raw,
            max_length=max_length_raw,
            pattern=pattern,
            allowed=allowed,
            schemes=schemes,
            requires=requires,
            default=default_val,
            aliases=aliases,
        )

    return EnvSchema(
        environment=environment,
        schema_version=schema_version,
        allow_extra=allow_extra,
        variables=variables,
    )
