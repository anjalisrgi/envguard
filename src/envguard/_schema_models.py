"""Data models and exact numeric helpers for envguard typed configuration schemas."""

from __future__ import annotations

from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
import math
import re
from typing import Any

_SUPPORTED_TYPES = frozenset({"string", "integer", "number", "boolean", "url", "port"})
_INT_RE = re.compile(r"^[+-]?\d+$")
_BOOL_TRUE = frozenset({"true", "1", "yes", "on"})
_BOOL_FALSE = frozenset({"false", "0", "no", "off"})


@dataclass(frozen=True)
class VariableSchema:
    """Validation specification for a single environment variable."""

    name: str
    required: bool = False
    var_type: str = "string"
    minimum: Decimal | float | int | None = None
    maximum: Decimal | float | int | None = None
    min_length: int | None = None
    max_length: int | None = None
    pattern: str | None = None
    allowed: tuple[Any, ...] | None = None
    schemes: tuple[str, ...] | None = None
    requires: tuple[str, ...] = ()
    default: str | int | float | bool | None = None
    aliases: tuple[str, ...] = ()


@dataclass(frozen=True)
class EnvSchema:
    """Typed schema specification for a target deployment environment."""

    environment: str | None = None
    schema_version: str | None = None
    allow_extra: bool = True
    variables: dict[str, VariableSchema] = field(default_factory=dict)


@dataclass(frozen=True)
class SchemaEvolutionChange:
    """Classified configuration schema transition between two schema versions."""

    code: str
    classification: str  # "breaking" | "potentially_breaking" | "compatible"
    key: str | None
    message: str

    def to_dict(self) -> dict[str, object]:
        return {
            "code": self.code,
            "classification": self.classification,
            "key": self.key,
            "message": self.message,
        }


@dataclass(frozen=True)
class SchemaDiffReport:
    """Result of comparing two versioned ``EnvSchema`` definitions."""

    old_version: str | None
    new_version: str | None
    changes: tuple[SchemaEvolutionChange, ...] = ()

    @property
    def breaking_count(self) -> int:
        return sum(1 for c in self.changes if c.classification == "breaking")

    @property
    def potentially_breaking_count(self) -> int:
        return sum(1 for c in self.changes if c.classification == "potentially_breaking")

    @property
    def is_compatible(self) -> bool:
        return self.breaking_count == 0

    def to_dict(self) -> dict[str, object]:
        return {
            "old_version": self.old_version,
            "new_version": self.new_version,
            "compatible": self.is_compatible,
            "breaking": self.breaking_count,
            "potentially_breaking": self.potentially_breaking_count,
            "changes": [c.to_dict() for c in self.changes],
        }


def _to_exact_decimal(value: Any, label: str = "value") -> Decimal:
    """Convert non-boolean numeric value to a finite ``Decimal`` without float rounding."""
    if isinstance(value, bool):
        raise ValueError(f"{label} must be a numeric value, got boolean.")
    if isinstance(value, Decimal):
        if not value.is_finite():
            raise ValueError(f"{label} must be a finite number.")
        return value
    if isinstance(value, int):
        return Decimal(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"{label} must be a finite number.")
        return Decimal(str(value))
    if isinstance(value, str):
        try:
            dec = Decimal(value.strip())
        except InvalidOperation as exc:
            raise ValueError(f"{label} must be a valid number, got {value!r}.") from exc
        if not dec.is_finite():
            raise ValueError(f"{label} must be a finite number.")
        return dec
    raise ValueError(f"{label} must be a numeric value, got {type(value).__name__}.")


def _format_decimal(value: Decimal | float | int) -> str:
    dec = _to_exact_decimal(value, "bound")
    if dec == dec.to_integral_value():
        return str(int(dec))
    return format(dec.normalize(), "f")
