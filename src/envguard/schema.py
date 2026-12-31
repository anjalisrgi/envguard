"""Public facade for envguard typed schema loading, validation, and compatibility diffing."""

from envguard._schema_compat import diff_env_schemas
from envguard._schema_models import (
    EnvSchema,
    SchemaDiffReport,
    SchemaEvolutionChange,
    VariableSchema,
    _format_decimal,
    _to_exact_decimal,
)
from envguard._schema_parser import load_env_schema
from envguard._schema_validator import validate_against_schema

__all__ = [
    "EnvSchema",
    "SchemaDiffReport",
    "SchemaEvolutionChange",
    "VariableSchema",
    "diff_env_schemas",
    "load_env_schema",
    "validate_against_schema",
]
