"""envguard: Zero-dependency dotenv auditor and secret scanner."""

from envguard.parser import EnvEntry, Finding, ParseResult, parse_env_file, parse_env_text
from envguard.rules import (
    AuditReport,
    DiffResult,
    EnvironmentDriftReport,
    audit_env,
    diff_env_files,
    diff_environments,
    generate_example,
    is_env_gitignored,
    mask_secret,
    scan_for_secrets,
)
from envguard.schema import (
    EnvSchema,
    SchemaDiffReport,
    SchemaEvolutionChange,
    VariableSchema,
    diff_env_schemas,
    load_env_schema,
    validate_against_schema,
)

__all__ = [
    "AuditReport",
    "DiffResult",
    "EnvEntry",
    "EnvSchema",
    "EnvironmentDriftReport",
    "Finding",
    "ParseResult",
    "SchemaDiffReport",
    "SchemaEvolutionChange",
    "VariableSchema",
    "audit_env",
    "diff_env_files",
    "diff_env_schemas",
    "diff_environments",
    "generate_example",
    "is_env_gitignored",
    "load_env_schema",
    "mask_secret",
    "parse_env_file",
    "parse_env_text",
    "scan_for_secrets",
    "validate_against_schema",
]

__version__ = "0.4.0"
