"""Configuration schema compatibility and evolution diffing."""

from __future__ import annotations

from envguard._schema_models import (
    EnvSchema,
    SchemaDiffReport,
    SchemaEvolutionChange,
    VariableSchema,
    _to_exact_decimal,
)


def _var_signature(spec: VariableSchema) -> tuple[object, ...]:
    return (
        spec.var_type,
        spec.required,
        spec.minimum,
        spec.maximum,
        spec.min_length,
        spec.max_length,
        spec.pattern,
        spec.allowed,
        spec.schemes,
    )


def _looks_like_rename(old_name: str, old_var: VariableSchema, new_name: str, new_var: VariableSchema) -> bool:
    if old_var.var_type != new_var.var_type:
        return False
    old_parts = {p for p in old_name.upper().split("_") if p}
    new_parts = {p for p in new_name.upper().split("_") if p}
    shared_token = bool(old_parts & new_parts)
    same_shape = _var_signature(old_var) == _var_signature(new_var)
    return shared_token and (same_shape or (old_var.required and new_var.required))


def diff_env_schemas(old_schema: EnvSchema, new_schema: EnvSchema) -> SchemaDiffReport:
    """Classify configuration schema changes across versions."""
    changes: list[SchemaEvolutionChange] = []

    if old_schema.allow_extra and not new_schema.allow_extra:
        changes.append(
            SchemaEvolutionChange(
                code="SCHEMA_EXTRA_DISALLOWED",
                classification="breaking",
                key=None,
                message="Schema switched 'allow_extra' from true to false.",
            )
        )
    elif not old_schema.allow_extra and new_schema.allow_extra:
        changes.append(
            SchemaEvolutionChange(
                code="SCHEMA_EXTRA_ALLOWED",
                classification="compatible",
                key=None,
                message="Schema relaxed 'allow_extra' from false to true.",
            )
        )

    alias_targets: dict[str, str] = {}
    for new_key, new_var in new_schema.variables.items():
        for alias in new_var.aliases:
            alias_targets[alias] = new_key

    removed_keys = sorted(set(old_schema.variables) - set(new_schema.variables))
    added_keys = sorted(set(new_schema.variables) - set(old_schema.variables))
    matched_renames: dict[str, str] = {}

    for old_key in removed_keys:
        if old_key in alias_targets:
            continue
        old_var = old_schema.variables[old_key]
        for new_key in added_keys:
            if new_key in matched_renames.values():
                continue
            if _looks_like_rename(old_key, old_var, new_key, new_schema.variables[new_key]):
                matched_renames[old_key] = new_key
                break

    for key in sorted(old_schema.variables):
        old_var = old_schema.variables[key]
        if key not in new_schema.variables:
            if key in alias_targets:
                changes.append(
                    SchemaEvolutionChange(
                        code="SCHEMA_VAR_ALIASED",
                        classification="compatible",
                        key=key,
                        message=(
                            f"Variable '{key}' migrated to '{alias_targets[key]}' "
                            "with a migration alias."
                        ),
                    )
                )
            elif key in matched_renames:
                new_key = matched_renames[key]
                changes.append(
                    SchemaEvolutionChange(
                        code="SCHEMA_VAR_RENAMED_WITHOUT_ALIAS",
                        classification="breaking",
                        key=key,
                        message=(
                            f"Variable '{key}' appears renamed to '{new_key}' "
                            "without a migration alias."
                        ),
                    )
                )
            else:
                is_breaking = old_var.required or not new_schema.allow_extra
                changes.append(
                    SchemaEvolutionChange(
                        code="SCHEMA_VAR_REMOVED",
                        classification="breaking" if is_breaking else "compatible",
                        key=key,
                        message=(
                            f"Required variable '{key}' removed from schema."
                            if old_var.required
                            else f"Variable '{key}' removed from schema."
                        ),
                    )
                )
            continue

        new_var = new_schema.variables[key]
        if not old_var.required and new_var.required and new_var.default is None:
            changes.append(
                SchemaEvolutionChange(
                    code="SCHEMA_VAR_BECAME_REQUIRED",
                    classification="breaking",
                    key=key,
                    message=f"Optional variable '{key}' became required without a default.",
                )
            )
        if old_var.var_type != new_var.var_type and not (
            old_var.var_type == "integer" and new_var.var_type == "number"
        ):
            changes.append(
                SchemaEvolutionChange(
                    code="SCHEMA_VAR_TYPE_CHANGED",
                    classification="breaking",
                    key=key,
                    message=(
                        f"Variable '{key}' type changed from "
                        f"'{old_var.var_type}' to '{new_var.var_type}'."
                    ),
                )
            )
        if new_var.minimum is not None and (
            old_var.minimum is None
            or _to_exact_decimal(new_var.minimum) > _to_exact_decimal(old_var.minimum)
        ):
            changes.append(
                SchemaEvolutionChange(
                    code="SCHEMA_BOUND_TIGHTENED",
                    classification="breaking",
                    key=key,
                    message=f"Minimum bound tightened for '{key}'.",
                )
            )
        if new_var.maximum is not None and (
            old_var.maximum is None
            or _to_exact_decimal(new_var.maximum) < _to_exact_decimal(old_var.maximum)
        ):
            changes.append(
                SchemaEvolutionChange(
                    code="SCHEMA_BOUND_TIGHTENED",
                    classification="breaking",
                    key=key,
                    message=f"Maximum bound tightened for '{key}'.",
                )
            )
        if new_var.min_length is not None and (
            old_var.min_length is None or new_var.min_length > old_var.min_length
        ):
            changes.append(
                SchemaEvolutionChange(
                    code="SCHEMA_LENGTH_TIGHTENED",
                    classification="breaking",
                    key=key,
                    message=f"Minimum length tightened for '{key}'.",
                )
            )
        if new_var.max_length is not None and (
            old_var.max_length is None or new_var.max_length < old_var.max_length
        ):
            changes.append(
                SchemaEvolutionChange(
                    code="SCHEMA_LENGTH_TIGHTENED",
                    classification="breaking",
                    key=key,
                    message=f"Maximum length tightened for '{key}'.",
                )
            )
        if new_var.pattern is not None and old_var.pattern != new_var.pattern:
            changes.append(
                SchemaEvolutionChange(
                    code="SCHEMA_PATTERN_CHANGED",
                    classification="breaking",
                    key=key,
                    message=f"Regex pattern added or changed for '{key}'.",
                )
            )
        if new_var.allowed is not None:
            if old_var.allowed is None:
                changes.append(
                    SchemaEvolutionChange(
                        code="SCHEMA_ALLOWED_RESTRICTED",
                        classification="potentially_breaking",
                        key=key,
                        message=f"Restricted '{key}' to explicit allowed values.",
                    )
                )
            else:
                removed_vals = [v for v in old_var.allowed if v not in new_var.allowed]
                if removed_vals:
                    changes.append(
                        SchemaEvolutionChange(
                            code="SCHEMA_ALLOWED_REMOVED",
                            classification="potentially_breaking",
                            key=key,
                            message=f"Removed previously allowed value(s) for '{key}'.",
                        )
                    )
        added_deps = sorted(set(new_var.requires) - set(old_var.requires))
        if added_deps:
            changes.append(
                SchemaEvolutionChange(
                    code="SCHEMA_DEPENDENCY_ADDED",
                    classification="breaking",
                    key=key,
                    message=f"Variable '{key}' added new required dependency {added_deps!r}.",
                )
            )

    for key in added_keys:
        if key in alias_targets.values() or key in matched_renames.values():
            continue
        new_var = new_schema.variables[key]
        if new_var.required and new_var.default is None:
            changes.append(
                SchemaEvolutionChange(
                    code="SCHEMA_VAR_ADDED",
                    classification="breaking",
                    key=key,
                    message=(
                        f"Added new required variable '{key}' without a default "
                        "(breaking for existing deployments)."
                    ),
                )
            )
        elif new_var.required and new_var.default is not None:
            changes.append(
                SchemaEvolutionChange(
                    code="SCHEMA_VAR_ADDED_WITH_DEFAULT",
                    classification="compatible",
                    key=key,
                    message=f"Added new required variable '{key}' with default value.",
                )
            )
        else:
            changes.append(
                SchemaEvolutionChange(
                    code="SCHEMA_VAR_ADDED",
                    classification="compatible",
                    key=key,
                    message=f"Added new optional variable '{key}'.",
                )
            )

    return SchemaDiffReport(
        old_version=old_schema.schema_version,
        new_version=new_schema.schema_version,
        changes=tuple(changes),
    )
