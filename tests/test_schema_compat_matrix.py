"""Tests for modular schema package boundaries and configuration compatibility matrix."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from envguard import (
    _schema_compat,
    _schema_models,
    _schema_parser,
    _schema_validator,
    schema,
)
from envguard.cli import main
from envguard.schema import diff_env_schemas, load_env_schema


class TestSchemaCompatibilityMatrix(unittest.TestCase):
    def test_schema_module_boundaries_and_facade_reexports(self) -> None:
        self.assertIs(schema.EnvSchema, _schema_models.EnvSchema)
        self.assertIs(schema.load_env_schema, _schema_parser.load_env_schema)
        self.assertIs(schema.validate_against_schema, _schema_validator.validate_against_schema)
        self.assertIs(schema.diff_env_schemas, _schema_compat.diff_env_schemas)

    def test_required_removed_is_breaking_even_when_allow_extra_true(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            v1 = root / "v1.yaml"
            v2 = root / "v2.yaml"
            v1.write_text(
                "allow_extra: true\nvariables:\n  API_URL:\n    required: true\n    type: url\n",
                encoding="utf-8",
            )
            v2.write_text("allow_extra: true\nvariables:\n", encoding="utf-8")
            report = diff_env_schemas(load_env_schema(v1), load_env_schema(v2))
            self.assertFalse(report.is_compatible)
            self.assertEqual(
                [(c.code, c.classification, c.key) for c in report.changes],
                [("SCHEMA_VAR_REMOVED", "breaking", "API_URL")],
            )

    def test_required_added_with_and_without_default(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            v1 = root / "v1.yaml"
            v2_no_def = root / "v2_no_def.yaml"
            v2_with_def = root / "v2_with_def.yaml"
            v1.write_text("variables:\n  PORT:\n    type: port\n", encoding="utf-8")
            v2_no_def.write_text(
                "variables:\n  PORT:\n    type: port\n  REGION:\n    required: true\n    type: string\n",
                encoding="utf-8",
            )
            v2_with_def.write_text(
                "variables:\n  PORT:\n    type: port\n  REGION:\n    required: true\n    type: string\n    default: ap-south-1\n",
                encoding="utf-8",
            )
            r_break = diff_env_schemas(load_env_schema(v1), load_env_schema(v2_no_def))
            self.assertFalse(r_break.is_compatible)
            self.assertIn("without a default", r_break.changes[0].message)

            r_ok = diff_env_schemas(load_env_schema(v1), load_env_schema(v2_with_def))
            self.assertTrue(r_ok.is_compatible)
            self.assertEqual(r_ok.changes[0].code, "SCHEMA_VAR_ADDED_WITH_DEFAULT")

    def test_allowed_value_removed_is_potentially_breaking_and_strict_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            v1 = root / "v1.yaml"
            v2 = root / "v2.yaml"
            v1.write_text(
                "variables:\n  LOG_LEVEL:\n    type: string\n    allowed: [debug, info, error]\n",
                encoding="utf-8",
            )
            v2.write_text(
                "variables:\n  LOG_LEVEL:\n    type: string\n    allowed: [info, error]\n",
                encoding="utf-8",
            )
            report = diff_env_schemas(load_env_schema(v1), load_env_schema(v2))
            self.assertTrue(report.is_compatible)
            self.assertEqual(report.potentially_breaking_count, 1)
            self.assertEqual(report.changes[0].classification, "potentially_breaking")

            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc_default = main(["schema-diff", "--old", str(v1), "--new", str(v2), "--json"])
            self.assertEqual(rc_default, 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(payload["potentially_breaking"], 1)

            with contextlib.redirect_stdout(io.StringIO()):
                rc_strict = main(["schema-diff", "--old", str(v1), "--new", str(v2), "--strict"])
            self.assertEqual(rc_strict, 1)

    def test_rename_without_alias_is_breaking_and_with_alias_is_compatible(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            v1 = root / "v1.yaml"
            v2_no_alias = root / "v2_no_alias.yaml"
            v2_aliased = root / "v2_aliased.yaml"
            v1.write_text(
                "variables:\n  DB_HOST:\n    required: true\n    type: string\n",
                encoding="utf-8",
            )
            v2_no_alias.write_text(
                "variables:\n  DATABASE_HOST:\n    required: true\n    type: string\n",
                encoding="utf-8",
            )
            v2_aliased.write_text(
                "variables:\n  DATABASE_HOST:\n    required: true\n    type: string\n    aliases: [DB_HOST]\n",
                encoding="utf-8",
            )
            r_break = diff_env_schemas(load_env_schema(v1), load_env_schema(v2_no_alias))
            self.assertFalse(r_break.is_compatible)
            self.assertEqual(r_break.changes[0].code, "SCHEMA_VAR_RENAMED_WITHOUT_ALIAS")

            r_ok = diff_env_schemas(load_env_schema(v1), load_env_schema(v2_aliased))
            self.assertTrue(r_ok.is_compatible)
            self.assertEqual(r_ok.changes[0].code, "SCHEMA_VAR_ALIASED")


if __name__ == "__main__":
    unittest.main()
