"""Smoke tests verifying the synthetic fixtures and commands under examples/."""

from __future__ import annotations

import contextlib
import io
from pathlib import Path
import unittest

from envguard.cli import main

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"


def _run_cli(argv: list[str]) -> tuple[int, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = main(argv)
    return code, buf.getvalue()


class TestExamples(unittest.TestCase):
    def test_documented_commands_match_expected_exit_codes(self) -> None:
        code, out = _run_cli(
            [
                "check",
                "--env",
                str(EXAMPLES_DIR / ".env.staging.sample"),
                "--example",
                str(EXAMPLES_DIR / ".env.example"),
                "--schema",
                str(EXAMPLES_DIR / ".env.schema.v1.yaml"),
            ]
        )
        self.assertEqual(code, 0)
        self.assertIn("No issues found.", out)

        code, out = _run_cli(
            [
                "drift",
                "--source",
                str(EXAMPLES_DIR / ".env.staging.sample"),
                "--target",
                str(EXAMPLES_DIR / ".env.production.sample"),
                "--schema",
                str(EXAMPLES_DIR / ".env.schema.v1.yaml"),
            ]
        )
        self.assertEqual(code, 1)
        self.assertIn("DRIFT_MISSING_KEY", out)
        self.assertIn("DRIFT_EXTRA_KEY", out)

        code, out = _run_cli(
            [
                "schema-diff",
                "--old",
                str(EXAMPLES_DIR / ".env.schema.v1.yaml"),
                "--new",
                str(EXAMPLES_DIR / ".env.schema.v2.yaml"),
                "--strict",
            ]
        )
        self.assertEqual(code, 1)
        self.assertIn("BREAKING", out)
        self.assertIn("POTENTIALLY_BREAKING", out)

        code, out = _run_cli(
            [
                "generate-example",
                "--env",
                str(EXAMPLES_DIR / ".env.staging.sample"),
            ]
        )
        self.assertEqual(code, 0)
        self.assertIn("API_KEY=your_api_key_here", out)
        self.assertNotIn("changeme", out)


if __name__ == "__main__":
    unittest.main()
