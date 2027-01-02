"""Regression tests for parser grammar edge cases and template/diagnostic secret isolation."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from envguard.cli import main
from envguard.parser import parse_env_text
from envguard.rules import generate_example


class TestParserGrammarAndLeaks(unittest.TestCase):
    def test_grammar_edge_cases_and_exact_line_numbers(self) -> None:
        payload = (
            "DB_URL=postgres://app:pass@db/main?a=1&b=2\r\n"
            'HASH_DBL="foo # bar"\r\n'
            "HASH_SGL='baz#qux'\r\n"
            "PORT=8080 # server port\r\n"
            'ESCAPED="he said \\"hi\\""\r\n'
            'MULTILINE="line1\n'
            'line2\\"\n'
            'line3"\r\n'
            "AFTER_MULTI=ready\r\n"
            "WIN_PATH=C:\\temp\\\r\n"
            "export EXPORTED=yes\r\n"
            "EMPTY_RAW=\r\n"
            'EMPTY_DBL=""\r\n'
            "DUP=one\r\n"
            "DUP=two\r\n"
        )
        res = parse_env_text(payload)
        self.assertEqual(res.entries["DB_URL"].value, "postgres://app:pass@db/main?a=1&b=2")
        self.assertEqual(res.entries["DB_URL"].line, 1)
        self.assertEqual(res.entries["HASH_DBL"].value, "foo # bar")
        self.assertEqual(res.entries["HASH_DBL"].line, 2)
        self.assertEqual(res.entries["HASH_SGL"].value, "baz#qux")
        self.assertEqual(res.entries["HASH_SGL"].line, 3)
        self.assertEqual(res.entries["PORT"].value, "8080")
        self.assertEqual(res.entries["ESCAPED"].value, 'he said "hi"')
        self.assertEqual(res.entries["MULTILINE"].line, 6)
        self.assertEqual(res.entries["MULTILINE"].value, 'line1\nline2"\nline3')
        self.assertEqual(res.entries["AFTER_MULTI"].line, 9)
        self.assertEqual(res.entries["AFTER_MULTI"].value, "ready")
        self.assertEqual(res.entries["WIN_PATH"].value, "C:\\temp\\")
        self.assertEqual(res.entries["EXPORTED"].value, "yes")
        self.assertEqual(res.entries["EMPTY_RAW"].value, "")
        self.assertEqual(res.entries["EMPTY_DBL"].value, "")
        self.assertEqual(res.entries["DUP"].value, "two")
        self.assertEqual(
            [(f.code, f.line, f.key) for f in res.findings],
            [("INLINE_COMMENT", 4, "PORT"), ("DUPLICATE_KEY", 15, "DUP")],
        )

    def test_trailing_text_after_quote_warns_without_leaking_value(self) -> None:
        sentinel = "SENTINEL_TRAILING_SECRET_42"
        res = parse_env_text(f'CFG="ok" {sentinel}\nNEXT=fine\n')
        self.assertEqual(res.entries["CFG"].value, "ok")
        self.assertEqual(res.entries["NEXT"].value, "fine")
        self.assertEqual(res.entries["NEXT"].line, 2)
        warnings = [f for f in res.findings if f.code == "TRAILING_CHARACTERS"]
        self.assertEqual(len(warnings), 1)
        self.assertEqual(warnings[0].line, 1)
        self.assertNotIn(sentinel, warnings[0].message)

    def test_unclosed_and_embedded_secrets_never_reach_templates_or_sarif(self) -> None:
        sentinel = "SENTINEL_MULTILINE_9988776655"
        fake_key = "sk-" + "ant-" + "api03-" + sentinel
        with tempfile.TemporaryDirectory() as tmp:
            env_path = Path(tmp) / ".env"
            env_path.write_text(
                f'NOTES="prefix {fake_key} suffix"\n'
                f'UNCLOSED="{fake_key}\n'
                "SAFE_AFTER=ok\n",
                encoding="utf-8",
            )
            template = generate_example(env_path)
            self.assertNotIn(sentinel, template)
            self.assertNotIn(fake_key, template)
            self.assertIn("NOTES=your_notes_here", template)
            self.assertIn("UNCLOSED=your_unclosed_here", template)

            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = main(["check", "--env", str(env_path), "--format", "sarif"])
            self.assertEqual(rc, 1)
            combined = out.getvalue() + err.getvalue()
            self.assertNotIn(sentinel, combined)
            self.assertNotIn(fake_key, combined)
            sarif = json.loads(out.getvalue())
            self.assertEqual(sarif["version"], "2.1.0")

    def test_trailing_characters_redacted_in_generated_template(self) -> None:
        sentinel = "SENTINEL_AFTER_QUOTE_112233"
        with tempfile.TemporaryDirectory() as tmp:
            env_path = Path(tmp) / ".env"
            env_path.write_text(f'APP_CFG="safe" {sentinel}\n', encoding="utf-8")
            template = generate_example(env_path)
            self.assertNotIn(sentinel, template)
            self.assertIn("APP_CFG=your_app_cfg_here", template)

    def test_invalid_secret_like_key_and_malformed_variants_are_redacted(self) -> None:
        sentinel = "SENTINELKEYVALUE9988"
        fake_key_name = "sk-" + "ant-" + "api03-" + sentinel
        res = parse_env_text(f"{fake_key_name}=1\n=emptykey\nexport\tTABBED=2\n")
        codes = [f.code for f in res.findings]
        self.assertEqual(codes, ["INVALID_KEY", "INVALID_KEY", "INVALID_KEY"])
        joined = " ".join(f.message + " " + (f.key or "") for f in res.findings)
        self.assertNotIn(sentinel, joined)
        self.assertNotIn(fake_key_name, joined)


if __name__ == "__main__":
    unittest.main()
