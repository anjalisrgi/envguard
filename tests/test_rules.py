"""Unit tests for envguard.rules."""

import sys
from pathlib import Path
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from envguard.parser import EnvEntry
from envguard.rules import (
    audit_env,
    diff_env_files,
    diff_environments,
    generate_example,
    is_env_gitignored,
    is_placeholder,
    mask_secret,
    scan_entry_for_secret,
    scan_for_secrets,
)
from envguard.schema import load_env_schema


def _synth(*parts: str) -> str:
    """Assemble synthetic test tokens without literal secret strings in source."""
    return "".join(parts)


class TestRules(unittest.TestCase):
    def test_default_mask_never_exposes_fragments(self) -> None:
        secret = "ExampleValue12345"
        result = mask_secret(secret)
        self.assertEqual(result, "[REDACTED]")
        self.assertNotIn(secret[:6], result)
        self.assertNotIn(secret[-4:], result)
        self.assertEqual(mask_secret(""), "")
        self.assertEqual(mask_secret("1234567890abcdef", mode="partial"), "1234...ef")
        self.assertEqual(mask_secret("short", mode="partial"), "*****")
        with self.assertRaises(ValueError):
            mask_secret(secret, mode="invalid")

    def test_placeholder_values_are_ignored(self) -> None:
        self.assertTrue(is_placeholder("your_api_key_here"))
        self.assertTrue(is_placeholder("sk-ant-example_placeholder_1234567890"))
        self.assertTrue(is_placeholder("xxxxxxxx"))
        self.assertFalse(is_placeholder("realValueWithEntropy123"))

    def test_detects_synthetic_credentials_and_masks_output(self) -> None:
        anthropic_token = _synth("sk-", "ant-", "api03-", "AbCdEfGhIjKlMnOpQrStUvWxYz1234")
        github_token = _synth("gh", "p_", "1234567890abcdefGHIJ123456")
        aws_token = _synth("AK", "IA", "9999888877776666")

        f1 = scan_entry_for_secret(EnvEntry("ANTHROPIC_API_KEY", anthropic_token, 1))
        f2 = scan_entry_for_secret(EnvEntry("GH_TOKEN", github_token, 2))
        f3 = scan_entry_for_secret(EnvEntry("AWS_ACCESS_KEY_ID", aws_token, 3))

        self.assertIsNotNone(f1)
        self.assertEqual(f1.code, "SECRET_ANTHROPIC_KEY")
        self.assertNotIn(anthropic_token, f1.message)

        self.assertIsNotNone(f2)
        self.assertEqual(f2.code, "SECRET_GITHUB_TOKEN")

        self.assertIsNotNone(f3)
        self.assertEqual(f3.code, "SECRET_AWS_ACCESS_KEY")

    def test_detects_huggingface_npm_and_azure_tokens(self) -> None:
        hf_token = _synth("hf_", "AbCdEfGhIjKlMnOpQrStUvWxYz12345678")
        npm_token = _synth("npm_", "AbCdEfGhIjKlMnOpQrStUvWxYz12345678")
        azure_key = _synth(("AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/" * 3)[:86], "==")
        azure_sas = _synth(
            "?sv=", "2026-12-30", "&ss=b&sp=r&sig=", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789%2B"
        )

        cases = [
            ("HUGGINGFACE_TOKEN", hf_token, "SECRET_HUGGINGFACE_TOKEN"),
            ("NPM_TOKEN", npm_token, "SECRET_NPM_TOKEN"),
            ("AZURE_STORAGE_KEY", azure_key, "SECRET_AZURE_STORAGE_KEY"),
            ("AZURE_SAS_TOKEN", azure_sas, "SECRET_AZURE_SAS_TOKEN"),
        ]
        for key, token, code in cases:
            with self.subTest(key=key):
                finding = scan_entry_for_secret(EnvEntry(key, token, 1))
                self.assertIsNotNone(finding)
                self.assertEqual(finding.code, code)
                self.assertNotIn(token, finding.message)

    def test_detects_gitlab_sendgrid_and_twilio(self) -> None:
        tokens = [
            (_synth("gl", "pat-", "AbCdEf0123456789_-XY"), "SECRET_GITLAB_TOKEN"),
            (_synth("SG", ".", "Ab01_-" * 3, "XyZ9", ".", "pQr123_-" * 5, "AbZ"), "SECRET_SENDGRID_KEY"),
            (_synth("AC", "0123456789abcdef" * 2), "SECRET_TWILIO_ACCOUNT_SID"),
            (_synth("AC", "0123456789ABCDEF" * 2), "SECRET_TWILIO_ACCOUNT_SID"),
        ]
        for token, code in tokens:
            with self.subTest(code=code):
                finding = scan_entry_for_secret(EnvEntry("VALUE", token, 1))
                self.assertIsNotNone(finding)
                self.assertEqual(finding.code, code)
                self.assertEqual(finding.severity, "error")
                self.assertIn("[REDACTED]", finding.message)
                self.assertNotIn(token, finding.message)

    def test_new_provider_placeholders_and_invalid_lengths(self) -> None:
        safe = [
            _synth("gl", "pat-your_token_here"),
            _synth("gl", "pat-your_token_here", "12345"),
            _synth("SG", ".placeholder_key"),
            _synth("SG", ".", "placeholder_key1234567", ".", "pQr123_-" * 5, "AbZ"),
            _synth("AC", "your_account_sid_placeholder"),
            _synth("gl", "pat-", "Ab01" * 4),
            _synth("gl", "pat-", "Ab01" * 6),
            _synth("SG", ".", "Ab01_-" * 3, "XyZ", ".", "pQr123_-" * 5, "AbZ"),
            _synth("SG", ".", "Ab01_-" * 3, "XyZ9", ".", "pQr123_-" * 5, "AbZ!"),
            _synth("AC", "0123456789abcdef" * 2, "0"),
            _synth("AC", "0123456789abcdeg" * 2),
            _synth("SM", "0123456789abcdef" * 2),
        ]
        for value in safe:
            self.assertIsNone(scan_entry_for_secret(EnvEntry("VALUE", value, 1)))

    def test_detects_slack_webhook_and_mailgun_api_key(self) -> None:
        slack_webhook = _synth(
            "https://hooks.slack.com/services/",
            "T01234567",
            "/",
            "B89ABCDEF",
            "/",
            "AbCdEfGhIjKlMnOpQrStUvWx",
        )
        mailgun_key = _synth("key-", "0123456789abcdef" * 2)

        cases = [
            ("SLACK_WEBHOOK_URL", slack_webhook, "SECRET_SLACK_WEBHOOK_URL"),
            ("MAILGUN_API_KEY", mailgun_key, "SECRET_MAILGUN_API_KEY"),
        ]
        for key, token, code in cases:
            with self.subTest(key=key):
                finding = scan_entry_for_secret(EnvEntry(key, token, 1))
                self.assertIsNotNone(finding)
                self.assertEqual(finding.code, code)
                self.assertEqual(finding.severity, "error")
                self.assertIn("[REDACTED]", finding.message)
                self.assertNotIn(token, finding.message)

    def test_slack_webhook_and_mailgun_placeholders_and_invalid_lengths(self) -> None:
        safe = [
            _synth("https://hooks.slack.com/services/", "T00000000/B00000000/your_webhook_placeholder"),
            _synth("https://hooks.slack.com/services/", "T1234567/B89ABCDEF/AbCdEfGhIjKlMnOpQrStUvWx"),
            _synth("https://hooks.slack.com/services/", "T01234567/B1234567/AbCdEfGhIjKlMnOpQrStUvWx"),
            _synth("https://hooks.slack.com/services/", "T01234567/B89ABCDEF/short"),
            _synth("https://hooks.example.com/services/", "T01234567/B89ABCDEF/AbCdEfGhIjKlMnOpQrStUvWx"),
            _synth("key-", "your_mailgun_placeholder_value_00"),
            _synth("key-", "0123456789abcdef", "0123456789abcde"),
            _synth("key-", "0123456789abcdef" * 2, "0"),
            _synth("key-", "0123456789ABCDEF" * 2),
            _synth("key-", "0123456789abcdeg" * 2),
        ]
        for value in safe:
            with self.subTest(value=value):
                self.assertIsNone(scan_entry_for_secret(EnvEntry("VALUE", value, 1)))

    def test_false_positive_safe_defaults_are_not_flagged(self) -> None:
        safe_entries = [
            EnvEntry("DATABASE_HOST", "postgres.internal.example", 1),
            EnvEntry("OPENAI_API_KEY", "your_openai_api_key_here", 2),
            EnvEntry("ANTHROPIC_API_KEY", "<YOUR_ANTHROPIC_KEY>", 3),
            EnvEntry("GITHUB_TOKEN", "changeme", 4),
            EnvEntry("PORT", "8080", 5),
            EnvEntry("HUGGINGFACE_TOKEN", "hf_your_token_here", 6),
            EnvEntry("NPM_TOKEN", "npm_your_token_here", 7),
            EnvEntry("AZURE_STORAGE_KEY", "your_azure_storage_key", 8),
            EnvEntry("AZURE_SAS_TOKEN", "?sv=2026-12-30&sig=your_signature", 9),
        ]
        for entry in safe_entries:
            self.assertIsNone(scan_entry_for_secret(entry), msg=entry.key)

    def test_diff_and_full_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env_path = root / ".env"
            example_path = root / ".env.example"
            gitignore_path = root / ".gitignore"

            env_path.write_text("PORT=8000\nEXTRA_VAR=yes\nEMPTY_VAR=\n", encoding="utf-8")
            example_path.write_text("PORT=3000\nREQUIRED_KEY=your_key_here\nEMPTY_VAR=default\n", encoding="utf-8")
            gitignore_path.write_text("__pycache__/\n*.pyc\n", encoding="utf-8")

            diff = diff_env_files(env_path, example_path)
            self.assertEqual(diff.missing_in_env, ["REQUIRED_KEY"])
            self.assertEqual(diff.extra_in_env, ["EXTRA_VAR"])
            self.assertEqual(diff.empty_in_env, ["EMPTY_VAR"])

            report = audit_env(env_path, example_path, gitignore_path)
            codes = {f.code for f in report.findings}
            self.assertIn("MISSING_REQUIRED_KEY", codes)
            self.assertIn("UNDOCUMENTED_KEY", codes)
            self.assertIn("EMPTY_VALUE", codes)
            self.assertIn("ENV_NOT_GITIGNORED", codes)
            self.assertTrue(report.has_errors)

    def test_is_env_gitignored(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gi = Path(tmp) / ".gitignore"
            gi.write_text("# python\n.env\n", encoding="utf-8")
            self.assertTrue(is_env_gitignored(gi, ".env"))
            self.assertFalse(is_env_gitignored(Path(tmp) / "missing.gitignore", ".env"))

    def test_scan_for_secrets_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / ".env.example"
            fake_openai = _synth("sk-", "proj-", "AbCdEfGhIjKlMnOpQrStUvWxYz123456")
            target.write_text(
                f"OPENAI_API_KEY={fake_openai}\nSAFE_KEY=your_api_key_here\n",
                encoding="utf-8",
            )
            findings = scan_for_secrets(target)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].code, "SECRET_OPENAI_KEY")

    def test_generate_example_redacts_secrets_and_preserves_safe_defaults(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_path = Path(tmp) / ".env"
            fake_key = _synth("sk-", "ant-", "api03-", "AbCdEfGhIjKlMnOpQrStUvWxYz1234")
            env_path.write_text(
                "\n".join([
                    "APP_ENV=development",
                    "PORT=8000",
                    f"ANTHROPIC_API_KEY={fake_key}",
                    "JWT_SECRET=supersecretvalue",
                    "DATABASE_URL=postgres://user:pass@localhost:5432/app",
                    "EMPTY_SETTING=",
                ]) + "\n",
                encoding="utf-8",
            )

            out = generate_example(env_path)
            self.assertIn("APP_ENV=development", out)
            self.assertIn("PORT=8000", out)
            self.assertIn("ANTHROPIC_API_KEY=your_anthropic_api_key_here", out)
            self.assertIn("JWT_SECRET=your_jwt_secret_here", out)
            self.assertIn("DATABASE_URL=your_database_url_here", out)
            self.assertIn("EMPTY_SETTING=", out)
            self.assertNotIn(fake_key, out)
            self.assertNotIn("supersecretvalue", out)
            self.assertNotIn("postgres://", out)

            redacted_all = generate_example(env_path, keep_safe_values=False)
            self.assertIn("APP_ENV=your_app_env_here", redacted_all)
            self.assertIn("PORT=your_port_here", redacted_all)

    def test_configuration_drift_across_environments(self) -> None:
        """Required configuration differences are detected."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            staging = root / ".env.staging"
            prod = root / ".env.production"
            schema_path = root / "env.schema.yaml"
            schema_path.write_text(
                "environment: production\n"
                "variables:\n"
                "  DATABASE_URL:\n"
                "    required: true\n"
                "    type: url\n"
                "  WORKERS:\n"
                "    required: true\n"
                "    type: integer\n"
                "    minimum: 2\n"
                "  FEATURE_FLAG:\n"
                "    required: false\n"
                "    type: boolean\n",
                encoding="utf-8",
            )
            staging.write_text(
                "DATABASE_URL=postgres://db.staging:5432/app\n"
                "WORKERS=4\n"
                "FEATURE_FLAG=true\n",
                encoding="utf-8",
            )
            prod.write_text(
                "DATABASE_URL=postgres://db.prod:5432/app\n"
                "PROD_ONLY_FLAG=\n",
                encoding="utf-8",
            )
            schema = load_env_schema(schema_path)
            report = diff_environments(staging, prod, schema=schema)
            self.assertEqual(report.missing_in_target, ["FEATURE_FLAG", "WORKERS"])
            self.assertEqual(report.extra_in_target, ["PROD_ONLY_FLAG"])
            self.assertEqual(report.empty_in_target, ["PROD_ONLY_FLAG"])
            self.assertTrue(report.has_errors)
            codes = {(f.key, f.code, f.severity) for f in report.findings}
            self.assertIn(("WORKERS", "DRIFT_MISSING_KEY", "error"), codes)
            self.assertIn(("FEATURE_FLAG", "DRIFT_MISSING_KEY", "warning"), codes)
            self.assertIn(("PROD_ONLY_FLAG", "DRIFT_EXTRA_KEY", "warning"), codes)
            self.assertIn(("WORKERS", "SCHEMA_MISSING_REQUIRED", "error"), codes)


if __name__ == "__main__":
    unittest.main()
