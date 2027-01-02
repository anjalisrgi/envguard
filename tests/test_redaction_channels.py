"""Regression suite verifying synthetic credentials never leak across any output channel."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from envguard.cli import main

# Clearly synthetic fake credentials assembled at runtime so static secret
# push-protection scanners never confuse test fixtures with real keys.
SYNTHETIC_SECRETS: dict[str, str] = {
    "ANTHROPIC_API_KEY": "sk-" + "ant-" + "SyntheticTestKey0123456789ABCDEF",
    "OPENAI_API_KEY": "sk-" + "proj-" + "SyntheticOpenAIKey0123456789ABCDEF",
    "GITHUB_TOKEN": "ghp" + "_" + "SyntheticGitHubToken0123456789",
    "AWS_ACCESS_KEY_ID": "AKIA" + "9876543210ZYXWVU",
    "GOOGLE_API_KEY": "AIza" + "SyntheticGoogleApiKey0123456789ABCDEFG",
    "STRIPE_SECRET_KEY": "sk_" + "live_" + "SyntheticStripeKey0123456789",
    "SLACK_TOKEN": "xoxb" + "-" + "Synthetic-Slack-Token-0123456789",
    "HF_TOKEN": "hf" + "_" + "SyntheticHuggingFaceToken0123456789",
    "NPM_TOKEN": "npm" + "_" + "SyntheticNpmToken0123456789ABCDEF",
    "AZURE_STORAGE_KEY": ("A" * 43) + ("B" * 43) + "==",
    "AZURE_SAS": (
        "https://acct.blob.core.windows.net/c?sv=2024-11-04"
        "&sig=" + "SyntheticSignature0123456789"
    ),
}


class TestRedactionAcrossEveryChannel(unittest.TestCase):
    def _assert_no_secret_leak(self, output: str, label: str, secrets: dict[str, str]) -> None:
        for key, secret in secrets.items():
            self.assertNotIn(secret, output, msg=f"Full secret for {key} leaked in {label}")
            self.assertNotIn(
                secret[:10],
                output,
                msg=f"Secret prefix for {key} leaked in {label}",
            )
            self.assertNotIn(
                secret[-8:],
                output,
                msg=f"Secret suffix for {key} leaked in {label}",
            )

    def test_synthetic_secrets_absent_from_all_cli_output_channels(self) -> None:
        secrets = dict(SYNTHETIC_SECRETS)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env_file = root / ".env"
            staging_file = root / ".env.staging"
            example_file = root / ".env.example"
            schema_file = root / "schema.yaml"
            out_example = root / ".env.generated"

            lines = [f"{k}={v}" for k, v in secrets.items()]
            lines.append("NUMERIC_SECRET=FakeNumericSecretValue999999")
            env_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
            staging_file.write_text("SAFE_KEY=staging_val\n", encoding="utf-8")
            example_file.write_text("SAFE_KEY=placeholder\n", encoding="utf-8")
            schema_file.write_text(
                "allow_extra: false\n"
                "variables:\n"
                "  NUMERIC_SECRET:\n"
                "    required: true\n"
                "    type: integer\n"
                "  MISSING_KEY:\n"
                "    required: true\n"
                "    type: string\n",
                encoding="utf-8",
            )
            all_sensitive = {**secrets, "NUMERIC_SECRET": "FakeNumericSecretValue999999"}

            # 1. check across text/json/github/sarif/markdown (even with --mask-mode partial for sarif/markdown).
            for fmt in ("text", "json", "github", "sarif", "markdown"):
                out, err = io.StringIO(), io.StringIO()
                cmd = [
                    "check",
                    "--env",
                    str(env_file),
                    "--example",
                    str(example_file),
                    "--schema",
                    str(schema_file),
                    "--format",
                    fmt,
                ]
                if fmt in ("sarif", "markdown"):
                    cmd.extend(["--mask-mode", "partial"])
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = main(cmd)
                self.assertEqual(rc, 1)
                self._assert_no_secret_leak(out.getvalue() + err.getvalue(), f"check/{fmt}", all_sensitive)
                if fmt == "sarif":
                    json.loads(out.getvalue())

            # 2. scan-secrets across text/json/github/sarif/markdown.
            for fmt in ("text", "json", "github", "sarif", "markdown"):
                out, err = io.StringIO(), io.StringIO()
                cmd = ["scan-secrets", str(env_file), "--format", fmt]
                if fmt in ("sarif", "markdown"):
                    cmd.extend(["--mask-mode", "partial"])
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = main(cmd)
                self.assertEqual(rc, 1)
                self._assert_no_secret_leak(
                    out.getvalue() + err.getvalue(), f"scan-secrets/{fmt}", all_sensitive
                )

            # 3. diff across text/json/github/sarif/markdown.
            for fmt in ("text", "json", "github", "sarif", "markdown"):
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = main(
                        [
                            "diff",
                            "--env",
                            str(env_file),
                            "--example",
                            str(example_file),
                            "--format",
                            fmt,
                        ]
                    )
                self.assertEqual(rc, 1)
                self._assert_no_secret_leak(out.getvalue() + err.getvalue(), f"diff/{fmt}", all_sensitive)

            # 4. drift across text/json/github/sarif/markdown.
            for fmt in ("text", "json", "github", "sarif", "markdown"):
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = main(
                        [
                            "drift",
                            "--source",
                            str(staging_file),
                            "--target",
                            str(env_file),
                            "--schema",
                            str(schema_file),
                            "--format",
                            fmt,
                        ]
                    )
                self.assertEqual(rc, 1)
                self._assert_no_secret_leak(out.getvalue() + err.getvalue(), f"drift/{fmt}", all_sensitive)

            # 5. generate-example template output (both stdout and file).
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = main(["generate-example", "--env", str(env_file), "--out", str(out_example)])
            self.assertEqual(rc, 0)
            generated = out_example.read_text(encoding="utf-8")
            self._assert_no_secret_leak(generated + out.getvalue() + err.getvalue(), "generate-example", secrets)


if __name__ == "__main__":
    unittest.main()
