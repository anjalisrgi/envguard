"""Unit tests for envguard.cli."""

import contextlib
import io
import json
import ntpath
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from envguard.cli import main


class TestCLI(unittest.TestCase):
    def test_check_clean_project_returns_zero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env_file = root / ".env"
            example_file = root / ".env.example"
            gi_file = root / ".gitignore"

            env_file.write_text("APP_ENV=development\n", encoding="utf-8")
            example_file.write_text("APP_ENV=development\n", encoding="utf-8")
            gi_file.write_text(".env\n", encoding="utf-8")

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = main([
                    "check",
                    "--env",
                    str(env_file),
                    "--example",
                    str(example_file),
                    "--gitignore",
                    str(gi_file),
                    "--json",
                ])

            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["summary"]["errors"], 0)
            self.assertEqual(payload["summary"]["warnings"], 0)

    def test_diff_strict_flags_extra_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env_file = root / ".env"
            example_file = root / ".env.example"

            env_file.write_text("A=1\nB=2\n", encoding="utf-8")
            example_file.write_text("A=1\n", encoding="utf-8")

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc_normal = main(["diff", "--env", str(env_file), "--example", str(example_file)])
                rc_strict = main(["diff", "--env", str(env_file), "--example", str(example_file), "--strict"])

            self.assertEqual(rc_normal, 0)
            self.assertEqual(rc_strict, 1)

    def test_diff_github_and_sarif_formats(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / ".env"
            example_file = Path(tmp) / ".env.example"
            fake_value = "disposable-secret-value-123456789"
            env_file.write_text(f"EXTRA={fake_value}\nEMPTY=\n", encoding="utf-8")
            example_file.write_text("MISSING=placeholder\nEMPTY=placeholder\n", encoding="utf-8")
            args = ["diff", "--env", str(env_file), "--example", str(example_file)]
            for fmt in ("github", "sarif"):
                with self.subTest(fmt=fmt):
                    buf = io.StringIO()
                    with contextlib.redirect_stdout(buf):
                        rc = main(args + ["--format", fmt])
                    self.assertEqual(rc, 1)
                    out = buf.getvalue()
                    self.assertNotIn(fake_value, out)
                    self.assertNotIn("placeholder", out)
                    if fmt == "github":
                        self.assertEqual(len(out.splitlines()), 3)
                        self.assertIn("::error file=", out)
                        self.assertEqual(out.count("::warning file="), 2)
                        for code in ("MISSING_REQUIRED_KEY", "UNDOCUMENTED_KEY", "EMPTY_VALUE"):
                            self.assertIn(f"[{code}]", out)
                    else:
                        payload = json.loads(out)
                        self.assertEqual(payload["version"], "2.1.0")
                        results = payload["runs"][0]["results"]
                        self.assertEqual(
                            {item["ruleId"]: item["level"] for item in results},
                            {
                                "MISSING_REQUIRED_KEY": "error",
                                "UNDOCUMENTED_KEY": "warning",
                                "EMPTY_VALUE": "warning",
                            },
                        )
                        for item in results:
                            location = item["locations"][0]["physicalLocation"]
                            self.assertEqual(location["artifactLocation"]["uri"],
                                             Path(os.path.relpath(env_file)).as_posix())
                            self.assertNotIn("region", location)

    def test_diff_format_preserves_exit_codes_and_json_alias(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / ".env"
            example_file = Path(tmp) / ".env.example"
            example_file.write_text("A=placeholder\n", encoding="utf-8")
            env_file.write_text("A=\nEXTRA=value\n", encoding="utf-8")
            args = ["diff", "--env", str(env_file), "--example", str(example_file)]
            for fmt in ("github", "sarif"):
                for strict, expected in (([], 0), (["--strict"], 1)):
                    with self.subTest(fmt=fmt, strict=strict):
                        with contextlib.redirect_stdout(io.StringIO()):
                            self.assertEqual(main(args + ["--format", fmt] + strict), expected)
            expected_text = "Missing in .env: none\nExtra in .env: EXTRA\nEmpty in .env: A\n"
            for flags in ([], ["--format", "text"]):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    self.assertEqual(main(args + flags), 0)
                self.assertEqual(buf.getvalue(), expected_text)
            expected = {"missing_in_env": [], "extra_in_env": ["EXTRA"], "empty_in_env": ["A"]}
            for flags in (["--json"], ["--format", "json"], ["--format", "sarif", "--json"]):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    self.assertEqual(main(args + flags), 0)
                self.assertEqual(json.loads(buf.getvalue()), expected)
            env_file.write_text("A=value\n", encoding="utf-8")
            for fmt in ("github", "sarif"):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    self.assertEqual(main(args + ["--format", fmt, "--strict"]), 0)
                if fmt == "github":
                    self.assertEqual(buf.getvalue(), "")
                else:
                    self.assertEqual(json.loads(buf.getvalue())["runs"][0]["results"], [])
            env_file.unlink()
            for fmt in ("github", "sarif"):
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    self.assertEqual(main(args + ["--format", fmt]), 2)
                self.assertIn("Error: file not found:", err.getvalue())

    def test_scan_secrets_clean_example_returns_zero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ex = Path(tmp) / ".env.example"
            ex.write_text("ANTHROPIC_API_KEY=your_anthropic_key_here\n", encoding="utf-8")

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = main(["scan-secrets", str(ex)])

            self.assertEqual(rc, 0)
            self.assertIn("No issues found.", buf.getvalue())

    def test_scan_secrets_multiple_files_and_github_format(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            clean = Path(tmp) / ".env.example"
            dirty = Path(tmp) / ".env.staging"
            clean.write_text("PORT=8000\n", encoding="utf-8")
            fake_gh = "".join(["gh", "p_", "1234567890abcdefGHIJ123456"])
            dirty.write_text(f"GH_TOKEN={fake_gh}\n", encoding="utf-8")

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = main(["scan-secrets", str(clean), str(dirty), "--format", "github"])

            self.assertEqual(rc, 1)
            out = buf.getvalue()
            self.assertIn("::error file=", out)
            self.assertIn("SECRET_GITHUB_TOKEN", out)
            self.assertNotIn(fake_gh, out)

    def test_secret_redaction_across_json_text_stderr_and_templates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env_file = root / ".env"
            ex_file = root / ".env.example"
            fake_ant = "".join(["sk-", "ant-", "api03-", "RedactionCheckSecretValue12345"])
            env_file.write_text(f"ANTHROPIC_API_KEY={fake_ant}\nPORT=8000\n", encoding="utf-8")

            out_json, err_json = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out_json), contextlib.redirect_stderr(err_json):
                rc = main(["scan-secrets", str(env_file), "--json"])
            self.assertEqual(rc, 1)
            self.assertNotIn(fake_ant, out_json.getvalue())
            self.assertNotIn(fake_ant, err_json.getvalue())

            out_txt, err_txt = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out_txt), contextlib.redirect_stderr(err_txt):
                rc_chk = main(["check", "--env", str(env_file)])
            self.assertEqual(rc_chk, 1)
            self.assertNotIn(fake_ant, out_txt.getvalue())
            self.assertNotIn(fake_ant, err_txt.getvalue())

            out_gen, err_gen = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out_gen), contextlib.redirect_stderr(err_gen):
                rc_gen = main(["generate-example", "--env", str(env_file), "--out", str(ex_file)])
            self.assertEqual(rc_gen, 0)
            self.assertNotIn(fake_ant, ex_file.read_text(encoding="utf-8"))
            self.assertNotIn(fake_ant, out_gen.getvalue())
            self.assertNotIn(fake_ant, err_gen.getvalue())

    def test_generate_example_cli_writes_and_respects_force(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env_file = root / ".env"
            out_file = root / ".env.example"
            env_file.write_text("PORT=8000\nAPI_KEY=secret123456\n", encoding="utf-8")

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc1 = main(["generate-example", "--env", str(env_file), "--out", str(out_file)])
            self.assertEqual(rc1, 0)
            written = out_file.read_text(encoding="utf-8")
            self.assertIn("PORT=8000", written)
            self.assertIn("API_KEY=your_api_key_here", written)

            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                rc2 = main(["generate-example", "--env", str(env_file), "--out", str(out_file)])
            self.assertEqual(rc2, 1)
            self.assertIn("--force", err_buf.getvalue())

            buf3 = io.StringIO()
            with contextlib.redirect_stdout(buf3):
                rc3 = main([
                    "generate-example",
                    "--env",
                    str(env_file),
                    "--out",
                    str(out_file),
                    "--redact-all",
                    "--force",
                ])
            self.assertEqual(rc3, 0)
            self.assertIn("PORT=your_port_here", out_file.read_text(encoding="utf-8"))

    def test_new_secret_patterns_are_redacted_in_json_and_github_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / ".env"
            tokens = {
                "HUGGINGFACE_TOKEN": "".join(["hf_", "AbCdEfGhIjKlMnOpQrStUvWxYz12345678"]),
                "NPM_TOKEN": "".join(["npm_", "AbCdEfGhIjKlMnOpQrStUvWxYz12345678"]),
                "AZURE_STORAGE_KEY": "".join(
                    [("AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/" * 3)[:86], "=="]
                ),
                "AZURE_SAS_TOKEN": "".join(
                    [
                        "?sv=",
                        "2026-12-30",
                        "&ss=b&sp=r&sig=",
                        "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789%2B",
                    ]
                ),
            }
            env_file.write_text(
                "".join(f"{key}={value}\n" for key, value in tokens.items()), encoding="utf-8"
            )

            out_json = io.StringIO()
            with contextlib.redirect_stdout(out_json):
                rc_json = main(["scan-secrets", str(env_file), "--json"])
            self.assertEqual(rc_json, 1)
            payload = json.loads(out_json.getvalue())
            codes = {item["code"] for item in payload["findings"]}
            self.assertTrue(
                {
                    "SECRET_HUGGINGFACE_TOKEN",
                    "SECRET_NPM_TOKEN",
                    "SECRET_AZURE_STORAGE_KEY",
                    "SECRET_AZURE_SAS_TOKEN",
                }.issubset(codes)
            )
            for token in tokens.values():
                self.assertNotIn(token, out_json.getvalue())

            out_github, err_github = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out_github), contextlib.redirect_stderr(err_github):
                rc_github = main(["check", "--env", str(env_file), "--format", "github"])
            self.assertEqual(rc_github, 1)
            self.assertIn("::error file=", out_github.getvalue())
            for token in tokens.values():
                self.assertNotIn(token, out_github.getvalue())
                self.assertNotIn(token, err_github.getvalue())

    def test_gitlab_sendgrid_twilio_redaction_in_machine_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / ".env"
            tokens = {
                "GITLAB_TOKEN": "".join(["gl", "pat-", "AbCdEf0123456789_-XY"]),
                "SENDGRID_KEY": "".join(["SG", ".", "Ab01_-" * 3, "XyZ9", ".", "pQr123_-" * 5, "AbZ"]),
                "TWILIO_ACCOUNT_SID": "".join(["AC", "0123456789abcdef" * 2]),
            }
            env_file.write_text(
                "".join(f"{key}={value}\n" for key, value in tokens.items()), encoding="utf-8"
            )
            for fmt in ("json", "sarif", "github"):
                with self.subTest(fmt=fmt):
                    out, err = io.StringIO(), io.StringIO()
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                        rc = main(["scan-secrets", str(env_file), "--format", fmt])
                    self.assertEqual(rc, 1)
                    result = out.getvalue()
                    for key, token in tokens.items():
                        self.assertIn("SECRET_" + key, result)
                        self.assertNotIn(token, result)
                        self.assertNotIn(token, err.getvalue())
                    self.assertEqual(result.count("[REDACTED]"), 3)

    def test_slack_webhook_and_mailgun_redaction_in_all_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / ".env"
            tokens = {
                "SLACK_WEBHOOK_URL": "".join([
                    "https://hooks.slack.com/services/",
                    "T01234567/",
                    "B89ABCDEF/",
                    "AbCdEfGhIjKlMnOpQrStUvWx",
                ]),
                "MAILGUN_API_KEY": "".join(["key-", "0123456789abcdef" * 2]),
            }
            env_file.write_text(
                "".join(f"{key}={value}\n" for key, value in tokens.items()), encoding="utf-8"
            )
            for fmt in ("text", "json", "sarif", "github"):
                with self.subTest(fmt=fmt):
                    out, err = io.StringIO(), io.StringIO()
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                        rc = main(["scan-secrets", str(env_file), "--format", fmt])
                    self.assertEqual(rc, 1)
                    result = out.getvalue()
                    for key, token in tokens.items():
                        self.assertIn("SECRET_" + key, result)
                        self.assertNotIn(token, result)
                        self.assertNotIn(token, err.getvalue())
                    self.assertEqual(result.count("[REDACTED]"), 2)

    def test_repo_hooks_and_action_manifests_exist(self) -> None:
        root = Path(__file__).resolve().parents[1]
        hooks = (root / ".pre-commit-hooks.yaml").read_text(encoding="utf-8")
        action = (root / "action.yml").read_text(encoding="utf-8")
        self.assertIn("envguard-scan-secrets", hooks)
        self.assertIn("entry: envguard scan-secrets", hooks)
        self.assertIn('using: "composite"', action)

    def test_secret_never_appears_in_json_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / ".env"
            secret = "".join(["sk-", "proj-", "JsonLeakCheckSecretValue12345678"])
            env_file.write_text(f"OPENAI_API_KEY={secret}\n", encoding="utf-8")

            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc_scan = main(["scan-secrets", str(env_file), "--json"])
            self.assertEqual(rc_scan, 1)
            self.assertNotIn(secret, out.getvalue())
            self.assertNotIn(secret[:6], out.getvalue())
            self.assertNotIn(secret[-4:], out.getvalue())
            self.assertIn("[REDACTED]", out.getvalue())
            self.assertNotIn(secret, err.getvalue())

            out_chk, err_chk = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out_chk), contextlib.redirect_stderr(err_chk):
                rc_chk = main(["check", "--env", str(env_file), "--json"])
            self.assertEqual(rc_chk, 1)
            self.assertNotIn(secret, out_chk.getvalue())
            self.assertNotIn(secret[:6], out_chk.getvalue())
            self.assertNotIn(secret[-4:], out_chk.getvalue())
            self.assertIn("[REDACTED]", out_chk.getvalue())
            self.assertNotIn(secret, err_chk.getvalue())

            out_partial = io.StringIO()
            with contextlib.redirect_stdout(out_partial):
                rc_part = main(["check", "--env", str(env_file), "--mask-mode", "partial", "--json"])
            self.assertEqual(rc_part, 1)
            self.assertNotIn(secret, out_partial.getvalue())
            self.assertNotIn("[REDACTED]", out_partial.getvalue())

    def test_check_sarif_output_is_valid_and_fully_redacts_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / ".env"
            secret = "".join(["sk-", "ant-", "api03-", "SarifLeakCheckSecretValue12345"])
            env_file.write_text(f"ANTHROPIC_API_KEY={secret}\n", encoding="utf-8")

            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = main([
                    "check", "--env", str(env_file), "--format", "sarif", "--mask-mode", "partial"
                ])

            self.assertEqual(rc, 1)
            payload = json.loads(out.getvalue())
            self.assertEqual(payload["version"], "2.1.0")
            self.assertEqual(len(payload["runs"]), 1)
            run = payload["runs"][0]
            self.assertEqual(run["tool"]["driver"]["name"], "envguard")
            result = run["results"][0]
            self.assertEqual(result["ruleId"], "SECRET_ANTHROPIC_KEY")
            self.assertEqual(result["level"], "error")
            self.assertEqual(result["message"]["text"].count("[REDACTED]"), 1)
            physical = result["locations"][0]["physicalLocation"]
            self.assertEqual(
                physical["artifactLocation"]["uri"], os.path.relpath(env_file, Path.cwd()).replace(os.sep, "/")
            )
            self.assertEqual(physical["region"]["startLine"], 1)
            self.assertNotIn(secret, out.getvalue())
            self.assertNotIn(secret[:8], out.getvalue())
            self.assertNotIn(secret[-8:], out.getvalue())

    def test_scan_secrets_sarif_supports_multiple_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            clean = Path(tmp) / ".env.example"
            dirty = Path(tmp) / ".env.staging"
            secret = "".join(["gh", "p_", "SarifMultiFileSecret1234567890"])
            clean.write_text("PORT=8000\n", encoding="utf-8")
            dirty.write_text(f"GH_TOKEN={secret}\n", encoding="utf-8")

            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = main(["scan-secrets", str(clean), str(dirty), "--format", "sarif"])

            self.assertEqual(rc, 1)
            payload = json.loads(out.getvalue())
            results = payload["runs"][0]["results"]
            self.assertEqual(len(results), 1)
            self.assertEqual(results[0]["ruleId"], "SECRET_GITHUB_TOKEN")
            self.assertEqual(
                results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
                os.path.relpath(dirty, Path.cwd()).replace(os.sep, "/"),
            )
            self.assertNotIn(secret, out.getvalue())

    def test_sarif_cross_drive_keeps_findings_and_redaction(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
            cross_drive = Path(tmp) / ".env #备用"
            same_drive = Path(tmp) / ".env.other"
            secret = "ghp_" + "CrossDriveSecret" * 2
            for path in (cross_drive, same_drive):
                path.write_text(f"GH_TOKEN={secret}\n", encoding="utf-8")
            relpath = os.path.relpath
            expected_relative = Path(relpath(same_drive, Path.cwd())).as_posix()

            def relative_or_cross_drive(path, start):
                # Exercise Windows' real cross-drive failure on any test host.
                if path == str(cross_drive):
                    return ntpath.relpath(r"D:\data\.env", r"C:\repo")
                return relpath(path, start)

            out, err = io.StringIO(), io.StringIO()
            with (
                patch("envguard.cli.os.path.relpath", side_effect=relative_or_cross_drive),
                contextlib.redirect_stdout(out),
                contextlib.redirect_stderr(err),
            ):
                rc = main([
                    "scan-secrets", str(cross_drive), str(same_drive),
                    "--format", "sarif", "--mask-mode", "partial",
                ])

            self.assertEqual(rc, 1)
            results = json.loads(out.getvalue())["runs"][0]["results"]
            self.assertEqual(len(results), 2)
            uris = []
            for result in results:
                self.assertEqual(result["ruleId"], "SECRET_GITHUB_TOKEN")
                self.assertEqual(result["level"], "error")
                self.assertIn("[REDACTED]", result["message"]["text"])
                physical = result["locations"][0]["physicalLocation"]
                self.assertEqual(physical["region"]["startLine"], 1)
                uris.append(physical["artifactLocation"]["uri"])
            self.assertEqual(uris, [cross_drive.as_uri(), expected_relative])
            self.assertIn("%20%23", uris[0])
            self.assertIn("%E5%A4%87%E7%94%A8", uris[0])
            for fragment in (secret, secret[:8], secret[-8:]):
                self.assertNotIn(fragment, out.getvalue())
                self.assertNotIn(fragment, err.getvalue())

    def test_sarif_cross_drive_clean_file_still_returns_zero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            clean = Path(tmp) / ".env.example"
            clean.write_text("PORT=8000\n", encoding="utf-8")
            out = io.StringIO()
            # No findings must not turn a path-conversion failure into a crash.
            with (
                patch("envguard.cli.os.path.relpath", side_effect=ValueError("different drives")),
                contextlib.redirect_stdout(out),
            ):
                rc = main(["scan-secrets", str(clean), "--format", "sarif"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out.getvalue())["runs"][0]["results"], [])

    def test_secret_never_appears_in_github_annotations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / ".env"
            secret = "".join(["sk-", "ant-", "api03-", "GithubAnnotationSecret123456"])
            env_file.write_text(f"ANTHROPIC_API_KEY={secret}\n", encoding="utf-8")

            out_scan, err_scan = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out_scan), contextlib.redirect_stderr(err_scan):
                rc_scan = main(["scan-secrets", str(env_file), "--format", "github"])
            self.assertEqual(rc_scan, 1)
            self.assertIn("::error file=", out_scan.getvalue())
            self.assertNotIn(secret, out_scan.getvalue())
            self.assertNotIn(secret, err_scan.getvalue())

            out_chk, err_chk = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out_chk), contextlib.redirect_stderr(err_chk):
                rc_chk = main(["check", "--env", str(env_file), "--format", "github"])
            self.assertEqual(rc_chk, 1)
            self.assertIn("::error file=", out_chk.getvalue())
            self.assertNotIn(secret, out_chk.getvalue())
            self.assertNotIn(secret, err_chk.getvalue())

    def test_secret_never_appears_in_exception_messages(self) -> None:
        from envguard.parser import parse_env_file

        with tempfile.TemporaryDirectory() as tmp:
            bad_file = Path(tmp) / ".env.corrupt"
            secret = "".join(["gh", "p_", "ExceptionLeakCheckSecret9876543210"])
            bad_file.write_bytes(f"GITHUB_TOKEN={secret}\n".encode("utf-8") + b"\xff\xfe")

            with self.assertRaises(ValueError) as ctx:
                parse_env_file(bad_file)
            self.assertNotIn(secret, str(ctx.exception))

    def test_generated_example_never_contains_original_secret(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env_file = root / ".env"
            out_file = root / ".env.example"
            secret = "".join(["AK", "IA", "1234567890ABCDEF"])
            db_secret = "super_secret_db_password_99"
            env_file.write_text(
                f"AWS_ACCESS_KEY_ID={secret}\n"
                f"DATABASE_URL=postgres://admin:{db_secret}@db.internal:5432/app\n"
                "LOG_LEVEL=info\n",
                encoding="utf-8",
            )

            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = main(["generate-example", "--env", str(env_file), "--out", str(out_file)])
            self.assertEqual(rc, 0)
            written = out_file.read_text(encoding="utf-8")
            self.assertNotIn(secret, written)
            self.assertNotIn(db_secret, written)
            self.assertNotIn(secret, out.getvalue())
            self.assertNotIn(secret, err.getvalue())
            self.assertIn("LOG_LEVEL=info", written)

    def test_cli_drift_and_schema_diff_commands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            staging = root / ".env.staging"
            prod = root / ".env.production"
            s1 = root / "v1.yaml"
            s2 = root / "v2.yaml"
            staging.write_text("PORT=8000\nAPI_URL=https://staging.example.com\n", encoding="utf-8")
            prod.write_text("PORT=8000\n", encoding="utf-8")
            s1.write_text("schema_version: 1\nvariables:\n  PORT:\n    type: port\n", encoding="utf-8")
            s2.write_text(
                "schema_version: 2\nvariables:\n  PORT:\n    type: port\n  API_URL:\n    required: true\n    type: url\n",
                encoding="utf-8",
            )

            out_drift = io.StringIO()
            with contextlib.redirect_stdout(out_drift):
                rc_drift = main([
                    "drift",
                    "--source",
                    str(staging),
                    "--target",
                    str(prod),
                    "--schema",
                    str(s2),
                    "--json",
                ])
            self.assertEqual(rc_drift, 1)
            payload = json.loads(out_drift.getvalue())
            self.assertEqual(payload["missing_in_target"], ["API_URL"])

            out_sdiff = io.StringIO()
            with contextlib.redirect_stdout(out_sdiff):
                rc_sdiff = main(["schema-diff", "--old", str(s1), "--new", str(s2), "--json"])
            self.assertEqual(rc_sdiff, 1)
            sd_payload = json.loads(out_sdiff.getvalue())
            self.assertFalse(sd_payload["compatible"])
            self.assertEqual(sd_payload["breaking"], 1)

    def test_markdown_format_escaping_and_redaction(self) -> None:
        from envguard.cli import _format_markdown
        from envguard.parser import Finding

        # Verify pipe and newline escaping in Markdown table cells.
        rendered = _format_markdown(
            [
                (
                    "dir/a|b.env",
                    [
                        Finding(
                            code="TEST_CODE",
                            severity="warning",
                            message="line 1\nline 2 | pipe",
                            line=3,
                        )
                    ],
                )
            ]
        )
        self.assertIn("| File | Severity | Line | Code | Message |", rendered)
        self.assertIn(r"dir/a\|b.env", rendered)
        self.assertIn(r"line 1<br>line 2 \| pipe", rendered)

        # Clean input renders "No issues found."
        self.assertEqual(_format_markdown([(".env", [])]), "No issues found.")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env_file = root / ".env"
            example_file = root / ".env.example"
            secret = "".join(["gh", "p_", "MarkdownLeakCheckSecret123456"])
            env_file.write_text(f"GH_TOKEN={secret}\n", encoding="utf-8")
            example_file.write_text("DATABASE_URL=placeholder\n", encoding="utf-8")

            for argv in (
                ["check", "--env", str(env_file), "--example", str(example_file), "--format", "markdown", "--mask-mode", "partial"],
                ["diff", "--env", str(env_file), "--example", str(example_file), "--format", "markdown"],
                ["drift", "--source", str(example_file), "--target", str(env_file), "--format", "markdown"],
                ["scan-secrets", str(env_file), "--format", "markdown", "--mask-mode", "partial"],
            ):
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = main(argv)
                self.assertEqual(rc, 1)
                combined = out.getvalue() + err.getvalue()
                self.assertIn("| File | Severity | Line | Code | Message |", combined)
                self.assertNotIn(secret, combined)
                self.assertNotIn(secret[:8], combined)
                self.assertNotIn(secret[-8:], combined)


if __name__ == "__main__":
    unittest.main()
