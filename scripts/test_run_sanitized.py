#!/usr/bin/env python3
"""Offline tests for live sanitized progress, leak canaries, and summaries."""

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
WRAPPER = SCRIPT_DIR / "run-sanitized.sh"
MARKER = "NEXUS_LEAK_CANARY_DO_NOT_LOG_98765"


class RunSanitizedTests(unittest.TestCase):
    def run_step(self, step, command, *, profile="generic", interval="0.2", log_root=None,
                 extra_env=None):
        env = os.environ.copy()
        env.update(
            {
                "NEXUS_PRIVATE_LOG_DIR": str(log_root),
                "NEXUS_PROGRESS_INTERVAL_SECONDS": interval,
                "NEXUS_STEP_PROFILE": profile,
            }
        )
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [str(WRAPPER), step, "--", *command],
            env=env, capture_output=True, text=True, timeout=30,
        )

    def test_live_start_progress_end_and_no_raw_leak(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_root = Path(tmp) / "logs"
            code = (
                "import sys,time; "
                f"print('{MARKER}'); print('{MARKER}', file=sys.stderr); "
                "print('source=/private/Nexus/src/lib.rs'); "
                "print('-----BEGIN PRIVATE KEY-----'); "
                "print('credential=not-for-public'); print('-----END PRIVATE KEY-----'); "
                "time.sleep(0.75)"
            )
            result = self.run_step("fixture", [sys.executable, "-c", code], log_root=log_root)
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 0, output)
            self.assertIn("step=fixture phase=start profile=generic", output)
            self.assertIn("step=fixture phase=running elapsed_s=", output)
            self.assertIn("step=fixture phase=end status=PASS exit=0", output)
            for forbidden in (MARKER, "/private/Nexus", "PRIVATE KEY", "credential="):
                self.assertNotIn(forbidden, output)
            log_file = log_root / "fixture.log"
            self.assertTrue(log_file.is_file())
            self.assertEqual(stat.S_IMODE(log_file.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(log_root.stat().st_mode), 0o700)

    def test_failure_path_preserves_exit_and_hides_marker(self):
        with tempfile.TemporaryDirectory() as tmp:
            code = (
                "import sys; print('NEXUS_LEAK_CANARY_FAIL', file=sys.stderr); "
                "print('error: secret source', file=sys.stderr); raise SystemExit(7)"
            )
            result = self.run_step("fixture-fail", [sys.executable, "-c", code],
                                   log_root=Path(tmp) / "logs")
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 7, output)
            self.assertIn("phase=end status=FAIL exit=7", output)
            self.assertIn("reason=command_failed", output)
            self.assertNotIn("NEXUS_LEAK_CANARY_FAIL", output)

    def test_clippy_structured_diagnostic_emits_only_code_and_level(self):
        diagnostic = {
            "reason": "compiler-message",
            "package_id": "private-package 0.1.0",
            "manifest_path": "/private/Nexus/Cargo.toml",
            "target": {"src_path": "/private/Nexus/src/lib.rs"},
            "message": {
                "level": "error",
                "code": {"code": "clippy::items_after_test_module"},
                "message": "secret source snippet",
                "rendered": f"{MARKER} /private/Nexus/src/lib.rs",
                "spans": [{"file_name": "/private/Nexus/src/lib.rs"}],
            },
        }
        code = (
            "import json,sys; print(json.dumps(" + repr(diagnostic) + ")); "
            f"print('{MARKER}', file=sys.stderr); raise SystemExit(1)"
        )
        with tempfile.TemporaryDirectory() as tmp:
            result = self.run_step("rust-clippy", [sys.executable, "-c", code],
                                   profile="clippy", log_root=Path(tmp) / "logs")
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 1, output)
            self.assertIn(
                "event=rust_diagnostic tool=clippy level=error "
                "code=clippy::items_after_test_module", output
            )
            self.assertIn("event=rust_summary tool=clippy errors=1 warnings=0 lints=1", output)
            self.assertIn("reason=clippy_diagnostics_found", output)
            for forbidden in (MARKER, "private-package", "/private/Nexus", "secret source"):
                self.assertNotIn(forbidden, output)

    def test_rust_test_aggregates_counts_without_names(self):
        code = (
            "print('test private_should_not_publish ... ok'); "
            "print('test result: ok. 16 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.1s'); "
            "print('test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.2s')"
        )
        with tempfile.TemporaryDirectory() as tmp:
            result = self.run_step("rust-test", [sys.executable, "-c", code],
                                   profile="rust-test", log_root=Path(tmp) / "logs")
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 0, output)
            self.assertIn(
                "test_summary profile=rust-test suites=2 passed=19 failed=0 ignored=0", output
            )
            self.assertNotIn("private_should_not_publish", output)

    def test_structured_profile_only_forwards_allowlisted_safe_status(self):
        code = (
            "print('status=FAIL reason=no_full_passing_exact_sha_ci_run run_id=123'); "
            f"print('status=PASS check=leak {MARKER}')"
        )
        with tempfile.TemporaryDirectory() as tmp:
            result = self.run_step("exact-ci-gate", [sys.executable, "-c", code],
                                   profile="structured", log_root=Path(tmp) / "logs")
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 0, output)
            self.assertIn(
                "event=structured status=FAIL reason=no_full_passing_exact_sha_ci_run run_id=123",
                output,
            )
            self.assertNotIn(MARKER, output)

    def test_structured_accepts_release_evidence_digest_fields(self):
        d1, d2 = "sha256:" + "a" * 64, "sha256:" + "b" * 64
        d3 = "sha256:" + "c" * 64
        line = (
            f"status=PASS check=version_manifest_published version=0.1.2 "
            f"digest={d1} amd64_digest={d2} arm64_digest={d3}"
        )
        with tempfile.TemporaryDirectory() as tmp:
            result = self.run_step(
                "publish-release", [sys.executable, "-c", f"print({line!r})"],
                profile="structured", log_root=Path(tmp) / "logs",
            )
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 0, output)
            self.assertIn(f"event=structured {line}", output)

            bad = f"status=PASS check=version_manifest_published digest={d1} amd64_digest=not-a-digest"
            result = self.run_step(
                "publish-release", [sys.executable, "-c", f"print({bad!r})"],
                profile="structured", log_root=Path(tmp) / "logs",
            )
            self.assertNotIn("not-a-digest", result.stdout + result.stderr)

    def test_audit_summaries_emit_aggregate_counts(self):
        npm = json.dumps(
            {"metadata": {"vulnerabilities": {"info": 0, "low": 0, "moderate": 0,
                                               "high": 0, "critical": 0, "total": 0}}}
        )
        cargo = json.dumps(
            {"vulnerabilities": {"found": False, "count": 0, "list": []},
             "warnings": {"unmaintained": [], "unsound": [], "yanked": [], "notice": []}}
        )
        with tempfile.TemporaryDirectory() as tmp:
            log_root = Path(tmp) / "logs"
            result = self.run_step("web-audit", [sys.executable, "-c", f"print({npm!r})"],
                                   profile="web-audit", log_root=log_root)
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertIn(
                "audit_summary profile=web-audit info=0 low=0 moderate=0 high=0 critical=0 total=0",
                result.stdout,
            )
            result = self.run_step("rust-audit", [sys.executable, "-c", f"print({cargo!r})"],
                                   profile="cargo-audit", log_root=log_root)
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertIn(
                "audit_summary profile=cargo-audit vulnerabilities=0 warnings=0",
                result.stdout,
            )

    def test_docker_phase_progress_and_web_lint_summary(self):
        code = (
            "print('#11 [rust-builder 2/6] RUN secret /private/Nexus/Dockerfile'); "
            "print('#12 [runtime 1/5] COPY secret /app'); "
            "print('#9 [internal] load secret')"
        )
        with tempfile.TemporaryDirectory() as tmp:
            result = self.run_step(
                "build-nexus-amd64", [sys.executable, "-c", code],
                profile="docker-build", log_root=Path(tmp) / "logs",
                extra_env={"NEXUS_STEP_ARCH": "amd64"},
            )
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 0, output)
            self.assertIn(
                "event=docker_phase arch=amd64 stage=rust_binary step=2/6", output
            )
            self.assertIn(
                "event=docker_phase arch=amd64 stage=runtime_image step=1/5", output
            )
            self.assertIn("event=docker_summary arch=amd64 phases=2", output)
            self.assertNotIn("secret", output)
            self.assertNotIn("/private/Nexus", output)

        lint = "print('\\u2716 3 problems (2 errors, 1 warnings)')"
        with tempfile.TemporaryDirectory() as tmp:
            result = self.run_step(
                "web-lint", [sys.executable, "-c", lint],
                profile="web-lint", log_root=Path(tmp) / "logs",
            )
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertIn(
                "event=lint_summary profile=web-lint errors=2 warnings=1", result.stdout
            )

    def test_architecture_profile_emits_only_exact_safe_summary(self):
        passing = (
            "check-architecture self-test: PASS (positive + 3 negative suites verified)\n"
            "check-architecture: PASS (0 cycles, 0 forbidden edges, "
            "public entrypoints verified, all files <= 800 lines)\n"
            f"{MARKER} /private/Nexus/src/lib.rs\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            result = self.run_step(
                "architecture", [sys.executable, "-c", f"print({passing!r}, end='')"],
                profile="architecture", log_root=Path(tmp) / "logs",
            )
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 0, output)
            self.assertIn("event=architecture_self_test status=PASS", output)
            self.assertIn("event=architecture_guard status=PASS", output)
            self.assertIn(
                "architecture_summary status=PASS self_test=pass guard=pass", output
            )
            self.assertNotIn(MARKER, output)
            self.assertNotIn("/private/Nexus", output)

        failing = (
            "check-architecture self-test: PASS (positive + 3 negative suites verified)\n"
            f"FAIL: Web feature cycle: secret /private/Nexus {MARKER}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            result = self.run_step(
                "architecture",
                [sys.executable, "-c", f"import sys; print({failing!r}, end=''); sys.exit(1)"],
                profile="architecture", log_root=Path(tmp) / "logs",
            )
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 1, output)
            self.assertIn("reason=architecture_guard_failed", output)
            self.assertIn("architecture_summary status=FAIL self_test=pass guard=fail", output)
            self.assertNotIn(MARKER, output)
            self.assertNotIn("/private/Nexus", output)

        missing_marker = "check-architecture: PASS (0 cycles, 0 forbidden edges, public entrypoints verified, all files <= 800 lines)\n"
        with tempfile.TemporaryDirectory() as tmp:
            result = self.run_step(
                "architecture",
                [sys.executable, "-c", f"print({missing_marker!r}, end='')"],
                profile="architecture", log_root=Path(tmp) / "logs",
            )
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 1, output)
            self.assertIn("reason=architecture_guard_unparseable", output)

    def test_structured_profile_rejects_untrusted_values_and_injected_tokens(self):
        leaked = (
            "status=PASS check=SECRETTOKEN\n"
            "status=PASS reason=looksLikeSecret123\n"
            "status=PASS version=../../private\n"
            "status=PASS digest=sha256:deadbeef\n"
            "status=PASS check=ok reason=ok\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            result = self.run_step(
                "architecture", [sys.executable, "-c", f"print({leaked!r}, end='')"],
                profile="structured", log_root=Path(tmp) / "logs",
            )
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 0, output)
            self.assertIn(
                "event=structured status=PASS check=ok reason=ok", output
            )
            for forbidden in ("SECRETTOKEN", "looksLikeSecret123", "../../private", "deadbeef"):
                self.assertNotIn(forbidden, output)

    def test_audit_counts_fail_closed_even_if_command_exits_zero(self):
        npm = json.dumps(
            {"metadata": {"vulnerabilities": {"info": 0, "low": 0, "moderate": 0,
                                               "high": 1, "critical": 0, "total": 1}}}
        )
        cargo = json.dumps(
            {"vulnerabilities": {"found": True, "count": 1, "list": []},
             "warnings": {"unsound": [], "unmaintained": [], "yanked": [], "notice": []}}
        )
        with tempfile.TemporaryDirectory() as tmp:
            log_root = Path(tmp) / "logs"
            result = self.run_step("web-audit", [sys.executable, "-c", f"print({npm!r})"],
                                   profile="web-audit", log_root=log_root)
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn("reason=npm_audit_vulnerabilities_found", result.stdout)
            result = self.run_step("rust-audit", [sys.executable, "-c", f"print({cargo!r})"],
                                   profile="cargo-audit", log_root=log_root)
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn("reason=cargo_audit_vulnerabilities_found", result.stdout)

    def test_canary_test_entrypoint(self):
        result = subprocess.run(
            [str(WRAPPER), "--canary-test"],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("step=canary-test status=PASS marker_leaked=false", result.stdout)
        self.assertNotIn("NEXUS_LEAK_CANARY", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
