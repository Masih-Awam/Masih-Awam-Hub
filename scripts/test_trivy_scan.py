#!/usr/bin/env python3
"""Offline regression tests for the shared Trivy report helper."""

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
HELPER = SCRIPT_DIR / "trivy_scan.py"
sys.path.insert(0, str(SCRIPT_DIR))

import trivy_scan  # noqa: E402

IMAGE = "local/nexus:amd64"
MARKER = "NEXUS_LEAK_CANARY_TRIVY_DO_NOT_LOG"


def report(vulnerabilities=None, *, artifact=IMAGE, artifact_type="container_image",
           schema=2, results=None):
    if results is None:
        results = [
            {
                "Target": f"{IMAGE} (debian 13.1)",
                "Class": "os-pkgs",
                "Type": "debian",
                "Vulnerabilities": vulnerabilities or [],
            }
        ]
    return {
        "SchemaVersion": schema,
        "ArtifactName": artifact,
        "ArtifactType": artifact_type,
        "Results": results,
    }


FAKE_DOCKER = """#!/usr/bin/env python3
import os, sys
args = sys.argv[1:]
mount = None
for i, value in enumerate(args):
    if value == "-v" and i + 1 < len(args):
        host, _, rest = args[i + 1].partition(":")
        if rest.startswith("/out"):
            mount = host
if mount is None:
    print("missing output mount", file=sys.stderr)
    raise SystemExit(2)
report_path = os.path.join(mount, "report.json")
mode = os.environ.get("FAKE_DOCKER_MODE", "valid")
marker = os.environ.get("FAKE_DOCKER_MARKER", "")
payload = os.environ.get("FAKE_DOCKER_PAYLOAD", "")
if marker:
    print(f"noise {marker} /private/path/source.rs", file=sys.stderr)
    print(f"stdout noise {marker}", flush=True)
if mode == "missing":
    try:
        os.unlink(report_path)
    except FileNotFoundError:
        pass
elif mode == "empty":
    open(report_path, "wb").close()
elif mode == "malformed":
    with open(report_path, "w", encoding="utf-8") as handle:
        handle.write("{not-json " + marker)
elif mode == "exit":
    print("Cannot connect to the Docker daemon " + marker, file=sys.stderr)
    raise SystemExit(int(os.environ.get("FAKE_DOCKER_EXIT", "125")))
elif mode == "timeout":
    print("context deadline exceeded " + marker, file=sys.stderr)
    raise SystemExit(1)
else:
    with open(report_path, "w", encoding="utf-8") as handle:
        handle.write(payload)
"""


class TrivyReportTests(unittest.TestCase):
    def test_noisy_stderr_and_stdout_with_valid_json_report(self):
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as log_root:
            fake = Path(tmp) / "docker"
            fake.write_text(FAKE_DOCKER, encoding="utf-8")
            fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
            env = os.environ.copy()
            env.update(
                {
                    "PATH": f"{tmp}:{env.get('PATH', '')}",
                    "TRIVY_IMAGE": "aquasec/trivy:test",
                    "NEXUS_PRIVATE_LOG_DIR": log_root,
                    "NEXUS_PROGRESS_INTERVAL_SECONDS": "0.2",
                    "FAKE_DOCKER_MODE": "valid",
                    "FAKE_DOCKER_MARKER": MARKER,
                    "FAKE_DOCKER_PAYLOAD": json.dumps(report()),
                }
            )
            result = subprocess.run(
                [sys.executable, str(HELPER), "--step", "trivy-amd64", "--arch", "amd64",
                 "--image", IMAGE],
                env=env, capture_output=True, text=True, timeout=20,
            )
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 0, output)
            self.assertIn("phase=start", result.stdout)
            self.assertIn("critical=0 fixable_high=0 unfixed_high=0 results=1", result.stdout)
            self.assertIn("phase=end status=PASS exit=0", result.stdout)
            self.assertNotIn(MARKER, output)
            self.assertEqual(list(Path(log_root).iterdir()), [])

    def test_missing_empty_and_malformed_reports_fail_closed_and_cleanup(self):
        expectations = {
            "missing": "reason=trivy_report_missing",
            "empty": "reason=trivy_report_empty",
            "malformed": "reason=trivy_report_invalid_json",
        }
        for mode, reason in expectations.items():
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as log_root:
                fake = Path(tmp) / "docker"
                fake.write_text(FAKE_DOCKER, encoding="utf-8")
                fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
                env = os.environ.copy()
                env.update(
                    {
                        "PATH": f"{tmp}:{env.get('PATH', '')}",
                        "TRIVY_IMAGE": "aquasec/trivy:test",
                        "NEXUS_PRIVATE_LOG_DIR": log_root,
                        "FAKE_DOCKER_MODE": mode,
                        "FAKE_DOCKER_MARKER": MARKER,
                    }
                )
                result = subprocess.run(
                    [sys.executable, str(HELPER), "--step", "trivy-amd64", "--arch", "amd64",
                     "--image", IMAGE],
                    env=env, capture_output=True, text=True, timeout=20,
                )
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn("phase=end status=FAIL exit=1", result.stdout)
                self.assertIn(reason, result.stdout)
                self.assertNotIn(MARKER, result.stdout + result.stderr)
                self.assertEqual(list(Path(log_root).iterdir()), [])

    def test_scanner_failure_preserves_exit_and_classifies_without_leaking(self):
        cases = [
            ("exit", "125", "container_runtime_unavailable"),
            ("timeout", "1", "scanner_timeout"),
        ]
        for mode, expected_exit, category in cases:
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as log_root:
                fake = Path(tmp) / "docker"
                fake.write_text(FAKE_DOCKER, encoding="utf-8")
                fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
                env = os.environ.copy()
                env.update(
                    {
                        "PATH": f"{tmp}:{env.get('PATH', '')}",
                        "TRIVY_IMAGE": "aquasec/trivy:test",
                        "NEXUS_PRIVATE_LOG_DIR": log_root,
                        "NEXUS_PROGRESS_INTERVAL_SECONDS": "0.2",
                        "FAKE_DOCKER_MODE": mode,
                        "FAKE_DOCKER_EXIT": expected_exit,
                        "FAKE_DOCKER_MARKER": MARKER,
                    }
                )
                result = subprocess.run(
                    [sys.executable, str(HELPER), "--step", "trivy-amd64", "--arch", "amd64",
                     "--image", IMAGE],
                    env=env, capture_output=True, text=True, timeout=20,
                )
                self.assertEqual(result.returncode, int(expected_exit), result.stdout)
                self.assertIn("reason=trivy_scanner_failed", result.stdout)
                self.assertIn(f"category={category}", result.stdout)
                self.assertNotIn(MARKER, result.stdout + result.stderr)
                self.assertEqual(list(Path(log_root).iterdir()), [])

    def test_policy_critical_fixable_and_unfixed_high(self):
        cases = [
            ("critical", [{"Severity": "CRITICAL"}], 1, "FAIL", "critical=1"),
            (
                "fixable",
                [{"Severity": "HIGH", "FixedVersion": "1.2.3"}],
                1,
                "FAIL",
                "fixable_high=1",
            ),
            (
                "unfixed",
                [{"Severity": "HIGH", "FixedVersion": ""}],
                0,
                "PASS",
                "unfixed_high=1",
            ),
            (
                "unfixed_missing_field",
                [{"Severity": "HIGH"}],
                0,
                "PASS",
                "unfixed_high=1",
            ),
        ]
        for name, vulns, expected_rc, expected_status, expected_counts in cases:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as log_root:
                fake = Path(tmp) / "docker"
                fake.write_text(FAKE_DOCKER, encoding="utf-8")
                fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
                env = os.environ.copy()
                env.update(
                    {
                        "PATH": f"{tmp}:{env.get('PATH', '')}",
                        "TRIVY_IMAGE": "aquasec/trivy:test",
                        "NEXUS_PRIVATE_LOG_DIR": log_root,
                        "FAKE_DOCKER_MODE": "valid",
                        "FAKE_DOCKER_PAYLOAD": json.dumps(report(vulns)),
                        "FAKE_DOCKER_MARKER": MARKER,
                    }
                )
                result = subprocess.run(
                    [sys.executable, str(HELPER), "--step", "trivy-amd64", "--arch", "amd64",
                     "--image", IMAGE],
                    env=env, capture_output=True, text=True, timeout=20,
                )
                self.assertEqual(result.returncode, expected_rc, result.stdout)
                self.assertIn(expected_counts, result.stdout)
                self.assertIn(f"phase=end status={expected_status}", result.stdout)
                if expected_rc == 1:
                    self.assertIn("reason=trivy_policy_violation", result.stdout)
                self.assertNotIn(MARKER, result.stdout + result.stderr)
                self.assertEqual(list(Path(log_root).iterdir()), [])

    def test_evaluate_report_rejects_wrong_target_schema_and_severity(self):
        with self.assertRaises(trivy_scan.ReportError) as ctx:
            trivy_scan.evaluate_report(report(artifact="local/nexus:arm64"), IMAGE)
        self.assertEqual(ctx.exception.reason, "trivy_report_target_mismatch")

        with self.assertRaises(trivy_scan.ReportError) as ctx:
            trivy_scan.evaluate_report(report(results=[]), IMAGE)
        self.assertEqual(ctx.exception.reason, "trivy_report_results_empty")

        with self.assertRaises(trivy_scan.ReportError) as ctx:
            trivy_scan.evaluate_report(report([{"Severity": "SEVERE"}]), IMAGE)
        self.assertEqual(ctx.exception.reason, "trivy_report_schema_invalid")

        with self.assertRaises(trivy_scan.ReportError) as ctx:
            trivy_scan.evaluate_report(report(schema=1), IMAGE)
        self.assertEqual(ctx.exception.reason, "trivy_report_schema_invalid")


if __name__ == "__main__":
    unittest.main()
