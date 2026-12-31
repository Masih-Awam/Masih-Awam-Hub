#!/usr/bin/env python3
"""Offline structural and syntax checks for public Hub workflows."""

import os
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parent
sys.path.insert(0, str(SCRIPT_DIR))

import release_ci_evidence as rce  # noqa: E402

CI = ROOT / ".github/workflows/ci.yml"
RELEASE = ROOT / ".github/workflows/release.yml"


class WorkflowTests(unittest.TestCase):
    def test_manual_only_no_public_cache_or_artifacts_and_full_sha_action_pins(self):
        for path in (CI, RELEASE):
            text = path.read_text(encoding="utf-8")
            with self.subTest(path=path.name):
                self.assertRegex(text, r"(?m)^on:\n  workflow_dispatch:")
                self.assertNotRegex(text, r"(?m)^  (?:push|pull_request|schedule|release|workflow_run|tag):")
                self.assertNotIn("cancel-in-progress: true", text)
                self.assertNotIn("type=gha", text)
                self.assertNotIn("actions/cache", text)
                self.assertNotIn("actions/upload-artifact", text)
                self.assertNotIn("github.event.pull_request", text)
                uses = re.findall(r"(?m)^\s*uses:\s*([^\s#]+)", text)
                self.assertTrue(uses)
                for ref in uses:
                    self.assertRegex(ref, r"@[0-9a-f]{40}$", ref)
        ci = CI.read_text(encoding="utf-8")
        self.assertIn("package-manager-cache: false", ci)
        self.assertNotIn("concurrency:", ci)
        self.assertIn("persist-credentials: false", ci)
        release = RELEASE.read_text(encoding="utf-8")
        self.assertIn("group: nexus-release", release)
        self.assertIn("persist-credentials: false", release)
        self.assertGreaterEqual(release.count("persist-credentials: false"), 5)

    def test_ci_required_steps_match_evidence_contract_and_include_arch_guard(self):
        ci = CI.read_text(encoding="utf-8")
        for job, steps in rce.REQUIRED_STEPS.items():
            for step in steps:
                with self.subTest(job=job, step=step):
                    self.assertIn(f"- name: {step}", ci)
        self.assertIn(
            "./scripts/run-sanitized.sh architecture-guard -- "
            "bash -c 'cd nexus && node scripts/check-architecture.mjs --self-test "
            "&& node scripts/check-architecture.mjs'",
            ci,
        )
        self.assertIn("NEXUS_STEP_PROFILE: architecture", ci)

    def test_release_uses_digest_bound_helpers_and_env_not_shell_interpolation(self):
        release = RELEASE.read_text(encoding="utf-8")
        for needle in (
            "python3 scripts/release_registry.py plan",
            "python3 scripts/release_registry.py stage",
            "python3 scripts/release_registry.py pull-resume",
            "python3 scripts/release_registry.py publish",
            "python3 scripts/release_cleanup.py",
            "resume_amd64_digest: ${{ steps.plan.outputs.resume_amd64_digest }}",
            "resume_arm64_digest: ${{ steps.plan.outputs.resume_arm64_digest }}",
            "AMD64_DIGEST: ${{ needs.stage-amd64.outputs.digest }}",
            "ARM64_DIGEST: ${{ needs.stage-arm64.outputs.digest }}",
            "resume_digest:",
            "resume_amd64_digest:",
            "resume_arm64_digest:",
            "RESUME_DIGEST: ${{ inputs.resume_digest }}",
            "RESUME_AMD64_DIGEST: ${{ inputs.resume_amd64_digest }}",
            "RESUME_ARM64_DIGEST: ${{ inputs.resume_arm64_digest }}",
            "--resume-digest",
            "--resume-amd64-digest",
            "--resume-arm64-digest",
        ):
            self.assertIn(needle, release)
        self.assertEqual(release.count("python3 scripts/release_registry.py pull-resume"), 2)
        self.assertEqual(release.count("if: needs.preflight.outputs.resume == 'true'"), 2)
        self.assertEqual(release.count("if: needs.preflight.outputs.resume != 'true'"), 4)
        self.assertIn(
            "needs.stage-amd64.result == 'success' && needs.stage-arm64.result == 'success'",
            release,
        )
        lines = release.splitlines()
        in_run_block = False
        run_indent = 0
        for line in lines:
            stripped = line.lstrip()
            indent = len(line) - len(stripped)
            if stripped.startswith("run: |"):
                in_run_block = True
                run_indent = indent
                continue
            if in_run_block:
                if stripped and indent <= run_indent:
                    in_run_block = False
                else:
                    self.assertNotIn("${{", line, f"unsafe interpolation in run block: {line}")
                    continue
        for needle in ("debug_logging_enabled", "DOCKER_BUILD_RECORD_UPLOAD", "BUILDX_NO_DEFAULT_ATTESTATIONS"):
            self.assertIn(needle, release)
            self.assertIn(needle, CI.read_text(encoding="utf-8"))

    def test_actionlint_when_available(self):
        binary = os.environ.get("ACTIONLINT_BIN") or shutil.which("actionlint")
        if not binary:
            self.skipTest("actionlint not available on PATH")
        result = subprocess.run(
            [binary, "-no-color", str(CI), str(RELEASE)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
