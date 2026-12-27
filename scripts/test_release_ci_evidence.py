#!/usr/bin/env python3
"""Offline/mocked tests for reuse of verified Nexus CI evidence on release-only changes."""

import contextlib
import io
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import release_ci_evidence as rce  # noqa: E402

NEXUS_A = "7e938f0f06c533ab123f2d903d05b5ad603ca47d"
NEXUS_B = "1111111111111111111111111111111111111111"
API_BASE = "https://api.github.test"


class GitRepo:
    def __init__(self, path):
        self.path = Path(path)
        self.git("init", "-q")
        self.git("config", "user.email", "test@example.test")
        self.git("config", "user.name", "Test User")
        self.git("checkout", "-q", "-b", "main")

    def git(self, *args):
        result = subprocess.run(
            ["git", "-C", str(self.path), *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=True,
        )
        return result.stdout.strip()

    def write(self, relative, content):
        target = self.path / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")

    def commit(self, message, gitlinks):
        self.git("add", "-A")
        for name, sha in gitlinks.items():
            self.git("update-index", "--add", "--cacheinfo", f"160000,{sha},{name}")
        self.git("commit", "-q", "-m", message)
        return self.git("rev-parse", "HEAD")


def base_repo(tmp, nexus_sha=NEXUS_A):
    repo = GitRepo(tmp)
    repo.write(".github/workflows/ci.yml", "name: ci-base\n")
    repo.write(".github/workflows/release.yml", "name: release-base\n")
    repo.write(".github/workflows/release.yml", "name: release-base\n")
    repo.write("scripts/run_sanitized.py", "# sanitizer base\n")
    repo.write("scripts/test_run_sanitized.py", "# sanitizer test base\n")
    repo.write("scripts/trivy_scan.py", "# trivy base\n")
    repo.write("scripts/ghcr_bootstrap.py", "# bootstrap base\n")
    repo.write("scripts/test_ghcr_bootstrap.py", "# bootstrap test base\n")
    repo.write("scripts/release_version.py", "# version base\n")
    repo.write("scripts/test_release_version.py", "# version test base\n")
    repo.write("README.md", "base\n")
    base = repo.commit("base", {"nexus": nexus_sha})
    return repo, base


def apply_release_only(repo, nexus_sha=NEXUS_A):
    repo.write(".github/workflows/release.yml", "name: release-changed\n")
    repo.write("scripts/ghcr_bootstrap.py", "# bootstrap changed\n")
    repo.write("scripts/test_ghcr_bootstrap.py", "# bootstrap test changed\n")
    repo.write("scripts/release_version.py", "# version changed\n")
    repo.write("scripts/test_release_version.py", "# version test changed\n")
    repo.write("README.md", "changed\n")
    repo.write("scripts/release_ci_evidence.py", "# helper added\n")
    repo.write("scripts/test_release_ci_evidence.py", "# helper test added\n")
    return repo.commit("release-only candidate", {"nexus": nexus_sha})


def run_fixture(run_id, sha, **overrides):
    run = {
        "id": run_id,
        "name": rce.WORKFLOW_NAME,
        "path": rce.WORKFLOW_PATH,
        "event": "workflow_dispatch",
        "status": "completed",
        "conclusion": "success",
        "head_sha": sha,
        "head_branch": "main",
        "created_at": "2026-12-27T12:45:43Z",
        "repository": {"full_name": rce.DEFAULT_REPO},
    }
    run.update(overrides)
    return run


def job_fixture(name, **overrides):
    job = {"name": name, "status": "completed", "conclusion": "success"}
    job.update(overrides)
    return job


def jobs_fixture():
    return [job_fixture(name) for name in sorted(rce.EXPECTED_JOBS)]


class FakeApi:
    def __init__(self, runs, jobs=None, *, runs_status=200, jobs_status=200):
        self.runs = runs
        self.jobs = {int(key): value for key, value in (jobs or {}).items()}
        self.runs_status = runs_status
        self.jobs_status = jobs_status
        self.calls = []

    def __call__(self, url, token):
        self.calls.append((url, token))
        if "/actions/workflows/ci.yml/runs" in url:
            if self.runs_status != 200:
                return rce.ApiResponse(self.runs_status, None)
            return rce.ApiResponse(200, {"workflow_runs": self.runs})
        match = re.search(r"/actions/runs/(\d+)/jobs", url)
        if match:
            if self.jobs_status != 200:
                return rce.ApiResponse(self.jobs_status, None)
            return rce.ApiResponse(200, {"jobs": self.jobs.get(int(match.group(1)), [])})
        raise AssertionError(f"unexpected API URL: {url}")


class ReleaseCiEvidenceTests(unittest.TestCase):
    def verify(self, repo, hub_sha, api, *, nexus_sha=NEXUS_A, git_runner=None):
        return rce.verify_ci_evidence(
            api_get=api,
            git_runner=git_runner or rce.run_git,
            repo_dir=str(repo.path),
            repo=rce.DEFAULT_REPO,
            api_base=API_BASE,
            hub_sha=hub_sha,
            nexus_sha=nexus_sha,
            token="test-token",
        )

    def test_release_only_ancestor_evidence_reused_and_cli_output_is_safe(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo, base = base_repo(tmp)
            candidate = apply_release_only(repo)
            api = FakeApi([run_fixture(52110577289, base)], {"52110577289": jobs_fixture()})
            result = self.verify(repo, candidate, api)
            self.assertTrue(result.ok, result.reason)
            self.assertEqual(result.run_id, 52110577289)
            self.assertEqual(result.run_sha, base)
            self.assertEqual(
                result.changed_paths,
                sorted(
                    [
                        ".github/workflows/release.yml",
                        "README.md",
                        "scripts/ghcr_bootstrap.py",
                        "scripts/test_ghcr_bootstrap.py",
                        "scripts/release_version.py",
                        "scripts/test_release_version.py",
                        "scripts/release_ci_evidence.py",
                        "scripts/test_release_ci_evidence.py",
                    ]
                ),
            )
            self.assertTrue(set(result.changed_paths).issubset(rce.RELEASE_ONLY_PATHS))

            api = FakeApi([run_fixture(52110577289, base)], {"52110577289": jobs_fixture()})
            out = io.StringIO()
            with contextlib.redirect_stdout(out), mock.patch.dict(
                os.environ, {"GITHUB_TOKEN": "test-token"}, clear=False
            ):
                code = rce.main(
                    [
                        "--hub-sha", candidate,
                        "--nexus-sha", NEXUS_A,
                        "--repo-dir", str(repo.path),
                        "--api-base", API_BASE,
                    ],
                    api_get=api,
                    git_runner=rce.run_git,
                )
            self.assertEqual(code, 0)
            self.assertIn(
                f"status=PASS check=reused_ci_evidence run_id=52110577289 "
                f"jobs=3 sha={base} pinned_nexus_sha={NEXUS_A}",
                out.getvalue(),
            )

    def test_exact_current_sha_successful_evidence_reused(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo, _base = base_repo(tmp)
            candidate = apply_release_only(repo)
            api = FakeApi([run_fixture(99, candidate)], {"99": jobs_fixture()})
            result = self.verify(repo, candidate, api)
            self.assertTrue(result.ok, result.reason)
            self.assertEqual(result.run_id, 99)
            self.assertEqual(result.run_sha, candidate)
            self.assertEqual(result.changed_paths, [])

    def test_changed_nexus_gitlink_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo, base = base_repo(tmp)
            candidate = apply_release_only(repo, nexus_sha=NEXUS_B)
            api = FakeApi([run_fixture(10, base)], {"10": jobs_fixture()})
            result = self.verify(repo, candidate, api, nexus_sha=NEXUS_B)
            self.assertFalse(result.ok)
            self.assertEqual(result.reason, "nexus_gitlink_mismatch")

    def test_ci_or_shared_script_change_rejected(self):
        for path in (
            ".github/workflows/ci.yml",
            "scripts/run_sanitized.py",
            "scripts/test_run_sanitized.py",
            "scripts/trivy_scan.py",
            "scripts/run-sanitized.sh",
        ):
            with self.subTest(path=path), tempfile.TemporaryDirectory() as tmp:
                repo, base = base_repo(tmp)
                apply_release_only(repo)
                repo.write(path, "changed shared/CI input\n")
                candidate = repo.commit("change disallowed input", {"nexus": NEXUS_A})
                api = FakeApi([run_fixture(11, base)], {"11": jobs_fixture()})
                result = self.verify(repo, candidate, api)
                self.assertFalse(result.ok)
                self.assertEqual(result.reason, "ci_input_changed")

    def test_non_ancestor_run_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo, _base = base_repo(tmp)
            candidate = apply_release_only(repo)
            tree = repo.git("rev-parse", f"{candidate}^{{tree}}")
            orphan = repo.git("commit-tree", tree, "-m", "orphan")
            api = FakeApi([run_fixture(12, orphan)], {"12": jobs_fixture()})
            result = self.verify(repo, candidate, api)
            self.assertFalse(result.ok)
            self.assertEqual(result.reason, "ci_run_not_ancestor")

    def test_failed_incomplete_and_missing_job_runs_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo, base = base_repo(tmp)
            candidate = apply_release_only(repo)
            cases = [
                (
                    "current_failed_overrides_old_success",
                    [
                        run_fixture(21, candidate, conclusion="failure",
                                    created_at="2026-12-27T13:00:00Z"),
                        run_fixture(20, base),
                    ],
                    {"21": jobs_fixture(), "20": jobs_fixture()},
                    "ci_run_not_successful",
                ),
                (
                    "current_incomplete",
                    [run_fixture(22, candidate, status="in_progress", conclusion=None)],
                    {"22": jobs_fixture()},
                    "ci_run_incomplete",
                ),
                (
                    "ancestor_run_failed",
                    [run_fixture(23, base, conclusion="failure")],
                    {"23": jobs_fixture()},
                    "ci_run_not_successful",
                ),
                (
                    "job_failed",
                    [run_fixture(24, base)],
                    {
                        "24": [
                            job_fixture(name, conclusion="failure")
                            if name == sorted(rce.EXPECTED_JOBS)[0]
                            else job_fixture(name)
                            for name in sorted(rce.EXPECTED_JOBS)
                        ]
                    },
                    "ci_jobs_failed",
                ),
                (
                    "job_incomplete",
                    [run_fixture(25, base)],
                    {
                        "25": [
                            job_fixture(name, status="in_progress", conclusion=None)
                            if name == sorted(rce.EXPECTED_JOBS)[0]
                            else job_fixture(name)
                            for name in sorted(rce.EXPECTED_JOBS)
                        ]
                    },
                    "ci_jobs_incomplete",
                ),
                (
                    "job_missing",
                    [run_fixture(26, base)],
                    {"26": jobs_fixture()[:2]},
                    "ci_jobs_missing",
                ),
            ]
            for name, runs, jobs, reason in cases:
                with self.subTest(name=name):
                    api = FakeApi(runs, jobs)
                    result = self.verify(repo, candidate, api)
                    self.assertFalse(result.ok)
                    self.assertEqual(result.reason, reason)

    def test_api_errors_invalid_identity_and_missing_history_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo, base = base_repo(tmp)
            candidate = apply_release_only(repo)
            result = self.verify(repo, candidate, FakeApi([], runs_status=500))
            self.assertEqual(result.reason, "ci_runs_api_error")

            result = self.verify(
                repo, candidate,
                FakeApi([run_fixture(30, base)], {"30": jobs_fixture()}, jobs_status=500),
            )
            self.assertEqual(result.reason, "ci_jobs_api_error")

            result = self.verify(repo, candidate, FakeApi([]))
            self.assertEqual(result.reason, "no_reusable_ci_evidence")

            for bad_run in (
                run_fixture(31, base, name="Other Workflow"),
                run_fixture(31, base, path=".github/workflows/other.yml"),
                run_fixture(31, base, event="push"),
                run_fixture(31, base, head_branch="feature"),
                run_fixture(31, base, repository={"full_name": "other/repo"}),
            ):
                with self.subTest(bad_run=bad_run.get("name")):
                    api = FakeApi([bad_run], {"31": jobs_fixture()})
                    result = self.verify(repo, candidate, api)
                    self.assertEqual(result.reason, "invalid_ci_run_identity")

            missing_sha = "f" * 40
            api = FakeApi([run_fixture(32, missing_sha)], {"32": jobs_fixture()})
            result = self.verify(repo, candidate, api)
            self.assertEqual(result.reason, "ci_evidence_commit_missing")

            def shallow_runner(repo_dir, arguments):
                if arguments == ["rev-parse", "--is-shallow-repository"]:
                    return 0, "true\n", ""
                return rce.run_git(repo_dir, arguments)

            api = FakeApi([run_fixture(33, base)], {"33": jobs_fixture()})
            result = self.verify(
                repo, candidate, api, git_runner=shallow_runner
            )
            self.assertEqual(result.reason, "git_history_shallow")


if __name__ == "__main__":
    unittest.main()
