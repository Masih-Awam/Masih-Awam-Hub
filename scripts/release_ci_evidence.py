#!/usr/bin/env python3
"""Verify reusable Nexus CI evidence for release-only Hub changes.

Accepts a completed successful manual Nexus CI Verification run on the current
Hub SHA or a reachable ancestor only when all three expected jobs succeeded, the
Nexus gitlink is identical, and the full Git tree diff is limited to the exact
release-only allowlist below. Fails closed on missing history, API errors,
invalid run identity, incomplete jobs, non-ancestor runs, or unknown paths.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

DEFAULT_REPO = "Masih-Awam/Masih-Awam-Hub"
WORKFLOW_NAME = "Nexus CI Verification"
WORKFLOW_PATH = ".github/workflows/ci.yml"
QUALITY_JOB = "Static Gates & Tests (Rust + Web)"
RUNTIME_AMD64_JOB = "Native Build, Scan & Runtime (amd64)"
RUNTIME_ARM64_JOB = "Native Build, Scan & Runtime (arm64)"
EXPECTED_JOBS = frozenset({QUALITY_JOB, RUNTIME_AMD64_JOB, RUNTIME_ARM64_JOB})
REQUIRED_STEPS = {
    QUALITY_JOB: frozenset(
        {
            "Enforce trusted ref and required environment secret (fail-closed)",
            "Checkout Hub metadata",
            "Run log-leak canary check",
            "Checkout pinned private Nexus submodule",
            "Detach submodule at exact gitlink SHA",
            "Setup Node.js 24 (explicitly no cache)",
            "Install pinned Rust toolchain (composition only)",
            "Install frontend dependencies deterministically",
            "Frontend audit",
            "Frontend lint",
            "Frontend build",
            "Frontend tests",
            "Architecture guard",
            "Rust format check",
            "Rust clippy (warnings denied)",
            "Rust locked release build",
            "Rust tests",
            "Install cargo-audit",
            "Rust dependency security audit (locked)",
            "Purge private runner-local logs",
        }
    ),
    RUNTIME_AMD64_JOB: frozenset(
        {
            "Enforce trusted ref and required environment secret (fail-closed)",
            "Checkout Hub metadata",
            "Checkout pinned private Nexus submodule",
            "Detach submodule at exact gitlink SHA",
            "Build one native Nexus image (no cache/records/provenance)",
            "Trivy scan exact native image (fixable HIGH/CRITICAL policy)",
            "Native container identity, DB migration, legacy fixture and backup smoke",
            "Purge private runner-local logs",
        }
    ),
    RUNTIME_ARM64_JOB: frozenset(
        {
            "Enforce trusted ref and required environment secret (fail-closed)",
            "Checkout Hub metadata",
            "Checkout pinned private Nexus submodule",
            "Detach submodule at exact gitlink SHA",
            "Build one native Nexus image (no cache/records/provenance)",
            "Trivy scan exact native image (fixable HIGH/CRITICAL policy)",
            "Native container identity, DB migration, legacy fixture and backup smoke",
            "Purge private runner-local logs",
        }
    ),
}
RELEASE_ONLY_PATHS = frozenset(
    {
        ".github/workflows/release.yml",
        "AGENTS.md",
        "scripts/ghcr_bootstrap.py",
        "scripts/test_ghcr_bootstrap.py",
        "scripts/release_version.py",
        "scripts/test_release_version.py",
        "scripts/release_registry.py",
        "scripts/test_release_registry.py",
        "scripts/test_release_registry_integration.py",
        "scripts/release_cleanup.py",
        "scripts/test_release_cleanup.py",
        "README.md",
        "scripts/release_ci_evidence.py",
        "scripts/test_release_ci_evidence.py",
    }
)
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
SUCCESS_CONCLUSIONS = {"success"}
MAX_PAGES = 10


@dataclass
class ApiResponse:
    status: int | None
    data: object = None


@dataclass
class EvidenceResult:
    ok: bool
    reason: str | None = None
    run_id: int | None = None
    run_sha: str | None = None
    changed_paths: list = field(default_factory=list)


def github_get(url, token, timeout=20):
    request = urllib.request.Request(
        url,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read()
            status = response.status
        try:
            data = json.loads(raw) if raw else None
        except json.JSONDecodeError:
            return ApiResponse(status, None)
        return ApiResponse(status, data)
    except urllib.error.HTTPError as exc:
        return ApiResponse(exc.code, None)
    except (urllib.error.URLError, TimeoutError, OSError):
        return ApiResponse(None, None)


def run_git(repo_dir, arguments):
    result = subprocess.run(
        ["git", "-C", str(repo_dir), *arguments],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    return result.returncode, result.stdout, result.stderr


def failure(reason, run_id=None, run_sha=None, changed_paths=None):
    return EvidenceResult(
        False,
        reason,
        run_id,
        run_sha,
        list(changed_paths or []),
    )


def list_ci_runs(api_get, api_base, repo, token):
    runs = []
    for page in range(1, MAX_PAGES + 1):
        url = (
            f"{api_base.rstrip('/')}/repos/{repo}/actions/workflows/ci.yml/runs"
            f"?branch=main&event=workflow_dispatch&per_page=100&page={page}"
        )
        response = api_get(url, token)
        if response.status != 200:
            if response.status in (401, 403):
                return failure("ci_runs_api_denied"), []
            if response.status is None:
                return failure("ci_runs_api_unreachable"), []
            return failure("ci_runs_api_error"), []
        if not isinstance(response.data, dict):
            return failure("ci_runs_invalid_response"), []
        page_runs = response.data.get("workflow_runs")
        if not isinstance(page_runs, list):
            return failure("ci_runs_invalid_response"), []
        runs.extend(page_runs)
        if len(page_runs) < 100:
            return None, runs
    return failure("ci_runs_incomplete"), []


def validate_run_identity(run, repo):
    if not isinstance(run, dict):
        return False
    if not isinstance(run.get("id"), int) or isinstance(run.get("id"), bool):
        return False
    if run.get("id") <= 0:
        return False
    if run.get("name") != WORKFLOW_NAME:
        return False
    if run.get("path") != WORKFLOW_PATH:
        return False
    if run.get("event") != "workflow_dispatch":
        return False
    if run.get("head_branch") != "main":
        return False
    if not isinstance(run.get("head_sha"), str) or not SHA_RE.fullmatch(run["head_sha"]):
        return False
    if run.get("status") not in {
        "completed",
        "in_progress",
        "queued",
        "waiting",
        "requested",
        "pending",
    }:
        return False
    if run.get("status") == "completed" and not isinstance(run.get("conclusion"), str):
        return False
    if not isinstance(run.get("created_at"), str) or not run["created_at"]:
        return False
    try:
        datetime.fromisoformat(run["created_at"].replace("Z", "+00:00"))
    except ValueError:
        return False
    run_attempt = run.get("run_attempt")
    if isinstance(run_attempt, bool) or not isinstance(run_attempt, int) or run_attempt < 1:
        return False
    repository = run.get("repository")
    if not isinstance(repository, dict) or repository.get("full_name") != repo:
        return False
    return True


def list_jobs(api_get, api_base, repo, run_id, token):
    jobs = []
    for page in range(1, MAX_PAGES + 1):
        url = (
            f"{api_base.rstrip('/')}/repos/{repo}/actions/runs/{run_id}/jobs"
            f"?per_page=100&page={page}"
        )
        response = api_get(url, token)
        if response.status != 200:
            if response.status in (401, 403):
                return failure("ci_jobs_api_denied"), []
            if response.status is None:
                return failure("ci_jobs_api_unreachable"), []
            return failure("ci_jobs_api_error"), []
        if not isinstance(response.data, dict):
            return failure("ci_jobs_invalid_response"), []
        page_jobs = response.data.get("jobs")
        if not isinstance(page_jobs, list):
            return failure("ci_jobs_invalid_response"), []
        jobs.extend(page_jobs)
        if len(page_jobs) < 100:
            return None, jobs
    return failure("ci_jobs_incomplete"), []


def validate_jobs(jobs, *, run_id, run_sha, run_attempt):
    if any(
        not isinstance(job, dict)
        or not isinstance(job.get("name"), str)
        or not isinstance(job.get("status"), str)
        for job in jobs
    ):
        return "ci_jobs_invalid_response"
    names = [job["name"] for job in jobs]
    names_set = set(names)
    if EXPECTED_JOBS - names_set:
        return "ci_jobs_missing"
    if names_set - EXPECTED_JOBS:
        return "ci_jobs_unexpected"
    if len(jobs) != len(EXPECTED_JOBS) or len(names_set) != len(names):
        return "ci_jobs_invalid_response"
    for job in jobs:
        if (
            job.get("run_id") != run_id
            or job.get("head_sha") != run_sha
            or job.get("head_branch") != "main"
            or job.get("run_attempt") != run_attempt
        ):
            return "ci_jobs_binding_mismatch"
    if any(job.get("status") != "completed" for job in jobs):
        return "ci_jobs_incomplete"
    if any(job.get("conclusion") not in SUCCESS_CONCLUSIONS for job in jobs):
        return "ci_jobs_failed"
    for job in jobs:
        steps = job.get("steps")
        if not isinstance(steps, list) or any(not isinstance(step, dict) for step in steps):
            return "ci_job_steps_invalid"
        by_name = {}
        for step in steps:
            name = step.get("name")
            if not isinstance(name, str) or not name:
                return "ci_job_steps_invalid"
            by_name.setdefault(name, []).append(step)
        for required in REQUIRED_STEPS[job["name"]]:
            matches = by_name.get(required, [])
            if len(matches) != 1:
                return "ci_job_steps_missing"
            step = matches[0]
            if step.get("status") != "completed":
                return "ci_job_steps_incomplete"
            if step.get("conclusion") not in SUCCESS_CONCLUSIONS:
                return "ci_job_steps_failed"
    return None


def verify_repo_state(repo_dir, hub_sha, nexus_sha, git_runner):
    if not isinstance(hub_sha, str) or not SHA_RE.fullmatch(hub_sha):
        return "invalid_hub_sha"
    if not isinstance(nexus_sha, str) or not SHA_RE.fullmatch(nexus_sha):
        return "invalid_nexus_sha"
    rc, stdout, _ = git_runner(repo_dir, ["rev-parse", "--is-shallow-repository"])
    if rc != 0:
        return "git_history_unreadable"
    if stdout.strip() != "false":
        return "git_history_shallow"
    rc, stdout, _ = git_runner(repo_dir, ["rev-parse", "HEAD"])
    if rc != 0:
        return "git_head_unreadable"
    if stdout.strip() != hub_sha:
        return "hub_head_mismatch"
    return None


def commit_exists(git_runner, repo_dir, sha):
    rc, _stdout, _stderr = git_runner(repo_dir, ["cat-file", "-e", f"{sha}^{{commit}}"])
    return rc == 0


def is_ancestor(git_runner, repo_dir, ancestor, descendant):
    if ancestor == descendant:
        return True, None
    rc, _stdout, _stderr = git_runner(
        repo_dir, ["merge-base", "--is-ancestor", ancestor, descendant]
    )
    if rc == 0:
        return True, None
    if rc == 1:
        return False, None
    return False, "git_ancestry_check_failed"


def tree_gitlink(git_runner, repo_dir, commit, path="nexus"):
    rc, stdout, _stderr = git_runner(repo_dir, ["ls-tree", commit, "--", path])
    if rc != 0:
        return None, "git_tree_read_failed"
    line = stdout.strip()
    if not line:
        return None, "nexus_gitlink_missing"
    parts = line.split()
    if len(parts) < 3 or parts[0] != "160000" or parts[1] != "commit":
        return None, "nexus_gitlink_invalid"
    sha = parts[2]
    if not SHA_RE.fullmatch(sha):
        return None, "nexus_gitlink_invalid"
    return sha, None


def changed_paths_between(git_runner, repo_dir, base_sha, head_sha):
    rc, stdout, _stderr = git_runner(
        repo_dir, ["diff", "--name-only", "--no-renames", base_sha, head_sha]
    )
    if rc != 0:
        return None, "git_diff_failed"
    paths = sorted({line.strip() for line in stdout.splitlines() if line.strip()})
    return paths, None


def verify_ci_evidence(
    *,
    api_get,
    git_runner,
    repo_dir,
    repo,
    api_base,
    hub_sha,
    nexus_sha,
    token,
):
    repo_error = verify_repo_state(repo_dir, hub_sha, nexus_sha, git_runner)
    if repo_error:
        return failure(repo_error)

    api_error, runs = list_ci_runs(api_get, api_base, repo, token)
    if api_error:
        return api_error
    if not runs:
        return failure("no_reusable_ci_evidence")
    if any(not validate_run_identity(run, repo) for run in runs):
        return failure("invalid_ci_run_identity")

    def sort_key(run):
        return (run["created_at"], run["id"])

    ordered = sorted(runs, key=sort_key, reverse=True)
    selected = None
    for run in ordered:
        run_sha = run["head_sha"]
        if not commit_exists(git_runner, repo_dir, run_sha):
            return failure("ci_evidence_commit_missing", run["id"], run_sha)
        ancestor, git_error = is_ancestor(git_runner, repo_dir, run_sha, hub_sha)
        if git_error:
            return failure(git_error, run["id"], run_sha)
        if ancestor:
            selected = run
            break
    if selected is None:
        return failure("ci_run_not_ancestor")

    run_id = selected["id"]
    run_sha = selected["head_sha"]
    if selected["status"] != "completed":
        return failure("ci_run_incomplete", run_id, run_sha)
    if selected.get("conclusion") != "success":
        return failure("ci_run_not_successful", run_id, run_sha)

    jobs_error, jobs = list_jobs(api_get, api_base, repo, run_id, token)
    if jobs_error:
        return failure(jobs_error.reason, run_id, run_sha)
    job_problem = validate_jobs(
        jobs,
        run_id=run_id,
        run_sha=run_sha,
        run_attempt=selected["run_attempt"],
    )
    if job_problem:
        return failure(job_problem, run_id, run_sha)

    current_gitlink, gitlink_error = tree_gitlink(git_runner, repo_dir, hub_sha)
    if gitlink_error:
        return failure(gitlink_error, run_id, run_sha)
    run_gitlink, gitlink_error = tree_gitlink(git_runner, repo_dir, run_sha)
    if gitlink_error:
        return failure(gitlink_error, run_id, run_sha)
    if current_gitlink != nexus_sha or run_gitlink != nexus_sha:
        return failure("nexus_gitlink_mismatch", run_id, run_sha)

    paths, diff_error = changed_paths_between(git_runner, repo_dir, run_sha, hub_sha)
    if diff_error:
        return failure(diff_error, run_id, run_sha)
    if any(path not in RELEASE_ONLY_PATHS for path in paths):
        return failure("ci_input_changed", run_id, run_sha, paths)

    return EvidenceResult(True, None, run_id, run_sha, paths)


def main(
    argv=None,
    *,
    api_get=None,
    git_runner=None,
    token_env=None,
    repo_dir=None,
):
    parser = argparse.ArgumentParser(description="Verify reusable Nexus CI evidence")
    parser.add_argument("--hub-sha", required=True)
    parser.add_argument("--nexus-sha", required=True)
    parser.add_argument("--repo", default=DEFAULT_REPO)
    parser.add_argument("--repo-dir", default=repo_dir or str(Path(__file__).resolve().parent.parent))
    parser.add_argument("--token-env", default="GITHUB_TOKEN")
    parser.add_argument(
        "--api-base",
        default=os.environ.get("GITHUB_API_URL", "https://api.github.com"),
    )
    args = parser.parse_args(argv)
    token = (os.environ.get(token_env or args.token_env) or "").strip()
    if not token:
        print("status=FAIL reason=missing_github_token")
        return 2
    result = verify_ci_evidence(
        api_get=api_get or github_get,
        git_runner=git_runner or run_git,
        repo_dir=args.repo_dir,
        repo=args.repo,
        api_base=args.api_base,
        hub_sha=args.hub_sha,
        nexus_sha=args.nexus_sha,
        token=token,
    )
    if not result.ok:
        print(f"status=FAIL reason={result.reason}")
        return 1
    print(
        "status=PASS check=reused_ci_evidence "
        f"run_id={result.run_id} jobs={len(EXPECTED_JOBS)} "
        f"sha={result.run_sha} pinned_nexus_sha={args.nexus_sha}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
