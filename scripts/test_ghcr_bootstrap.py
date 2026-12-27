#!/usr/bin/env python3
"""Offline/mocked tests for private GHCR package bootstrap and verification."""

import contextlib
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import ghcr_bootstrap as gb  # noqa: E402

ORG = "masih-awam"
PACKAGE = "masih-awam-nexus"
PINNED_SHA = "7e938f0f06c533ab123f2d903d05b5ad603ca47d"
API_BASE = "https://api.github.test"
PACKAGE_URL = f"{API_BASE}/orgs/{ORG}/packages/container/{PACKAGE}"
VERSIONS_URL = f"{PACKAGE_URL}/versions?per_page=100&page=1"
LIST_URL = f"{API_BASE}/orgs/{ORG}/packages?package_type=container&per_page=100&page=1"
MARKER = "SECRET_TOKEN_SHOULD_NOT_BE_PRINTED"


def response(status, data=None, rate_limited=False):
    return gb.ApiResponse(status, data)


class FakeApi:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def __call__(self, url, token):
        self.calls.append((url, token))
        if not self.responses:
            raise AssertionError(f"unexpected API call: {url}")
        item = self.responses.pop(0)
        if isinstance(item, gb.ApiResponse):
            return item
        if callable(item):
            return item(url, token)
        status, data = item
        return response(status, data)


class FakeRunner:
    def __init__(self, build=(0, "built"), push=(0, "pushed"), on_build=None):
        self.build = build
        self.push = push
        self.on_build = on_build
        self.commands = []

    def __call__(self, command):
        self.commands.append(list(command))
        if "buildx" in command:
            if self.on_build:
                self.on_build(command)
            return self.build
        if "push" in command:
            return self.push
        raise AssertionError(f"unexpected command: {command}")


def private_meta():
    return {"name": PACKAGE, "visibility": "private"}


def public_meta():
    return {"name": PACKAGE, "visibility": "public"}


def versions(*tags):
    return [{"metadata": {"container": {"tags": list(tags)}}}]


class GhcrBootstrapTests(unittest.TestCase):
    def run_main(self, argv, api, *, runner=None, env_token=MARKER, build_root=None, sleep=None):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.dict(
            os.environ, {"REGISTRY_TOKEN": env_token}, clear=False
        ):
            code = gb.main(
                argv,
                api_get=api,
                run_command=runner or FakeRunner(),
                sleep=sleep or (lambda _seconds: None),
                build_root=build_root,
            )
        return code, out.getvalue()

    def test_missing_package_is_genuinely_missing_and_requires_bootstrap(self):
        api = FakeApi([(404, None), (200, [{"name": "some-other-package"}])])
        with tempfile.TemporaryDirectory() as tmp:
            state_file = Path(tmp) / "state.json"
            code, output = self.run_main(
                [
                    "check", "--org", ORG, "--package", PACKAGE,
                    "--token-env", "REGISTRY_TOKEN", "--api-base", API_BASE,
                    "--state-file", str(state_file), "--version", "0.1.0",
                    "--pinned-sha", PINNED_SHA,
                ],
                api,
            )
            self.assertEqual(code, 0, output)
            self.assertIn("status=PASS check=package_missing_bootstrap_required", output)
            self.assertNotIn(MARKER, output)
            state = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertEqual(state["bootstrap_required"], True)
            self.assertEqual(state["package_exists"], False)
            self.assertEqual(state["visibility"], None)
            self.assertFalse(state["version_tag_exists"])
            self.assertFalse(state["sha_tag_exists"])
            self.assertEqual(stat.S_IMODE(state_file.stat().st_mode), 0o600)
        self.assertEqual(api.calls[0][0], PACKAGE_URL)
        self.assertEqual(api.calls[1][0], LIST_URL)

    def test_existing_private_package_bypasses_bootstrap_and_keeps_tag_flags(self):
        api = FakeApi(
            [
                (200, private_meta()),
                (200, versions("v0.1.0", f"sha-{PINNED_SHA}-amd64")),
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            state_file = Path(tmp) / "state.json"
            code, output = self.run_main(
                [
                    "check", "--org", ORG, "--package", PACKAGE,
                    "--token-env", "REGISTRY_TOKEN", "--api-base", API_BASE,
                    "--state-file", str(state_file), "--version", "0.1.0",
                    "--pinned-sha", PINNED_SHA,
                ],
                api,
            )
            self.assertEqual(code, 0, output)
            self.assertIn("status=PASS check=private_package", output)
            self.assertIn("version_tag_exists=true", output)
            self.assertIn("sha_tag_exists=false", output)
            self.assertIn("bootstrap_required=false", output)
            state = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertEqual(state["bootstrap_required"], False)
            self.assertEqual(state["package_exists"], True)
            self.assertEqual(state["visibility"], "private")
            self.assertTrue(state["version_tag_exists"])
            self.assertTrue(state["amd64_staging_exists"])

    def test_existing_public_package_fails_closed_without_bootstrap(self):
        api = FakeApi([(200, public_meta())])
        with tempfile.TemporaryDirectory() as tmp:
            state_file = Path(tmp) / "state.json"
            code, output = self.run_main(
                [
                    "check", "--org", ORG, "--package", PACKAGE,
                    "--token-env", "REGISTRY_TOKEN", "--api-base", API_BASE,
                    "--state-file", str(state_file), "--version", "0.1.0",
                    "--pinned-sha", PINNED_SHA,
                ],
                api,
            )
            self.assertEqual(code, 1, output)
            self.assertIn("status=FAIL reason=package_not_private", output)
            self.assertFalse(state_file.exists())
        api = FakeApi([(200, public_meta())])
        runner = FakeRunner()
        with self.assertRaises(gb.OperationFailed) as ctx:
            gb.bootstrap_placeholder(
                api, API_BASE, ORG, PACKAGE, MARKER, runner
            )
        self.assertEqual(ctx.exception.reason, "package_not_private")
        self.assertEqual(runner.commands, [])

    def test_denied_auth_and_unverifiable_access_are_distinguished(self):
        cases = [
            ([(403, None)], "access_denied", "package_access_denied"),
            ([(401, None)], "auth_failed", "package_auth_failed"),
            ([(404, None), (403, None)], "access_denied", "package_access_denied"),
            ([(404, None), (200, "not-a-list")], "unverifiable", "package_list_invalid"),
            ([(None, None)], "unverifiable", "package_api_unreachable"),
        ]
        for responses, kind, reason in cases:
            with self.subTest(kind=kind, responses=responses):
                api = FakeApi(responses)
                check = gb.inspect_package(api, API_BASE, ORG, PACKAGE, MARKER)
                self.assertEqual(check.kind, kind)
                self.assertEqual(check.reason, reason)
                self.assertFalse(check.bootstrap_required)

    def test_placeholder_bootstrap_uses_only_scratch_content_and_cleans_up(self):
        api = FakeApi([(404, None), (200, [])])
        seen_context = {}

        def inspect_context(command):
            context = Path(command[-1])
            seen_context["dockerfile"] = (context / "Dockerfile").read_text(encoding="utf-8")
            seen_context["placeholder"] = (context / "placeholder.txt").read_text(encoding="utf-8")
            seen_context["context_path"] = context

        runner = FakeRunner(on_build=inspect_context)
        with tempfile.TemporaryDirectory() as build_root, tempfile.TemporaryDirectory() as tmp:
            code, output = self.run_main(
                [
                    "bootstrap", "--org", ORG, "--package", PACKAGE,
                    "--token-env", "REGISTRY_TOKEN", "--api-base", API_BASE,
                    "--registry", "ghcr.io",
                ],
                api,
                runner=runner,
                build_root=build_root,
            )
            self.assertEqual(code, 0, output)
            self.assertIn("status=PASS check=ghcr_bootstrap_placeholder_pushed", output)
            self.assertNotIn(MARKER, output)
            self.assertEqual(list(Path(build_root).iterdir()), [])
        self.assertEqual(
            seen_context["dockerfile"], "FROM scratch\nCOPY placeholder.txt /bootstrap.txt\n"
        )
        self.assertIn("bootstrap placeholder", seen_context["placeholder"].lower())
        combined = seen_context["dockerfile"] + seen_context["placeholder"]
        for forbidden in ("Nexus", "nexus", "org.opencontainers.image.source", "LABEL", "SECRET"):
            self.assertNotIn(forbidden, combined)
        build_command = runner.commands[0]
        self.assertEqual(build_command[:3], ["docker", "buildx", "build"])
        self.assertIn("--provenance=false", build_command)
        self.assertIn("--sbom=false", build_command)
        self.assertIn("ghcr.io/masih-awam/masih-awam-nexus:bootstrap", build_command)
        self.assertEqual(runner.commands[1], ["docker", "push", "ghcr.io/masih-awam/masih-awam-nexus:bootstrap"])
        flattened = " ".join(" ".join(command) for command in runner.commands)
        self.assertNotIn("latest", flattened)
        self.assertNotIn("v0.1.0", flattened)

    def test_failed_bootstrap_push_reports_access_denied_and_cleans_up(self):
        api = FakeApi(
            [
                (404, None), (200, []),  # initial missing check
                (404, None), (200, []),  # post-failure re-check remains missing
            ]
        )
        runner = FakeRunner(push=(1, "denied: requested access to resource is denied"))
        with tempfile.TemporaryDirectory() as build_root, tempfile.TemporaryDirectory() as tmp:
            code, output = self.run_main(
                [
                    "bootstrap", "--org", ORG, "--package", PACKAGE,
                    "--token-env", "REGISTRY_TOKEN", "--api-base", API_BASE,
                    "--registry", "ghcr.io",
                ],
                api,
                runner=runner,
                build_root=build_root,
            )
            self.assertEqual(code, 1, output)
            self.assertIn("status=FAIL reason=package_access_denied", output)
            self.assertNotIn("denied: requested", output)
            self.assertEqual(list(Path(build_root).iterdir()), [])
        self.assertEqual(len(runner.commands), 2)

    def test_race_before_bootstrap_fails_closed_without_push(self):
        api = FakeApi([(200, private_meta()), (200, versions())])
        runner = FakeRunner()
        with self.assertRaises(gb.OperationFailed) as ctx:
            gb.bootstrap_placeholder(api, API_BASE, ORG, PACKAGE, MARKER, runner)
        self.assertEqual(ctx.exception.reason, "bootstrap_race_retry_required")
        self.assertEqual(runner.commands, [])

    def test_failed_bootstrap_race_after_push_is_retry_safe(self):
        api = FakeApi(
            [
                (404, None), (200, []),  # initial missing check
                (200, private_meta()), (200, versions()),  # re-check finds racer
            ]
        )
        runner = FakeRunner(push=(1, "conflict"))
        with self.assertRaises(gb.OperationFailed) as ctx:
            gb.bootstrap_placeholder(api, API_BASE, ORG, PACKAGE, MARKER, runner)
        self.assertEqual(ctx.exception.reason, "bootstrap_race_retry_required")

    def test_visibility_recheck_after_bootstrap_retries_then_succeeds(self):
        api = FakeApi(
            [
                (404, None), (200, []),  # first attempt not visible yet
                (200, private_meta()),  # second attempt private header
                (200, versions("bootstrap")),  # versions include placeholder tag
            ]
        )
        sleeps = []
        code, output = self.run_main(
            [
                "verify", "--org", ORG, "--package", PACKAGE,
                "--token-env", "REGISTRY_TOKEN", "--api-base", API_BASE,
                "--require-tag", "bootstrap", "--retries", "2",
                "--retry-delay", "1",
            ],
            api,
            sleep=sleeps.append,
        )
        self.assertEqual(code, 0, output)
        self.assertIn("status=PASS check=private_package_verified", output)
        self.assertEqual(sleeps, [1.0])
        self.assertEqual(len(api.calls), 4)

    def test_visibility_recheck_fails_closed_if_public_or_tag_missing(self):
        public_api = FakeApi([(200, public_meta())])
        sleeps = []
        code, output = self.run_main(
            [
                "verify", "--org", ORG, "--package", PACKAGE,
                "--token-env", "REGISTRY_TOKEN", "--api-base", API_BASE,
                "--require-tag", "bootstrap", "--retries", "2",
                "--retry-delay", "1",
            ],
            public_api,
            sleep=sleeps.append,
        )
        self.assertEqual(code, 1, output)
        self.assertIn("status=FAIL reason=package_not_private", output)
        self.assertEqual(sleeps, [])  # public visibility fails immediately

        missing_tag_api = FakeApi(
            [(200, private_meta()), (200, versions("latest"))] * 2
        )
        sleeps = []
        code, output = self.run_main(
            [
                "verify", "--org", ORG, "--package", PACKAGE,
                "--token-env", "REGISTRY_TOKEN", "--api-base", API_BASE,
                "--require-tag", "bootstrap", "--retries", "1",
                "--retry-delay", "1",
            ],
            missing_tag_api,
            sleep=sleeps.append,
        )
        self.assertEqual(code, 1, output)
        self.assertIn("status=FAIL reason=bootstrap_tag_not_visible", output)
        self.assertEqual(sleeps, [1.0])

    def test_verify_detects_release_tag_race_after_bootstrap(self):
        api = FakeApi(
            [
                (200, private_meta()),
                (200, versions("bootstrap", "v0.1.0")),
            ]
        )
        code, output = self.run_main(
            [
                "verify", "--org", ORG, "--package", PACKAGE,
                "--token-env", "REGISTRY_TOKEN", "--api-base", API_BASE,
                "--require-tag", "bootstrap", "--only-tag", "bootstrap",
            ],
            api,
        )
        self.assertEqual(code, 1, output)
        self.assertIn("status=FAIL reason=bootstrap_race_retry_required", output)

    def test_verify_denied_access_fails_immediately(self):
        api = FakeApi([(403, None)])
        code, output = self.run_main(
            [
                "verify", "--org", ORG, "--package", PACKAGE,
                "--token-env", "REGISTRY_TOKEN", "--api-base", API_BASE,
            ],
            api,
        )
        self.assertEqual(code, 1, output)
        self.assertIn("status=FAIL reason=package_access_denied", output)

    def test_missing_token_fails_safe(self):
        api = FakeApi([])
        with contextlib.redirect_stdout(io.StringIO()) as out, mock.patch.dict(
            os.environ, {"REGISTRY_TOKEN": ""}, clear=False
        ):
            code = gb.main(
                [
                    "check", "--org", ORG, "--package", PACKAGE,
                    "--token-env", "REGISTRY_TOKEN", "--api-base", API_BASE,
                    "--state-file", "/tmp/unused-state.json", "--version", "0.1.0",
                    "--pinned-sha", PINNED_SHA,
                ],
                api_get=api,
            )
        self.assertEqual(code, 1)
        self.assertIn("status=FAIL reason=missing_registry_token", out.getvalue())
        self.assertEqual(api.calls, [])


if __name__ == "__main__":
    unittest.main()
