#!/usr/bin/env python3
"""Offline/mocked tests for named-package GHCR inspection, bootstrap, and verification."""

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
MARKER = "SECRET_TOKEN_SHOULD_NOT_BE_PRINTED"


def response(status, data=None, rate_limited=False):
    return gb.ApiResponse(status, data, rate_limited)


class FakeApi:
    def __init__(self, responses, *, forbid_org_list=False):
        self.responses = list(responses)
        self.calls = []
        self.forbid_org_list = forbid_org_list

    def __call__(self, url, token):
        self.calls.append((url, token))
        if self.forbid_org_list and ("/packages?" in url or url.endswith("/packages")):
            raise AssertionError(f"org-wide package listing must not be called: {url}")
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
    def __init__(
        self,
        build=(0, "built"),
        push=(0, "pushed"),
        inspect=(1, "manifest unknown"),
        on_build=None,
    ):
        self.build = build
        self.push = push
        self.inspect = inspect
        self.on_build = on_build
        self.commands = []

    def __call__(self, command):
        self.commands.append(list(command))
        if "imagetools" in command:
            return self.inspect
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

    def check_args(self, state_file):
        return [
            "check", "--org", ORG, "--package", PACKAGE,
            "--token-env", "REGISTRY_TOKEN", "--api-base", API_BASE,
            "--state-file", str(state_file), "--version", "0.1.0",
            "--pinned-sha", PINNED_SHA,
        ]

    def test_direct_404_is_only_bootstrap_candidate_without_org_list(self):
        api = FakeApi([(404, None)], forbid_org_list=True)
        with tempfile.TemporaryDirectory() as tmp:
            state_file = Path(tmp) / "state.json"
            code, output = self.run_main(self.check_args(state_file), api)
            self.assertEqual(code, 0, output)
            self.assertIn(
                "status=PASS check=package_lookup_http_404_bootstrap_candidate", output
            )
            self.assertNotIn(MARKER, output)
            state = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertEqual(state["bootstrap_required"], True)
            self.assertEqual(state["package_exists"], False)
            self.assertEqual(state["visibility"], None)
            self.assertEqual(state["lookup_http_status"], 404)
            self.assertFalse(state["version_tag_exists"])
            self.assertFalse(state["sha_tag_exists"])
            self.assertEqual(stat.S_IMODE(state_file.stat().st_mode), 0o600)
        self.assertEqual(len(api.calls), 1)
        self.assertEqual(api.calls[0][0], PACKAGE_URL)

    def test_existing_private_package_bypasses_bootstrap_and_keeps_private_state(self):
        api = FakeApi(
            [
                (200, private_meta()),
                (200, versions("v0.1.0", f"sha-{PINNED_SHA}-amd64")),
            ],
            forbid_org_list=True,
        )
        with tempfile.TemporaryDirectory() as tmp:
            state_file = Path(tmp) / "state.json"
            code, output = self.run_main(self.check_args(state_file), api)
            self.assertEqual(code, 0, output)
            self.assertIn("status=PASS check=private_package", output)
            self.assertNotIn("version_tag_exists", output)
            self.assertNotIn("bootstrap_required", output)
            state = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertEqual(state["bootstrap_required"], False)
            self.assertEqual(state["package_exists"], True)
            self.assertEqual(state["visibility"], "private")
            self.assertEqual(state["lookup_http_status"], 200)
            self.assertTrue(state["version_tag_exists"])
            self.assertTrue(state["amd64_staging_exists"])

    def test_existing_public_package_blocks_bootstrap(self):
        api = FakeApi([(200, public_meta())], forbid_org_list=True)
        with tempfile.TemporaryDirectory() as tmp:
            state_file = Path(tmp) / "state.json"
            code, output = self.run_main(self.check_args(state_file), api)
            self.assertEqual(code, 1, output)
            self.assertIn("status=FAIL reason=package_not_private_http_200", output)
            self.assertFalse(state_file.exists())
        api = FakeApi([(200, public_meta())])
        runner = FakeRunner()
        with self.assertRaises(gb.OperationFailed) as ctx:
            gb.bootstrap_placeholder(api, API_BASE, ORG, PACKAGE, MARKER, runner)
        self.assertEqual(ctx.exception.reason, "package_not_private_http_200")
        self.assertEqual(runner.commands, [])

    def test_direct_lookup_denied_auth_network_and_malformed_fail_closed(self):
        cases = [
            ([(403, None)], "access_denied", "package_access_denied_http_403"),
            ([(401, None)], "auth_failed", "package_auth_failed_http_401"),
            ([(500, None)], "unverifiable", "package_api_error_http_500"),
            ([(200, {})], "unverifiable", "package_metadata_invalid_http_200"),
            ([(200, private_meta()), (500, None)], "unverifiable", "package_versions_unavailable_http_500"),
            ([(None, None)], "unverifiable", "package_api_unreachable"),
        ]
        for responses, kind, reason in cases:
            with self.subTest(kind=kind, reason=reason):
                api = FakeApi(responses, forbid_org_list=True)
                check = gb.inspect_package(api, API_BASE, ORG, PACKAGE, MARKER)
                self.assertEqual(check.kind, kind)
                self.assertEqual(check.reason, reason)
                self.assertFalse(check.bootstrap_required)

    def test_placeholder_bootstrap_uses_only_scratch_content_and_cleans_up(self):
        api = FakeApi([(404, None), (404, None)], forbid_org_list=True)
        seen_context = {}

        def inspect_context(command):
            context = Path(command[-1])
            seen_context["dockerfile"] = (context / "Dockerfile").read_text(encoding="utf-8")
            seen_context["placeholder"] = (context / "placeholder.txt").read_text(encoding="utf-8")

        runner = FakeRunner(on_build=inspect_context)
        with tempfile.TemporaryDirectory() as build_root:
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
        self.assertEqual(len(api.calls), 2)
        self.assertEqual([call[0] for call in api.calls], [PACKAGE_URL, PACKAGE_URL])
        build_command = runner.commands[0]
        self.assertEqual(build_command[:3], ["docker", "buildx", "build"])
        self.assertIn("--provenance=false", build_command)
        self.assertIn("--sbom=false", build_command)
        self.assertIn("ghcr.io/masih-awam/masih-awam-nexus:bootstrap", build_command)
        self.assertEqual(
            runner.commands[1],
            [
                "docker",
                "buildx",
                "imagetools",
                "inspect",
                "ghcr.io/masih-awam/masih-awam-nexus:bootstrap",
            ],
        )
        self.assertEqual(
            runner.commands[2], ["docker", "push", "ghcr.io/masih-awam/masih-awam-nexus:bootstrap"]
        )
        flattened = " ".join(" ".join(command) for command in runner.commands)
        self.assertNotIn("latest", flattened)
        self.assertNotIn("v0.1.0", flattened)

    def test_placeholder_recheck_before_push_blocks_new_public_or_private_package(self):
        cases = [
            ([(404, None), (200, public_meta())], "package_not_private_http_200"),
            (
                [(404, None), (200, private_meta()), (200, versions("bootstrap"))],
                "bootstrap_race_retry_required",
            ),
        ]
        for responses, reason in cases:
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as build_root:
                api = FakeApi(responses, forbid_org_list=True)
                runner = FakeRunner()
                with self.assertRaises(gb.OperationFailed) as ctx:
                    gb.bootstrap_placeholder(
                        api, API_BASE, ORG, PACKAGE, MARKER, runner, build_root=build_root
                    )
                self.assertEqual(ctx.exception.reason, reason)
                self.assertEqual(len(runner.commands), 1)
                self.assertIn("buildx", runner.commands[0])
                self.assertEqual(list(Path(build_root).iterdir()), [])
                self.assertNotIn("push", " ".join(runner.commands[0]))

    def test_failed_bootstrap_push_diagnostics_and_redaction(self):
        secret = "SECRET_AUTH_HEADER_SIGNED_URL_AND_TOKEN"
        cases = [
            (
                "denied: requested access to the resource is denied",
                "bootstrap_push_failed_permission_denied",
            ),
            (
                "error: 403 Forbidden; Authorization: Bearer " + secret
                + " https://ghcr.io/v2/signed?token=" + secret,
                "bootstrap_push_failed_permission_denied_http_403",
            ),
            (
                "unsupported manifest media type: application/vnd.oci.image.index.v1+json; "
                "status code 400",
                "bootstrap_push_failed_unsupported_media_type_http_400",
            ),
            (
                "invalid reference format: repository name must be lowercase " + secret,
                "bootstrap_push_failed_invalid_repository",
            ),
            (
                "quota exceeded: storage quota " + secret,
                "bootstrap_push_failed_quota_exceeded",
            ),
            (
                "429 Too Many Requests " + secret,
                "bootstrap_push_failed_rate_limited_http_429",
            ),
            (
                "dial tcp: lookup ghcr.io: no such host " + secret,
                "bootstrap_push_failed_transport_error",
            ),
            (
                "received unexpected HTTP status: 503 Service Unavailable " + secret,
                "bootstrap_push_failed_registry_server_error_http_503",
            ),
            (
                '{"errors":[{"code":"UNSUPPORTED","message":"' + secret + '"}]}',
                "bootstrap_push_failed_unsupported_media_type",
            ),
            (
                "something totally unexpected " + secret,
                "bootstrap_push_failed_unknown",
            ),
        ]
        for push_output, reason in cases:
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as build_root:
                api = FakeApi(
                    [(404, None), (404, None), (404, None)],
                    forbid_org_list=True,
                )
                runner = FakeRunner(push=(1, push_output))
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
                self.assertIn(f"status=FAIL reason={reason}", output)
                for forbidden in (push_output, secret, "Authorization:", "ghcr.io/v2/signed"):
                    self.assertNotIn(forbidden, output)
                self.assertEqual(list(Path(build_root).iterdir()), [])
                self.assertEqual(len(api.calls), 3)
                self.assertEqual(len(runner.commands), 3)

    def test_tag_inspect_fallback_diagnostic_never_leaks_raw_output(self):
        secret = "SECRET_INSPECT_DETAIL"
        api = FakeApi([(404, None), (404, None), (404, None)], forbid_org_list=True)
        runner = FakeRunner(
            inspect=(1, "permission denied for signed URL https://x.test/?sig=" + secret),
            push=(1, "opaque push rejection " + secret),
        )
        with tempfile.TemporaryDirectory() as build_root:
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
            self.assertIn(
                "status=FAIL reason=bootstrap_push_failed_inspect_permission_denied",
                output,
            )
            self.assertNotIn(secret, output)
            self.assertNotIn("https://", output)
            self.assertEqual(list(Path(build_root).iterdir()), [])

        api = FakeApi([(404, None), (404, None), (404, None)], forbid_org_list=True)
        runner = FakeRunner(inspect=(1, "manifest unknown: not found"), push=(1, "opaque failure"))
        with tempfile.TemporaryDirectory() as build_root:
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
            self.assertIn("status=FAIL reason=bootstrap_push_failed_unknown", output)

    def test_classify_registry_error_fixed_tokens_and_numeric_status_only(self):
        marker = "SECRET_RAW_OUTPUT_DO_NOT_EMIT"
        cases = [
            (f'Get "https://ghcr.io/v2/org/pkg?token={marker}": denied', "permission_denied", None),
            ("HTTP/1.1 403 Forbidden " + marker, "permission_denied", 403),
            ('{"status":413,"message":"' + marker + '"}', "registry_http_error", 413),
            ("500 Internal Server Error", "registry_server_error", 500),
            ("context deadline exceeded " + marker, "transport_error", None),
            ("unsupported manifest media type " + marker, "unsupported_media_type", None),
            ("Error response from daemon: No such image: local/nexus:amd64 " + marker,
             "local_image_not_found", None),
            ("An image does not exist locally with the tag: " + marker,
             "local_image_not_found", None),
        ]
        for raw, category, status in cases:
            with self.subTest(category=category, status=status):
                diagnostic = gb.classify_registry_error(raw)
                self.assertEqual((diagnostic.category, diagnostic.http_status), (category, status))
                reason = diagnostic.reason()
                self.assertNotIn(marker, reason)
                self.assertNotIn("https://", reason)
                self.assertRegex(reason, r"^bootstrap_push_failed_[a-z0-9_]+$")

    def test_existing_bootstrap_tag_blocks_overwrite_before_push(self):
        api = FakeApi([(404, None), (404, None)], forbid_org_list=True)
        runner = FakeRunner(inspect=(0, "sha256:existing-placeholder"))
        with tempfile.TemporaryDirectory() as build_root:
            with self.assertRaises(gb.OperationFailed) as ctx:
                gb.bootstrap_placeholder(
                    api, API_BASE, ORG, PACKAGE, MARKER, runner,
                    build_root=build_root,
                )
            self.assertEqual(ctx.exception.reason, "bootstrap_tag_already_exists")
            self.assertEqual(len(runner.commands), 2)
            self.assertIn("imagetools", runner.commands[1])
            self.assertNotIn("push", " ".join(runner.commands[1]))
            self.assertEqual(list(Path(build_root).iterdir()), [])

    def test_initial_existing_private_or_race_does_not_build_or_push(self):
        api = FakeApi(
            [(200, private_meta()), (200, versions())],
            forbid_org_list=True,
        )
        runner = FakeRunner()
        with self.assertRaises(gb.OperationFailed) as ctx:
            gb.bootstrap_placeholder(api, API_BASE, ORG, PACKAGE, MARKER, runner)
        self.assertEqual(ctx.exception.reason, "bootstrap_race_retry_required")
        self.assertEqual(runner.commands, [])

    def test_post_push_visibility_recheck_retries_then_succeeds(self):
        api = FakeApi(
            [
                (404, None),  # not visible yet
                (200, private_meta()),
                (200, versions("bootstrap")),
            ],
            forbid_org_list=True,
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
        self.assertEqual(len(api.calls), 3)

    def test_post_push_recheck_blocks_public_inaccessible_and_missing_metadata(self):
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
        self.assertIn("status=FAIL reason=package_not_private_http_200", output)
        self.assertEqual(sleeps, [])

        versions_denied = FakeApi([(200, private_meta()), (403, None)])
        code, output = self.run_main(
            [
                "verify", "--org", ORG, "--package", PACKAGE,
                "--token-env", "REGISTRY_TOKEN", "--api-base", API_BASE,
                "--require-tag", "bootstrap",
            ],
            versions_denied,
        )
        self.assertEqual(code, 1, output)
        self.assertIn("status=FAIL reason=package_access_denied_http_403", output)

        hidden_after_push = FakeApi([(404, None)] * 2)
        sleeps = []
        code, output = self.run_main(
            [
                "verify", "--org", ORG, "--package", PACKAGE,
                "--token-env", "REGISTRY_TOKEN", "--api-base", API_BASE,
                "--require-tag", "bootstrap", "--retries", "1",
                "--retry-delay", "1",
            ],
            hidden_after_push,
            sleep=sleeps.append,
        )
        self.assertEqual(code, 1, output)
        self.assertIn("status=FAIL reason=package_lookup_http_404", output)
        self.assertEqual(sleeps, [1.0])

        api_denied = FakeApi([(403, None)])
        code, output = self.run_main(
            [
                "verify", "--org", ORG, "--package", PACKAGE,
                "--token-env", "REGISTRY_TOKEN", "--api-base", API_BASE,
            ],
            api_denied,
        )
        self.assertEqual(code, 1, output)
        self.assertIn("status=FAIL reason=package_access_denied_http_403", output)

    def test_post_push_tag_missing_and_conflict_stop_before_nexus(self):
        missing_tag_api = FakeApi(
            [(200, private_meta()), (200, versions("latest"))] * 2,
            forbid_org_list=True,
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

        conflict_api = FakeApi(
            [(200, private_meta()), (200, versions("bootstrap", "v0.1.0"))],
            forbid_org_list=True,
        )
        code, output = self.run_main(
            [
                "verify", "--org", ORG, "--package", PACKAGE,
                "--token-env", "REGISTRY_TOKEN", "--api-base", API_BASE,
                "--require-tag", "bootstrap", "--only-tag", "bootstrap",
            ],
            conflict_api,
        )
        self.assertEqual(code, 1, output)
        self.assertIn("status=FAIL reason=bootstrap_race_retry_required", output)

    def test_default_run_command_never_echoes_raw_output(self):
        import subprocess
        completed = subprocess.CompletedProcess(
            args=["docker"], returncode=1, stdout="raw secret " + MARKER
        )
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("subprocess.run", return_value=completed):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc, output = gb.default_run_command(["docker", "inspect", "x"])
        self.assertEqual(rc, 1)
        self.assertIn(MARKER, output)
        self.assertNotIn(MARKER, out.getvalue() + err.getvalue())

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
