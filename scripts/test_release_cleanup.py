#!/usr/bin/env python3
"""Offline mocked tests for safe orphaned staging tag cleanup."""

import contextlib
import hashlib
import io
import json
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import release_cleanup as rc  # noqa: E402
from ghcr_bootstrap import ApiResponse  # noqa: E402

ORG = "masih-awam"
PACKAGE = "masih-awam-nexus"
REPO = f"ghcr.io/{ORG}/{PACKAGE}"
SHA = "b" * 40
VERSION = "0.1.2"
MARKER = "SECRET_CLEANUP_TOKEN_DO_NOT_PRINT"


def digest_for(text):
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()


def version(item_id, digest, tags):
    return {
        "id": item_id,
        "name": digest,
        "metadata": {"container": {"tags": list(tags)}},
    }


class FakeApi:
    def __init__(self, pages, *, status=200, delete_status=204):
        self.pages = list(pages)
        self.status = status
        self.delete_status = delete_status
        self.get_calls = []
        self.deleted = []

    def get(self, url, token):
        self.get_calls.append((url, token))
        if self.status != 200:
            return ApiResponse(self.status, None)
        if not self.pages:
            return ApiResponse(200, [])
        return ApiResponse(200, self.pages.pop(0))

    def delete(self, url, token):
        self.deleted.append(url)
        if callable(self.delete_status):
            status = self.delete_status(url)
        else:
            status = self.delete_status
        return ApiResponse(status, None)


class FakeRunner:
    def __init__(self, manifests, fail_refs=None):
        self.manifests = manifests
        self.fail_refs = set(fail_refs or [])
        self.calls = []

    def __call__(self, command):
        self.calls.append(list(command))
        ref = command[-1]
        if ref in self.fail_refs:
            return 1, "manifest unknown " + MARKER
        digest = ref.split("@", 1)[1]
        if digest not in self.manifests:
            return 1, "manifest unknown " + MARKER
        return 0, json.dumps(self.manifests[digest])


def call_cleanup(api, runner, **overrides):
    kwargs = dict(
        api_get=api.get,
        api_delete=api.delete,
        run_command=runner,
        api_base="https://api.github.test",
        org=ORG,
        package=PACKAGE,
        repo=REPO,
        pinned_sha=SHA,
        version=VERSION,
        token=MARKER,
    )
    kwargs.update(overrides)
    return rc.cleanup_staging_tags(**kwargs)


class ReleaseCleanupTests(unittest.TestCase):
    def test_cleanup_skips_when_any_immutable_current_tag_present(self):
        for tags in (
            [f"v{VERSION}"],
            [f"sha-{SHA}"],
            [f"v{VERSION}", f"sha-{SHA}"],
        ):
            with self.subTest(tags=tags):
                child = digest_for("child")
                api = FakeApi(
                    [[
                        version(1, digest_for("index"), tags),
                        version(2, child, [f"sha-{SHA}-amd64"]),
                    ]]
                )
                runner = FakeRunner({})
                lines = call_cleanup(api, runner)
                self.assertIn(
                    "status=PASS check=cleanup_skipped_immutable_tags_present", lines[0]
                )
                self.assertEqual(api.deleted, [])
                self.assertEqual(runner.calls, [])

    def test_cleanup_deletes_only_orphan_staging_tags_without_immutable_index(self):
        amd64 = digest_for("amd64")
        arm64 = digest_for("arm64")
        api = FakeApi(
            [[
                version(11, amd64, [f"sha-{SHA}-amd64"]),
                version(12, arm64, [f"sha-{SHA}-arm64"]),
            ]]
        )
        runner = FakeRunner({})
        lines = call_cleanup(api, runner)
        self.assertIn("status=PASS check=staging_tag_cleaned", lines)
        self.assertIn("status=PASS check=cleanup_complete", lines)
        self.assertEqual(len(api.deleted), 2)
        self.assertEqual(
            sorted(url.rsplit("/", 1)[1] for url in api.deleted), ["11", "12"]
        )
        self.assertEqual(runner.calls, [])

    def test_cleanup_never_deletes_shared_child_of_previous_release_index(self):
        index_digest = digest_for("previous-index")
        shared_child = digest_for("shared-child")
        orphan = digest_for("orphan")
        index_manifest = {
            "schemaVersion": 2,
            "manifests": [
                {"digest": shared_child, "platform": {"os": "linux", "architecture": "amd64"}},
                {"digest": digest_for("other-child"), "platform": {"os": "linux", "architecture": "arm64"}},
            ],
        }
        other_manifest = {"schemaVersion": 2, "config": {"digest": digest_for("cfg")}}
        api = FakeApi(
            [[
                version(1, index_digest, ["v0.1.1", "latest"]),
                version(2, shared_child, [f"sha-{SHA}-amd64"]),
                version(3, orphan, [f"sha-{SHA}-arm64"]),
            ]]
        )
        runner = FakeRunner(
            {
                index_digest: index_manifest,
                shared_child: other_manifest,
                digest_for("other-child"): other_manifest,
            }
        )
        lines = call_cleanup(api, runner)
        self.assertIn("status=PASS check=cleanup_skipped_protected_shared_child", lines)
        self.assertEqual(len(api.deleted), 1)
        self.assertIn("/versions/3", api.deleted[0])
        self.assertNotIn("/versions/2", " ".join(api.deleted))
        self.assertNotIn("/versions/1", " ".join(api.deleted))

    def test_cleanup_inspects_untagged_manifests_for_references(self):
        untagged_index = digest_for("untagged-index")
        shared = digest_for("untagged-child")
        orphan = digest_for("orphan-2")
        api = FakeApi(
            [[
                version(20, untagged_index, []),
                version(21, shared, [f"sha-{SHA}-amd64"]),
                version(22, orphan, [f"sha-{SHA}-arm64"]),
            ]]
        )
        runner = FakeRunner(
            {
                untagged_index: {"manifests": [{"digest": shared}]},
                shared: {"config": {}},
                orphan: {"config": {}},
            }
        )
        lines = call_cleanup(api, runner)
        self.assertIn("status=PASS check=cleanup_skipped_protected_shared_child", lines)
        self.assertEqual(len(api.deleted), 1)
        self.assertIn("/versions/22", api.deleted[0])

    def test_cleanup_recursively_protects_nested_index_and_subject_references(self):
        root_index = digest_for("root-index")
        nested_index = digest_for("nested-index")
        deep_child = digest_for("deep-child")
        subject_child = digest_for("subject-child")
        orphan = digest_for("orphan-nested")
        manifests = {
            root_index: {"manifests": [{"digest": nested_index}]},
            nested_index: {"manifests": [{"digest": deep_child}]},
            deep_child: {"config": {"digest": digest_for("cfg")}},
            subject_child: {"config": {"digest": digest_for("cfg2")}},
        }
        api = FakeApi(
            [[
                version(30, root_index, ["v0.1.1"]),
                version(31, subject_child, ["v0.1.0"]),
                version(32, deep_child, [f"sha-{SHA}-amd64"]),
                version(33, subject_child, [f"sha-{SHA}-arm64"]),
                version(34, orphan, [f"sha-{SHA}-amd64"]),
            ]]
        )
        # Retained version 31 is an OCI referrer whose subject points at deep_child.
        manifests[subject_child] = {
            "config": {"digest": digest_for("c3")},
            "subject": {"digest": deep_child},
        }
        runner = FakeRunner(manifests)
        lines = call_cleanup(api, runner)
        self.assertEqual(
            lines.count("status=PASS check=cleanup_skipped_protected_shared_child"), 2
        )
        self.assertEqual(len(api.deleted), 1)
        self.assertIn("/versions/34", api.deleted[0])

    def test_cleanup_recursive_inspect_failure_fails_closed_before_delete(self):
        root_index = digest_for("root-index-fail")
        nested = digest_for("nested-fail")
        orphan = digest_for("orphan-fail")
        api = FakeApi(
            [[
                version(40, root_index, ["v0.1.1"]),
                version(41, orphan, [f"sha-{SHA}-amd64"]),
            ]]
        )
        runner = FakeRunner(
            {root_index: {"manifests": [{"digest": nested}]}},
            fail_refs={f"{REPO}@{nested}"},
        )
        with self.assertRaises(rc.OperationFailed) as ctx:
            call_cleanup(api, runner)
        self.assertEqual(ctx.exception.reason, "cleanup_protected_inspect_failed")
        self.assertEqual(api.deleted, [])

    def test_cleanup_fails_closed_before_any_delete_on_lookup_or_inspect_errors(self):
        child = digest_for("child")
        api = FakeApi(
            [[
                version(1, digest_for("prev"), ["v0.1.1"]),
                version(2, child, [f"sha-{SHA}-amd64"]),
                version(3, digest_for("orphan"), [f"sha-{SHA}-arm64"]),
            ]]
        )
        runner = FakeRunner({}, fail_refs={f"{REPO}@{digest_for('prev')}"})
        with self.assertRaises(rc.OperationFailed) as ctx:
            call_cleanup(api, runner)
        self.assertEqual(ctx.exception.reason, "cleanup_protected_inspect_failed")
        self.assertEqual(api.deleted, [])
        self.assertNotIn(MARKER, ctx.exception.reason)

        api = FakeApi([], status=403)
        with self.assertRaises(rc.OperationFailed) as ctx:
            call_cleanup(api, FakeRunner({}))
        self.assertEqual(ctx.exception.reason, "cleanup_lookup_failed_http_403")
        self.assertEqual(api.deleted, [])

        api = FakeApi([[{"id": 1, "name": "not-a-digest", "metadata": {"container": {"tags": []}}}]])
        with self.assertRaises(rc.OperationFailed) as ctx:
            call_cleanup(api, FakeRunner({}))
        self.assertEqual(ctx.exception.reason, "cleanup_version_digest_invalid")

    def test_cleanup_delete_failure_is_safe_and_malformed_metadata_rejected(self):
        api = FakeApi(
            [[version(9, digest_for("orphan"), [f"sha-{SHA}-amd64"])]],
            delete_status=500,
        )
        with self.assertRaises(rc.OperationFailed) as ctx:
            call_cleanup(api, FakeRunner({}))
        self.assertEqual(ctx.exception.reason, "cleanup_delete_failed_http_500")

        for metadata in (
            {"container": {"tags": "not-a-list"}},
            {"container": "not-an-object"},
            "not-an-object",
        ):
            with self.subTest(metadata=metadata):
                item = {"id": 1, "name": digest_for("x"), "metadata": metadata}
                api = FakeApi([[item]])
                with self.assertRaises(rc.OperationFailed) as ctx:
                    call_cleanup(api, FakeRunner({}))
                self.assertEqual(ctx.exception.reason, "cleanup_metadata_invalid")

    def test_cli_sanitizes_output_and_requires_token(self):
        api = FakeApi([[version(1, digest_for("orphan"), [f"sha-{SHA}-amd64"])]])
        runner = FakeRunner({})
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"REGISTRY_TOKEN": MARKER}, clear=False):
            with contextlib.redirect_stdout(out):
                code = rc.main(
                    [
                        "--org", ORG, "--package", PACKAGE, "--repo", REPO,
                        "--pinned-sha", SHA, "--version", VERSION,
                        "--api-base", "https://api.github.test",
                    ],
                    api_get=api.get,
                    api_delete=api.delete,
                    run_command=runner,
                )
        self.assertEqual(code, 0, out.getvalue())
        self.assertIn("status=PASS check=cleanup_complete", out.getvalue())
        self.assertNotIn(MARKER, out.getvalue())

        out = io.StringIO()
        with mock.patch.dict(os.environ, {"REGISTRY_TOKEN": ""}, clear=False):
            with contextlib.redirect_stdout(out):
                code = rc.main(["--org", ORG, "--package", PACKAGE, "--repo", REPO,
                                "--pinned-sha", SHA, "--version", VERSION])
        self.assertEqual(code, 1)
        self.assertIn("status=FAIL reason=missing_registry_token", out.getvalue())

        with self.assertRaises(rc.OperationFailed) as ctx:
            call_cleanup(FakeApi([]), FakeRunner({}), pinned_sha="bad")
        self.assertEqual(ctx.exception.reason, "invalid_pinned_sha")


if __name__ == "__main__":
    unittest.main()
