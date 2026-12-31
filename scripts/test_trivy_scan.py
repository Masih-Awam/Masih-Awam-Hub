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
IMAGE_ID = "sha256:" + "a" * 64
DIFF_ID = "sha256:" + "b" * 64
LAYER_DIGEST = "sha256:" + "c" * 64
LOCAL_IMAGE = {
    "ImageID": IMAGE_ID,
    "Os": "linux",
    "Architecture": "amd64",
    "DiffIDs": [DIFF_ID],
}


def make_metadata(image=IMAGE, *, image_id=IMAGE_ID, diff_id=DIFF_ID):
    return {
        "Size": 2048,
        "ImageID": image_id,
        "DiffIDs": [diff_id],
        "RepoTags": [image],
        "RepoDigests": [f"{image.split(':')[0]}@{image_id}"],
        "Reference": image,
        "ImageConfig": {
            "architecture": "amd64",
            "created": "2026-12-31T10:58:53.841767314Z",
            "history": [{"created": "2026-12-31T10:58:53Z", "created_by": "COPY x /x"}],
            "os": "linux",
            "rootfs": {"type": "layers", "diff_ids": [diff_id]},
            "config": {"Env": ["PATH=/usr/bin"], "WorkingDir": "/"},
        },
        "Layers": [{"Size": 2048, "Digest": LAYER_DIGEST, "DiffID": diff_id}],
    }


def report(
    vulnerabilities=None,
    *,
    artifact=IMAGE,
    artifact_type="container_image",
    schema=2,
    results=None,
    results_mode="present",
    metadata=None,
    omit_metadata=False,
):
    if results is None:
        results = [
            {
                "Target": f"{artifact} (debian 13.1)",
                "Class": "os-pkgs",
                "Type": "debian",
                "Vulnerabilities": vulnerabilities or [],
            }
        ]
    doc = {
        "SchemaVersion": schema,
        "Trivy": {"Version": "0.77.0"},
        "ReportID": "01a2cbc1-0423-7b24-8d33-12c3ff473c87",
        "CreatedAt": "2026-12-31T10:59:14.083735083Z",
        "ArtifactName": artifact,
        "ArtifactType": artifact_type,
    }
    if not omit_metadata:
        doc["Metadata"] = metadata if metadata is not None else make_metadata(artifact)
    if results_mode == "present":
        doc["Results"] = results
    elif results_mode == "null":
        doc["Results"] = None
    elif results_mode == "absent":
        pass
    elif results_mode == "wrong-string":
        doc["Results"] = "not-a-list"
    elif results_mode == "wrong-dict":
        doc["Results"] = {"unexpected": []}
    return doc


def local_inspect_json(local=None):
    info = local or LOCAL_IMAGE
    doc = {
        "Id": info["ImageID"],
        "Os": info["Os"],
        "Architecture": info["Architecture"],
        "RootFS": {"Type": "layers", "Layers": list(info["DiffIDs"])},
    }
    return json.dumps([doc])


FAKE_DOCKER = """#!/usr/bin/env python3
import os, sys
args = sys.argv[1:]
if len(args) >= 2 and args[0] == "image" and args[1] == "inspect":
    local = os.environ.get("FAKE_DOCKER_LOCAL_IMAGE")
    if not local:
        print("local inspect failed " + os.environ.get("FAKE_DOCKER_MARKER", ""), file=sys.stderr)
        raise SystemExit(2)
    print(local)
    raise SystemExit(0)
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
    def run_helper(self, tmp, log_root, *, mode="valid", payload=None, local=None,
                   marker=MARKER, extra_env=None):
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
                "FAKE_DOCKER_MARKER": marker,
                "FAKE_DOCKER_LOCAL_IMAGE": local_inspect_json(local),
            }
        )
        if payload is not None:
            env["FAKE_DOCKER_PAYLOAD"] = json.dumps(payload)
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [sys.executable, str(HELPER), "--step", "trivy-amd64", "--arch", "amd64",
             "--image", IMAGE],
            env=env, capture_output=True, text=True, timeout=20,
        )
    def test_noisy_stderr_and_stdout_with_valid_json_report(self):
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as log_root:
            result = self.run_helper(tmp, log_root, payload=report())
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 0, output)
            self.assertIn("phase=start", result.stdout)
            self.assertIn("critical=0 fixable_high=0 unfixed_high=0 results=1 inventory=present", result.stdout)
            self.assertIn("phase=end status=PASS exit=0", result.stdout)
            self.assertNotIn(MARKER, output)
            self.assertEqual(list(Path(log_root).iterdir()), [])

    def test_pinned_trivy_077_scratch_output_without_results_is_accepted(self):
        # Reproduced with pinned Trivy 0.77.0 on a synthetic FROM scratch
        # fixture: SchemaVersion 2, ArtifactType container_image, full Metadata,
        # and no Results key at all. The full report shape is reconstructed
        # in-test so no raw scanner report is committed publicly.
        fixture = report(results_mode="absent")
        fixture["ArtifactID"] = "sha256:" + "e" * 64
        self.assertEqual(fixture["Trivy"]["Version"], "0.77.0")
        self.assertNotIn("Results", fixture)
        local = {
            "ImageID": fixture["Metadata"]["ImageID"],
            "Os": fixture["Metadata"]["ImageConfig"]["os"],
            "Architecture": fixture["Metadata"]["ImageConfig"]["architecture"],
            "DiffIDs": fixture["Metadata"]["DiffIDs"],
        }
        counts = trivy_scan.evaluate_report(fixture, fixture["ArtifactName"], local)
        self.assertEqual(counts, {
            "critical": 0,
            "fixable_high": 0,
            "unfixed_high": 0,
            "results": 0,
            "inventory": "none",
        })
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as log_root:
            result = self.run_helper(tmp, log_root, payload=fixture, local=local)
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 0, output)
            self.assertIn("results=0 inventory=none", result.stdout)
            self.assertIn("phase=end status=PASS exit=0", result.stdout)
            self.assertNotIn(MARKER, output)

    def test_empty_null_and_absent_results_require_complete_matching_metadata(self):
        for mode in ("empty", "null", "absent"):
            with self.subTest(mode=mode):
                doc = report(results=[] if mode == "empty" else None,
                             results_mode="null" if mode == "null" else "absent")
                if mode == "empty":
                    doc["Results"] = []
                counts = trivy_scan.evaluate_report(doc, IMAGE, LOCAL_IMAGE)
                self.assertEqual(counts["results"], 0)
                self.assertEqual(counts["inventory"], "none")
                with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as log_root:
                    result = self.run_helper(tmp, log_root, payload=doc)
                    output = result.stdout + result.stderr
                    self.assertEqual(result.returncode, 0, output)
                    self.assertIn("inventory=none", result.stdout)

        for mode in ("wrong-string", "wrong-dict"):
            with self.subTest(mode=mode):
                doc = report(results_mode=mode)
                with self.assertRaises(trivy_scan.ReportError) as ctx:
                    trivy_scan.evaluate_report(doc, IMAGE, LOCAL_IMAGE)
                self.assertEqual(ctx.exception.reason, "trivy_report_schema_invalid")
                self.assertEqual(ctx.exception.detail, "Results")

    def test_missing_or_mismatched_metadata_and_local_image_fail_closed(self):
        base = report()
        cases = [
            ("missing_metadata", {k: v for k, v in base.items() if k != "Metadata"},
             LOCAL_IMAGE, "trivy_report_schema_invalid", "Metadata"),
            ("wrong_reference", report(metadata={**make_metadata(), "Reference": "local/other:x"}),
             LOCAL_IMAGE, "trivy_report_target_mismatch", "Metadata.Reference"),
            ("wrong_image_id", report(metadata=make_metadata(image_id="sha256:" + "d" * 64)),
             LOCAL_IMAGE, "trivy_report_image_metadata_mismatch", "ImageID"),
            ("truncated_layers", report(metadata={**make_metadata(), "Layers": []}),
             LOCAL_IMAGE, "trivy_report_schema_invalid", "Metadata.Layers"),
            ("bad_diff_ids", report(metadata={**make_metadata(), "DiffIDs": ["not-sha"]}),
             LOCAL_IMAGE, "trivy_report_schema_invalid", "Metadata.DiffIDs"),
            ("bad_rootfs", report(metadata={**make_metadata(), "ImageConfig": {
                **make_metadata()["ImageConfig"], "rootfs": {"type": "layers", "diff_ids": []}}}),
             LOCAL_IMAGE, "trivy_report_schema_invalid", "Metadata.ImageConfig.rootfs"),
            ("local_arch_mismatch", report(),
             {**LOCAL_IMAGE, "Architecture": "arm64"},
             "trivy_report_image_metadata_mismatch", "Architecture"),
        ]
        for name, doc, local, reason, detail in cases:
            with self.subTest(name=name):
                with self.assertRaises(trivy_scan.ReportError) as ctx:
                    trivy_scan.evaluate_report(doc, IMAGE, local)
                self.assertEqual((ctx.exception.reason, ctx.exception.detail), (reason, detail))
        with self.assertRaises(trivy_scan.ReportError) as ctx:
            trivy_scan.evaluate_report(report(), IMAGE, None)
        self.assertEqual(ctx.exception.reason, "trivy_local_image_metadata_invalid")

    def test_missing_empty_and_malformed_reports_fail_closed_and_cleanup(self):
        expectations = {
            "missing": "reason=trivy_report_missing",
            "empty": "reason=trivy_report_empty",
            "malformed": "reason=trivy_report_invalid_json",
        }
        for mode, reason in expectations.items():
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as log_root:
                result = self.run_helper(tmp, log_root, mode=mode)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn("phase=end status=FAIL exit=1", result.stdout)
                self.assertIn(reason, result.stdout)
                self.assertNotIn(MARKER, result.stdout + result.stderr)
                self.assertEqual(list(Path(log_root).iterdir()), [])

    def test_local_image_inspect_failure_fails_closed_without_leak(self):
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as log_root:
            result = self.run_helper(
                tmp, log_root, payload=report(), extra_env={"FAKE_DOCKER_LOCAL_IMAGE": ""}
            )
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 1, output)
            self.assertIn("reason=trivy_local_image_inspect_failed", result.stdout)
            self.assertNotIn(MARKER, output)
            self.assertEqual(list(Path(log_root).iterdir()), [])

    def test_scanner_failure_preserves_exit_and_classifies_without_leaking(self):
        cases = [
            ("exit", "125", "container_runtime_unavailable"),
            ("timeout", "1", "scanner_timeout"),
        ]
        for mode, expected_exit, category in cases:
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as log_root:
                result = self.run_helper(
                    tmp, log_root, mode=mode,
                    extra_env={"FAKE_DOCKER_EXIT": expected_exit},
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
                result = self.run_helper(tmp, log_root, payload=report(vulns))
                self.assertEqual(result.returncode, expected_rc, result.stdout)
                self.assertIn(expected_counts, result.stdout)
                self.assertIn(f"phase=end status={expected_status}", result.stdout)
                if expected_rc == 1:
                    self.assertIn("reason=trivy_policy_violation", result.stdout)
                self.assertNotIn(MARKER, result.stdout + result.stderr)
                self.assertEqual(list(Path(log_root).iterdir()), [])

    def test_non_scratch_report_with_results_is_validated_as_present_inventory(self):
        doc = report([{"Severity": "HIGH", "FixedVersion": ""}])
        counts = trivy_scan.evaluate_report(doc, IMAGE, LOCAL_IMAGE)
        self.assertEqual(counts["results"], 1)
        self.assertEqual(counts["inventory"], "present")
        self.assertEqual(counts["unfixed_high"], 1)

    def test_evaluate_report_rejects_wrong_target_schema_and_severity(self):
        with self.assertRaises(trivy_scan.ReportError) as ctx:
            trivy_scan.evaluate_report(report(artifact="local/nexus:arm64"), IMAGE, LOCAL_IMAGE)
        self.assertEqual(ctx.exception.reason, "trivy_report_target_mismatch")

        with self.assertRaises(trivy_scan.ReportError) as ctx:
            trivy_scan.evaluate_report(report(artifact_type="filesystem"), IMAGE, LOCAL_IMAGE)
        self.assertEqual(ctx.exception.reason, "trivy_report_schema_invalid")

        with self.assertRaises(trivy_scan.ReportError) as ctx:
            trivy_scan.evaluate_report(report([{"Severity": "SEVERE"}]), IMAGE, LOCAL_IMAGE)
        self.assertEqual(ctx.exception.reason, "trivy_report_schema_invalid")

        with self.assertRaises(trivy_scan.ReportError) as ctx:
            trivy_scan.evaluate_report(report(schema=1), IMAGE, LOCAL_IMAGE)
        self.assertEqual(ctx.exception.reason, "trivy_report_schema_invalid")


if __name__ == "__main__":
    unittest.main()
