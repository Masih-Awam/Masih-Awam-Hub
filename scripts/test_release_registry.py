#!/usr/bin/env python3
"""Offline mocked tests for digest-bound release state and promotion."""

import contextlib
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import release_registry as rr  # noqa: E402

REPO = "ghcr.io/masih-awam/masih-awam-nexus"
SHA = "a" * 40
VERSION = "0.1.2"
SECRET = "SECRET_REGISTRY_TOKEN_DO_NOT_PRINT"


def digest_for(text):
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()


def image_digest(arch, sha=SHA, version=VERSION):
    return digest_for(f"image:{arch}:{sha}:{version}")


def index_digest(amd64, arm64):
    return digest_for(f"index:{amd64}:{arm64}")


class FakeRegistry:
    def __init__(self):
        self.tags = {}
        self.images = {}
        self.indexes = {}
        self.local_images = {}
        self.commands = []
        self.push_output = None
        self.push_rc = 0
        self.create_fail_tags = False
        self.create_only_first_tag = False
        self.create_divergent_tags = False
        self.latest_failure = False
        self.latest_wrong_digest = False
        self.raw_override = {}
        self.inspect_failure = None
        self.absent_output = None
        self.tag_failure = False
        self.tag_identity_override = None
        self.create_sources = []

    def add_image(self, arch, sha=SHA, version=VERSION, *, label_sha=None, label_version=None, os_name="linux"):
        digest = image_digest(arch, label_sha or sha, label_version or version)
        self.images[digest] = {
            "os": os_name,
            "arch": arch,
            "labels": {
                rr.REVISION_LABEL: label_sha if label_sha is not None else sha,
                rr.VERSION_LABEL: label_version if label_version is not None else version,
            },
        }
        return digest

    def add_index(self, version_tag, sha_tag, amd64, arm64):
        digest = index_digest(amd64, arm64)
        self.indexes[digest] = {"amd64": amd64, "arm64": arm64}
        if version_tag:
            self.tags[version_tag] = digest
        if sha_tag:
            self.tags[sha_tag] = digest
        return digest

    def add_local_image(self, name, arch, sha=SHA, version=VERSION, *, label_sha=None, label_version=None, image_id=None):
        sha_label = label_sha if label_sha is not None else sha
        ver_label = label_version if label_version is not None else version
        self.local_images[name] = {
            "Id": image_id or digest_for(f"local:{name}:{arch}:{sha_label}:{ver_label}"),
            "Os": "linux",
            "Architecture": arch,
            "Config": {
                "Labels": {
                    rr.REVISION_LABEL: sha_label,
                    rr.VERSION_LABEL: ver_label,
                }
            },
        }

    @staticmethod
    def _parse_ref(repo, reference):
        if "@" in reference:
            return reference
        return reference

    def _resolve(self, reference):
        if "@" in reference:
            return reference.split("@", 1)[1]
        tag = reference.split(":", 1)[1]
        return self.tags.get(tag)

    def _raw(self, reference):
        digest = self._resolve(reference)
        if digest is None:
            return None
        if digest in self.indexes:
            children = self.indexes[digest]
            return {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "manifests": [
                    {
                        "mediaType": "application/vnd.oci.image.manifest.v1+json",
                        "digest": children[arch],
                        "platform": {"os": "linux", "architecture": arch},
                    }
                    for arch in ("amd64", "arm64")
                ],
            }
        if digest in self.images:
            return {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {"digest": digest_for("config:" + digest)},
                "layers": [],
            }
        return None

    def _absent(self, ref):
        text = self.absent_output(ref) if callable(self.absent_output) else self.absent_output
        if text is None:
            text = f"ERROR: {ref}: not found\n"
        return 1, text

    def __call__(self, command):
        self.commands.append(list(command))
        if self.inspect_failure is not None and command[:2] == ["docker", "buildx"]:
            return 1, self.inspect_failure
        if command[:2] == ["docker", "pull"]:
            ref = command[2]
            digest = ref.split("@", 1)[1] if "@" in ref else ""
            image = self.images.get(digest)
            if image is None:
                return 1, "manifest unknown " + SECRET
            self.local_images[ref] = {
                "Id": digest_for("pulled:" + digest),
                "Os": "linux",
                "Architecture": image["arch"],
                "Config": {"Labels": dict(image["labels"])},
            }
            return 0, ""
        if command[:2] == ["docker", "tag"]:
            source, target = command[2], command[3]
            if self.tag_failure:
                return 1, "Error response from daemon: No such image: " + source + " " + SECRET
            if source not in self.local_images:
                return 1, "no such image " + SECRET
            doc = json.loads(json.dumps(self.local_images[source]))
            if self.tag_identity_override is not None:
                doc["Id"] = self.tag_identity_override
            self.local_images[target] = doc
            return 0, ""
        if command[:3] == ["docker", "image", "inspect"]:
            rest = command[3:]
            fmt = None
            if rest[:1] == ["--format"] and len(rest) >= 3:
                fmt = rest[1]
                name = rest[2]
            else:
                name = rest[0] if rest else ""
            if name not in self.local_images:
                return 1, "no such image " + SECRET
            if fmt == "{{.Id}}":
                return 0, self.local_images[name]["Id"] + "\n"
            return 0, json.dumps([self.local_images[name]])
        if command[:4] == ["docker", "buildx", "imagetools", "inspect"]:
            fmt = None
            raw = False
            if "--format" in command:
                fmt = command[command.index("--format") + 1]
            if "--raw" in command:
                raw = True
            ref = command[-1]
            if raw and ref in self.raw_override:
                return 0, self.raw_override[ref]
            if raw:
                doc = self._raw(ref)
                if doc is None:
                    return self._absent(ref)
                return 0, json.dumps(doc)
            digest = self._resolve(ref)
            if digest is None:
                return self._absent(ref)
            if fmt == "{{.Manifest.Digest}}":
                return 0, digest + "\n"
            if fmt == "{{json .Image}}":
                if digest in self.images:
                    img = self.images[digest]
                    return 0, json.dumps(
                        {
                            "os": img["os"],
                            "architecture": img["arch"],
                            "config": {"Labels": img["labels"]},
                        }
                    )
                if digest in self.indexes:
                    out = {}
                    for arch in ("amd64", "arm64"):
                        child = self.indexes[digest][arch]
                        img = self.images[child]
                        out[f"linux/{arch}"] = {
                            "os": img["os"],
                            "architecture": img["arch"],
                            "config": {"Labels": img["labels"]},
                        }
                    return 0, json.dumps(out)
            return 1, "unsupported inspect format " + SECRET
        if command == ["docker", "push", command[-1]]:
            ref = command[-1]
            tag = ref.split(":", 1)[1]
            if tag in self.tags:
                return 1, "denied: overwrite " + SECRET
            local = self.local_images.get(ref)
            if local is None:
                self.push_rc = 1
                return 1, "An image does not exist locally with the tag: " + ref + " " + SECRET
            arch = local["Architecture"]
            digest = image_digest(arch)
            self.images[digest] = {
                "os": "linux",
                "arch": arch,
                "labels": dict(local["Config"]["Labels"]),
            }
            self.tags[tag] = digest
            out = self.push_output
            if out is None:
                out = f"{tag}: digest: {digest} size: 123\n"
            return self.push_rc, out
        if command[:4] == ["docker", "buildx", "imagetools", "create"]:
            tags = []
            sources = []
            i = 4
            while i < len(command):
                if command[i] == "-t":
                    tags.append(command[i + 1])
                    i += 2
                else:
                    sources.append(command[i])
                    i += 1
            self.create_sources.append(list(sources))
            if tags and tags[0].endswith(":latest"):
                if self.latest_failure:
                    return 1, "denied latest failure " + SECRET
                if self.latest_wrong_digest:
                    self.tags["latest"] = image_digest("amd64", "b" * 40, "9.9.9")
                    return 0, ""
                source_digest = sources[0].split("@", 1)[1]
                self.tags["latest"] = source_digest
                return 0, ""
            if self.create_fail_tags:
                return 1, "denied manifest create " + SECRET
            if tags and tags[0].split(":", 1)[1].startswith("v"):
                # tags list is repo:v... and repo:sha-...
                pass
            if len(sources) == 1 and "@" in sources[0]:
                source_digest = sources[0].split("@", 1)[1]
                if source_digest in self.indexes:
                    new_digest = source_digest
                else:
                    arch = self.images[source_digest]["arch"]
                    other = "arm64" if arch == "amd64" else "amd64"
                    new_digest = index_digest(
                        source_digest if arch == "amd64" else image_digest(other),
                        source_digest if arch == "arm64" else image_digest(other),
                    )
            else:
                children = [s.split("@", 1)[1] for s in sources]
                amd64 = next(d for d in children if self.images[d]["arch"] == "amd64")
                arm64 = next(d for d in children if self.images[d]["arch"] == "arm64")
                new_digest = index_digest(amd64, arm64)
                self.indexes[new_digest] = {"amd64": amd64, "arm64": arm64}
            short_tags = [t.split("/", 2)[-1].split(":", 1)[1] for t in tags]
            for idx, t in enumerate(tags):
                short = short_tags[idx]
                if self.create_only_first_tag and idx > 0:
                    continue
                if self.create_divergent_tags and idx > 0:
                    self.tags[short] = image_digest("arm64")
                else:
                    self.tags[short] = new_digest
            return 0, ""
        raise AssertionError(f"unexpected command: {command}")


class ReleaseRegistryTests(unittest.TestCase):
    def run_main(self, argv, registry):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = rr.main(argv, run_command=registry)
        return code, out.getvalue()

    def plan_args(
        self, output_file=None, bootstrap="false",
        resume_digest="", resume_amd64="", resume_arm64="",
    ):
        args = [
            "plan", "--repo", REPO, "--version", VERSION, "--pinned-sha", SHA,
            "--bootstrap-required", bootstrap,
            "--resume-digest", resume_digest,
            "--resume-amd64-digest", resume_amd64,
            "--resume-arm64-digest", resume_arm64,
        ]
        if output_file:
            args += ["--github-output", str(output_file)]
        return args

    def test_plan_fresh_and_bootstrap_skip_registry(self):
        with tempfile.TemporaryDirectory() as tmp:
            registry = FakeRegistry()
            output = Path(tmp) / "out"
            code, _ = self.run_main(self.plan_args(output), registry)
            self.assertEqual(code, 0)
            self.assertIn("resume=false", output.read_text())
            self.assertIn("resume_digest=\n", output.read_text())
            calls = len(registry.commands)
            code, _ = self.run_main(self.plan_args(output, bootstrap="true"), registry)
            self.assertEqual(code, 0)
            self.assertEqual(len(registry.commands), calls)

    def test_plan_partial_divergent_and_stale_states(self):
        cases = [
            ("only_version", ["v" + VERSION], "inconsistent_partial_release_tags"),
            ("only_sha", [f"sha-{SHA}"], "inconsistent_partial_release_tags"),
            ("stale_staging", [f"sha-{SHA}-amd64"], "stale_staging_tags_present"),
        ]
        for name, tags, reason in cases:
            with self.subTest(name=name):
                registry = FakeRegistry()
                for tag in tags:
                    registry.tags[tag] = image_digest("amd64")
                code, output = self.run_main(self.plan_args(), registry)
                self.assertEqual(code, 1)
                self.assertIn(f"status=FAIL reason={reason}", output)
                self.assertNotIn(SECRET, output)

        registry = FakeRegistry()
        registry.tags["v" + VERSION] = image_digest("amd64")
        registry.tags[f"sha-{SHA}"] = image_digest("arm64")
        code, output = self.run_main(self.plan_args(), registry)
        self.assertEqual(code, 1)
        self.assertIn("inconsistent_partial_release_tags", output)

    def test_plan_resume_requires_and_binds_previously_verified_evidence(self):
        registry = FakeRegistry()
        amd64 = registry.add_image("amd64")
        arm64 = registry.add_image("arm64")
        digest = registry.add_index("v" + VERSION, f"sha-{SHA}", amd64, arm64)
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "out"
            code, out = self.run_main(self.plan_args(output), registry)
            self.assertEqual(code, 1)
            self.assertIn("resume_evidence_required", out)
            for name, args, reason in (
                ("incomplete", (digest, amd64, ""), "resume_evidence_incomplete"),
                ("index_mismatch", (image_digest("arm64"), amd64, arm64), "resume_evidence_digest_mismatch"),
                ("child_mismatch", (digest, amd64, image_digest("amd64", "b" * 40, VERSION)), "release_index_children_mismatch"),
            ):
                with self.subTest(name=name):
                    code, out = self.run_main(
                        self.plan_args(resume_digest=args[0], resume_amd64=args[1], resume_arm64=args[2]),
                        registry,
                    )
                    self.assertEqual(code, 1)
                    self.assertIn(reason, out)
            code, out = self.run_main(
                self.plan_args(
                    output, resume_digest=digest,
                    resume_amd64=amd64, resume_arm64=arm64,
                ),
                registry,
            )
            self.assertEqual(code, 0, out)
            text = output.read_text()
            self.assertIn("resume=true\n", text)
            self.assertIn(f"resume_digest={digest}\n", text)
            self.assertIn(f"resume_amd64_digest={amd64}\n", text)
            self.assertIn(f"resume_arm64_digest={arm64}\n", text)

    def test_plan_rejects_resume_evidence_without_immutable_tags(self):
        registry = FakeRegistry()
        code, output = self.run_main(
            self.plan_args(
                resume_digest=image_digest("amd64"),
                resume_amd64=image_digest("amd64"),
                resume_arm64=image_digest("arm64"),
            ),
            registry,
        )
        self.assertEqual(code, 1)
        self.assertIn("resume_evidence_without_immutable_tags", output)

    def test_plan_resume_rejects_bad_labels_and_platforms(self):
        registry = FakeRegistry()
        amd64 = registry.add_image("amd64", label_version="9.9.9")
        arm64 = registry.add_image("arm64")
        digest = registry.add_index("v" + VERSION, f"sha-{SHA}", amd64, arm64)
        code, output = self.run_main(
            self.plan_args(resume_digest=digest, resume_amd64=amd64, resume_arm64=arm64),
            registry,
        )
        self.assertEqual(code, 1)
        self.assertIn("registry_labels_mismatch", output)

        registry = FakeRegistry()
        amd64 = registry.add_image("amd64")
        arm64 = registry.add_image("arm64")
        digest = registry.add_index("v" + VERSION, f"sha-{SHA}", amd64, arm64)
        registry.raw_override[f"{REPO}@{digest}"] = json.dumps(
            {"manifests": [{"digest": amd64, "platform": {"os": "linux", "architecture": "amd64"}}]}
        )
        code, output = self.run_main(
            self.plan_args(resume_digest=digest, resume_amd64=amd64, resume_arm64=arm64),
            registry,
        )
        self.assertEqual(code, 1)
        self.assertIn("release_index_platform_count", output)

    def test_plan_strict_not_found_only_accepts_exact_reference_absence(self):
        exact_cases = [
            lambda ref: f"ERROR: {ref}: not found\n",
            lambda ref: f"ERROR: {ref}: manifest unknown\n",
            lambda ref: f"{ref}: not found\n",
        ]
        for maker in exact_cases:
            with self.subTest(output=maker("REF")):
                registry = FakeRegistry()
                registry.absent_output = maker
                code, out = self.run_main(self.plan_args(), registry)
                self.assertEqual(code, 0, out)
                self.assertIn("resume=false", out)
        strict_failures = [
            "ERROR: docker: not found\n",
            "HTTP 404 Not Found\n",
            f"ERROR: {REPO}:other-tag: not found\n",
            f"ERROR: {REPO}:v{VERSION}: unauthorized\n",
            f"error: {REPO}:v{VERSION}: not found extra\n",
            f"failed to resolve reference {REPO}:v{VERSION}: not found\n",
        ]
        for output in strict_failures:
            with self.subTest(output=output):
                registry = FakeRegistry()
                registry.absent_output = output
                code, out = self.run_main(self.plan_args(), registry)
                self.assertEqual(code, 1, out)
                self.assertIn("status=FAIL reason=registry_inspect_failed_", out)
                self.assertNotIn(SECRET, out)
                self.assertNotIn("resume=false", out)

        mixed_errors = [
            lambda ref: f"ERROR: {ref}: not found\nERROR: denied: authentication required\n",
            lambda ref: f"ERROR: failed to authorize: 401 Unauthorized\nERROR: {ref}: not found\n",
            lambda ref: f"ERROR: docker daemon not running\nERROR: {ref}: manifest unknown\n",
            lambda ref: f"ERROR: {ref}: not found\nWarning: something else\n",
        ]
        for maker in mixed_errors:
            with self.subTest(mixed=maker("REF")):
                registry = FakeRegistry()
                registry.absent_output = maker
                code, out = self.run_main(self.plan_args(), registry)
                self.assertEqual(code, 1, out)
                self.assertIn("status=FAIL reason=registry_inspect_failed_", out)
                self.assertNotIn("resume=false", out)

    def test_stage_happy_path_validates_local_and_remote_labels_by_digest(self):
        registry = FakeRegistry()
        registry.add_local_image("local/nexus:amd64", "amd64")
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "out"
            code, out = self.run_main(
                [
                    "stage", "--repo", REPO, "--arch", "amd64",
                    "--local-image", "local/nexus:amd64",
                    "--staging-tag", f"sha-{SHA}-amd64",
                    "--pinned-sha", SHA, "--version", VERSION,
                    "--github-output", str(output),
                ],
                registry,
            )
            self.assertEqual(code, 0, out)
            digest = image_digest("amd64")
            self.assertIn(f"digest={digest}", output.read_text())
            self.assertIn(f"digest={digest}", out)
            self.assertEqual(registry.tags[f"sha-{SHA}-amd64"], digest)
            push_cmds = [c for c in registry.commands if c[:2] == ["docker", "push"]]
            self.assertEqual(len(push_cmds), 1)

    def test_stage_tags_and_verifies_identity_before_push_in_exact_sequence(self):
        registry = FakeRegistry()
        registry.add_local_image("local/nexus:amd64", "amd64")
        code, output = self.run_main(
            [
                "stage", "--repo", REPO, "--arch", "amd64",
                "--local-image", "local/nexus:amd64",
                "--staging-tag", f"sha-{SHA}-amd64",
                "--pinned-sha", SHA, "--version", VERSION,
            ],
            registry,
        )
        self.assertEqual(code, 0, output)
        ref = f"{REPO}:sha-{SHA}-amd64"
        tag_index = registry.commands.index(["docker", "tag", "local/nexus:amd64", ref])
        inspect_index = registry.commands.index(
            ["docker", "image", "inspect", "--format", "{{.Id}}", ref]
        )
        push_index = registry.commands.index(["docker", "push", ref])
        self.assertLess(tag_index, inspect_index)
        self.assertLess(inspect_index, push_index)

    def test_stage_tag_failure_and_identity_mismatch_prevent_push(self):
        registry = FakeRegistry()
        registry.add_local_image("local/nexus:amd64", "amd64")
        registry.tag_failure = True
        code, output = self.run_main(
            [
                "stage", "--repo", REPO, "--arch", "amd64",
                "--local-image", "local/nexus:amd64",
                "--staging-tag", f"sha-{SHA}-amd64",
                "--pinned-sha", SHA, "--version", VERSION,
            ],
            registry,
        )
        self.assertEqual(code, 1)
        self.assertIn("staging_tag_failed_local_image_not_found", output)
        self.assertNotIn(SECRET, output)
        self.assertFalse(any(c[:2] == ["docker", "push"] for c in registry.commands))

        registry = FakeRegistry()
        registry.add_local_image("local/nexus:amd64", "amd64")
        registry.tag_identity_override = "sha256:" + "f" * 64
        code, output = self.run_main(
            [
                "stage", "--repo", REPO, "--arch", "amd64",
                "--local-image", "local/nexus:amd64",
                "--staging-tag", f"sha-{SHA}-amd64",
                "--pinned-sha", SHA, "--version", VERSION,
            ],
            registry,
        )
        self.assertEqual(code, 1)
        self.assertIn("staging_tag_identity_mismatch", output)
        self.assertFalse(any(c[:2] == ["docker", "push"] for c in registry.commands))

    def test_stage_rejects_existing_tag_bad_local_metadata_and_push_leaks(self):
        registry = FakeRegistry()
        registry.add_local_image("local/nexus:amd64", "amd64")
        registry.tags[f"sha-{SHA}-amd64"] = image_digest("amd64")
        code, output = self.run_main(
            [
                "stage", "--repo", REPO, "--arch", "amd64",
                "--local-image", "local/nexus:amd64",
                "--staging-tag", f"sha-{SHA}-amd64",
                "--pinned-sha", SHA, "--version", VERSION,
            ],
            registry,
        )
        self.assertEqual(code, 1)
        self.assertIn("staging_tag_already_exists", output)

        registry = FakeRegistry()
        registry.add_local_image("local/nexus:amd64", "arm64")
        code, output = self.run_main(
            [
                "stage", "--repo", REPO, "--arch", "amd64",
                "--local-image", "local/nexus:amd64",
                "--staging-tag", f"sha-{SHA}-amd64",
                "--pinned-sha", SHA, "--version", VERSION,
            ],
            registry,
        )
        self.assertEqual(code, 1)
        self.assertIn("local_image_arch_mismatch", output)

        registry = FakeRegistry()
        registry.add_local_image("local/nexus:amd64", "amd64")
        registry.push_output = "error denied " + SECRET
        registry.push_rc = 1
        code, output = self.run_main(
            [
                "stage", "--repo", REPO, "--arch", "amd64",
                "--local-image", "local/nexus:amd64",
                "--staging-tag", f"sha-{SHA}-amd64",
                "--pinned-sha", SHA, "--version", VERSION,
            ],
            registry,
        )
        self.assertEqual(code, 1)
        self.assertIn("staging_push_failed_permission_denied", output)
        self.assertNotIn(SECRET, output)

        registry = FakeRegistry()
        registry.add_local_image("local/nexus:amd64", "amd64")
        # push implementation writes a digest, override output only.
        registry.push_output = "pushed without digest " + SECRET
        code, output = self.run_main(
            [
                "stage", "--repo", REPO, "--arch", "amd64",
                "--local-image", "local/nexus:amd64",
                "--staging-tag", f"sha-{SHA}-amd64",
                "--pinned-sha", SHA, "--version", VERSION,
            ],
            registry,
        )
        self.assertEqual(code, 1)
        self.assertIn("staging_digest_unparseable", output)
        self.assertNotIn(SECRET, output)

    def test_pull_resume_pulls_exact_digest_checks_labels_arch_and_tags_local(self):
        registry = FakeRegistry()
        digest = registry.add_image("amd64")
        code, output = self.run_main(
            [
                "pull-resume", "--repo", REPO, "--digest", digest,
                "--arch", "amd64", "--local-tag", "local/nexus:amd64",
                "--pinned-sha", SHA, "--version", VERSION,
            ],
            registry,
        )
        self.assertEqual(code, 0, output)
        self.assertIn("status=PASS check=resume_image_prepared arch=amd64", output)
        self.assertIn(f"{REPO}@{digest}", registry.local_images)
        self.assertIn("local/nexus:amd64", registry.local_images)
        pull_cmds = [c for c in registry.commands if c[:2] == ["docker", "pull"]]
        self.assertEqual(pull_cmds, [["docker", "pull", f"{REPO}@{digest}"]])

        registry = FakeRegistry()
        bad_version = registry.add_image("amd64", label_version="9.9.9")
        code, output = self.run_main(
            [
                "pull-resume", "--repo", REPO, "--digest", bad_version,
                "--arch", "amd64", "--local-tag", "local/nexus:amd64",
                "--pinned-sha", SHA, "--version", VERSION,
            ],
            registry,
        )
        self.assertEqual(code, 1)
        self.assertIn("local_image_labels_mismatch", output)
        self.assertFalse(any(c[:2] == ["docker", "tag"] for c in registry.commands))

        registry = FakeRegistry()
        wrong_arch = registry.add_image("arm64")
        code, output = self.run_main(
            [
                "pull-resume", "--repo", REPO, "--digest", wrong_arch,
                "--arch", "amd64", "--local-tag", "local/nexus:amd64",
                "--pinned-sha", SHA, "--version", VERSION,
            ],
            registry,
        )
        self.assertEqual(code, 1)
        self.assertIn("local_image_arch_mismatch", output)
        self.assertFalse(any(c[:2] == ["docker", "tag"] for c in registry.commands))

        registry = FakeRegistry()
        missing = "sha256:" + "f" * 64
        code, output = self.run_main(
            [
                "pull-resume", "--repo", REPO, "--digest", missing,
                "--arch", "amd64", "--local-tag", "local/nexus:amd64",
                "--pinned-sha", SHA, "--version", VERSION,
            ],
            registry,
        )
        self.assertEqual(code, 1)
        self.assertIn("resume_pull_failed", output)
        self.assertNotIn(SECRET, output)

    def test_publish_fresh_binds_job_digests_and_updates_latest_by_digest(self):
        registry = FakeRegistry()
        amd64 = registry.add_image("amd64")
        arm64 = registry.add_image("arm64")
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "out"
            code, out = self.run_main(
                [
                    "publish", "--repo", REPO, "--version", VERSION,
                    "--pinned-sha", SHA, "--resume", "false",
                    "--amd64-digest", amd64, "--arm64-digest", arm64,
                    "--github-output", str(output),
                ],
                registry,
            )
            self.assertEqual(code, 0, out)
            expected_index = index_digest(amd64, arm64)
            self.assertIn(f"digest={expected_index}", output.read_text())
            self.assertEqual(registry.tags["v" + VERSION], expected_index)
            self.assertEqual(registry.tags[f"sha-{SHA}"], expected_index)
            self.assertEqual(registry.tags["latest"], expected_index)
            self.assertEqual(
                registry.create_sources[0],
                [f"{REPO}@{amd64}", f"{REPO}@{arm64}"],
            )
            self.assertEqual(registry.create_sources[1], [f"{REPO}@{expected_index}"])

    def test_publish_fresh_rejects_conflict_bad_children_and_partial_or_failed_writes(self):
        registry = FakeRegistry()
        amd64 = registry.add_image("amd64")
        arm64 = registry.add_image("arm64")
        registry.tags["v" + VERSION] = image_digest("amd64")
        code, output = self.run_main(
            [
                "publish", "--repo", REPO, "--version", VERSION,
                "--pinned-sha", SHA, "--resume", "false",
                "--amd64-digest", amd64, "--arm64-digest", arm64,
            ],
            registry,
        )
        self.assertEqual(code, 1)
        self.assertIn("release_version_tag_conflict", output)

        registry = FakeRegistry()
        amd64 = registry.add_image("amd64")
        arm64 = registry.add_image("arm64", label_version="9.9.9")
        code, output = self.run_main(
            [
                "publish", "--repo", REPO, "--version", VERSION,
                "--pinned-sha", SHA, "--resume", "false",
                "--amd64-digest", amd64, "--arm64-digest", arm64,
            ],
            registry,
        )
        self.assertEqual(code, 1)
        self.assertIn("registry_labels_mismatch", output)

        for mode, reason in (
            ("fail", "release_manifest_create_failed_permission_denied"),
            ("only_first", "release_tags_missing_after_create"),
            ("divergent", "release_tags_differ_after_create"),
        ):
            with self.subTest(mode=mode):
                registry = FakeRegistry()
                amd64 = registry.add_image("amd64")
                arm64 = registry.add_image("arm64")
                if mode == "fail":
                    registry.create_fail_tags = True
                elif mode == "only_first":
                    registry.create_only_first_tag = True
                else:
                    registry.create_divergent_tags = True
                code, output = self.run_main(
                    [
                        "publish", "--repo", REPO, "--version", VERSION,
                        "--pinned-sha", SHA, "--resume", "false",
                        "--amd64-digest", amd64, "--arm64-digest", arm64,
                    ],
                    registry,
                )
                self.assertEqual(code, 1)
                self.assertIn(reason, output)
                self.assertNotIn(SECRET, output)

    def test_publish_latest_failure_and_mismatch_preserve_version_tags(self):
        for attr, reason in (
            ("latest_failure", "latest_update_failed_permission_denied"),
            ("latest_wrong_digest", "latest_digest_mismatch"),
        ):
            with self.subTest(reason=reason):
                registry = FakeRegistry()
                setattr(registry, attr, True)
                prior_latest = image_digest("amd64", "c" * 40, "0.1.1")
                registry.tags["latest"] = prior_latest
                amd64 = registry.add_image("amd64")
                arm64 = registry.add_image("arm64")
                code, output = self.run_main(
                    [
                        "publish", "--repo", REPO, "--version", VERSION,
                        "--pinned-sha", SHA, "--resume", "false",
                        "--amd64-digest", amd64, "--arm64-digest", arm64,
                    ],
                    registry,
                )
                self.assertEqual(code, 1)
                self.assertIn(reason, output)
                expected_index = index_digest(amd64, arm64)
                self.assertIn(
                    f"status=PASS check=version_manifest_published version={VERSION} "
                    f"digest={expected_index} amd64_digest={amd64} arm64_digest={arm64}",
                    output,
                )
                self.assertEqual(registry.tags["v" + VERSION], expected_index)
                self.assertEqual(registry.tags[f"sha-{SHA}"], expected_index)
                if attr == "latest_failure":
                    self.assertEqual(registry.tags["latest"], prior_latest)

    def test_publish_resume_updates_latest_by_verified_digest_only(self):
        registry = FakeRegistry()
        amd64 = registry.add_image("amd64")
        arm64 = registry.add_image("arm64")
        digest = registry.add_index("v" + VERSION, f"sha-{SHA}", amd64, arm64)
        code, output = self.run_main(
            [
                "publish", "--repo", REPO, "--version", VERSION,
                "--pinned-sha", SHA, "--resume", "true",
                "--resume-digest", digest,
                "--resume-amd64-digest", amd64,
                "--resume-arm64-digest", arm64,
            ],
            registry,
        )
        self.assertEqual(code, 0, output)
        self.assertEqual(registry.tags["latest"], digest)
        self.assertEqual(registry.create_sources, [[f"{REPO}@{digest}"]])

        registry.tags["latest"] = image_digest("arm64", "b" * 40, "9.9.9")
        registry = registry
        registry.tags["v" + VERSION] = image_digest("arm64")
        code, output = self.run_main(
            [
                "publish", "--repo", REPO, "--version", VERSION,
                "--pinned-sha", SHA, "--resume", "true",
                "--resume-digest", digest,
                "--resume-amd64-digest", amd64,
                "--resume-arm64-digest", arm64,
            ],
            registry,
        )
        self.assertEqual(code, 1)
        self.assertIn("inconsistent_partial_release_tags", output)

    def test_github_output_validation_and_invalid_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "out"
            with self.assertRaises(rr.OperationFailed):
                rr.write_github_outputs(path, [("bad\nkey", "x")])
            with self.assertRaises(rr.OperationFailed):
                rr.write_github_outputs(path, [("ok", "bad\nvalue")])
        for args in (
            ["plan", "--repo", "https://evil", "--version", VERSION, "--pinned-sha", SHA],
            ["plan", "--repo", "localhost:5000/local/nexus", "--version", VERSION, "--pinned-sha", SHA],
            ["plan", "--repo", REPO, "--version", "../x", "--pinned-sha", SHA],
            ["plan", "--repo", REPO, "--version", VERSION, "--pinned-sha", "abc"],
        ):
            code, output = self.run_main(args, FakeRegistry())
            self.assertEqual(code, 1)
            self.assertIn("status=FAIL reason=", output)


if __name__ == "__main__":
    unittest.main()
