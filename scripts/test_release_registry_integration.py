#!/usr/bin/env python3
"""Optional harmless local-registry integration fixture for release publication.

This test is skipped unless RUN_LOCAL_REGISTRY_INTEGRATION=1. It starts a
disposable local registry container, builds tiny synthetic FROM scratch images
with the expected revision/version labels, and runs the real
scripts/release_registry.py plan/stage/publish/publish-resume CLI against it.
No proprietary Nexus source/binary or external registry is used.
"""

import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
HELPER = SCRIPT_DIR / "release_registry.py"
REGISTRY_IMAGE = os.environ.get(
    "LOCAL_REGISTRY_IMAGE",
    "registry:2@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373",
)
RUN = os.environ.get("RUN_LOCAL_REGISTRY_INTEGRATION") == "1"


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def run(command, **kwargs):
    return subprocess.run(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=kwargs.pop("timeout", 120),
        **kwargs,
    )


@unittest.skipUnless(RUN, "set RUN_LOCAL_REGISTRY_INTEGRATION=1 to run local registry fixture")
class LocalRegistryIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if shutil.which("docker") is None:
            raise unittest.SkipTest("docker CLI not available")
        cls.tmp = tempfile.TemporaryDirectory(prefix="nexus-local-registry-")
        cls.port = free_port()
        cls.container = f"nexus-local-registry-test-{os.getpid()}"
        cls.sha = "c" * 40
        cls.version = "9.9.9"
        cls.repo = f"localhost:{cls.port}/local/nexus"
        cls.local_images = {}
        cls.created = False
        if run(["docker", "image", "inspect", REGISTRY_IMAGE]).returncode != 0:
            pulled = run(["docker", "pull", REGISTRY_IMAGE], timeout=180)
            if pulled.returncode != 0:
                raise unittest.SkipTest(f"local registry fixture image unavailable: {pulled.returncode}")
        started = run(
            [
                "docker", "run", "-d", "--rm", "--name", cls.container,
                "-p", f"127.0.0.1:{cls.port}:5000", REGISTRY_IMAGE,
            ]
        )
        if started.returncode != 0:
            raise RuntimeError(f"failed to start local registry: {started.returncode}")
        cls.created = True
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{cls.port}/v2/", timeout=2) as response:
                    if response.status == 200:
                        break
            except (urllib.error.URLError, TimeoutError, OSError):
                time.sleep(0.2)
        else:
            raise unittest.SkipTest("local registry did not become ready")
        context = Path(cls.tmp.name) / "ctx"
        context.mkdir()
        (context / "Dockerfile").write_text(
            "FROM scratch\n"
            "ARG SOURCE_REVISION\n"
            "ARG NEXUS_VERSION\n"
            "LABEL org.opencontainers.image.revision=$SOURCE_REVISION \\\n"
            "      org.opencontainers.image.version=$NEXUS_VERSION\n"
            "COPY payload.txt /payload.txt\n",
            encoding="utf-8",
        )
        (context / "payload.txt").write_text("harmless synthetic local registry fixture\n", encoding="utf-8")
        for arch in ("amd64", "arm64"):
            local_image = f"local/nexus-int-{os.getpid()}:{arch}"
            built = run(
                [
                    "docker", "buildx", "build",
                    "--platform", f"linux/{arch}",
                    "--provenance=false", "--sbom=false", "--load",
                    "--build-arg", f"SOURCE_REVISION={cls.sha}",
                    "--build-arg", f"NEXUS_VERSION={cls.version}",
                    "-t", local_image, str(context),
                ],
                timeout=180,
            )
            if built.returncode != 0:
                cls.tearDownClass()
                raise RuntimeError(f"synthetic {arch} image build failed")
            cls.local_images[arch] = local_image

    @classmethod
    def tearDownClass(cls):
        if getattr(cls, "created", False):
            run(["docker", "rm", "-f", cls.container], timeout=30)
        cleanup_refs = list(getattr(cls, "local_images", {}).values())
        if hasattr(cls, "repo"):
            cleanup_refs.extend(
                [
                    f"{cls.repo}:sha-{cls.sha}-amd64",
                    f"{cls.repo}:sha-{cls.sha}-arm64",
                    f"{cls.repo}:v{cls.version}",
                    f"{cls.repo}:sha-{cls.sha}",
                    f"{cls.repo}:latest",
                ]
            )
        for image in cleanup_refs:
            run(["docker", "image", "rm", "-f", image], timeout=30)
        if hasattr(cls, "tmp"):
            cls.tmp.cleanup()

    def cli(self, *args):
        env = os.environ.copy()
        env["NEXUS_RELEASE_LOCAL_REGISTRY_TEST"] = "1"
        return subprocess.run(
            [sys.executable, str(HELPER), *args],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=120,
        )

    def inspect_digest(self, ref):
        result = run(
            ["docker", "buildx", "imagetools", "inspect", "--format", "{{.Manifest.Digest}}", ref]
        )
        self.assertEqual(result.returncode, 0, result.stdout)
        digest = result.stdout.strip()
        self.assertRegex(digest, r"^sha256:[0-9a-f]{64}$")
        return digest

    def test_complete_publication_path_against_real_local_registry(self):
        plan = self.cli(
            "plan", "--repo", self.repo, "--version", self.version,
            "--pinned-sha", self.sha,
        )
        self.assertEqual(plan.returncode, 0, plan.stdout)
        self.assertIn("resume=false", plan.stdout)

        staged = {}
        for arch in ("amd64", "arm64"):
            result = self.cli(
                "stage", "--repo", self.repo, "--arch", arch,
                "--local-image", self.local_images[arch],
                "--staging-tag", f"sha-{self.sha}-{arch}",
                "--pinned-sha", self.sha, "--version", self.version,
            )
            self.assertEqual(result.returncode, 0, result.stdout)
            match = re.search(r"digest=(sha256:[0-9a-f]{64})", result.stdout)
            self.assertIsNotNone(match, result.stdout)
            staged[arch] = match.group(1)
            self.assertEqual(
                self.inspect_digest(f"{self.repo}:sha-{self.sha}-{arch}"),
                staged[arch],
            )

        publish = self.cli(
            "publish", "--repo", self.repo, "--version", self.version,
            "--pinned-sha", self.sha, "--resume", "false",
            "--amd64-digest", staged["amd64"],
            "--arm64-digest", staged["arm64"],
        )
        self.assertEqual(publish.returncode, 0, publish.stdout)
        published_line = next(
            (line for line in publish.stdout.splitlines()
             if "check=version_and_latest_published " in line),
            "",
        )
        match = re.search(r"\bdigest=(sha256:[0-9a-f]{64})", published_line)
        self.assertIsNotNone(match, publish.stdout)
        index_digest = match.group(1)
        for tag in (f"v{self.version}", f"sha-{self.sha}", "latest"):
            self.assertEqual(self.inspect_digest(f"{self.repo}:{tag}"), index_digest)
        raw = run(
            ["docker", "buildx", "imagetools", "inspect", "--raw", f"{self.repo}@{index_digest}"]
        )
        self.assertEqual(raw.returncode, 0, raw.stdout)
        manifests = json.loads(raw.stdout)["manifests"]
        self.assertEqual(
            {(m["platform"]["os"], m["platform"]["architecture"]) for m in manifests},
            {("linux", "amd64"), ("linux", "arm64")},
        )
        self.assertEqual(
            {m["platform"]["architecture"]: m["digest"] for m in manifests},
            staged,
        )

        resume_plan = self.cli(
            "plan", "--repo", self.repo, "--version", self.version,
            "--pinned-sha", self.sha,
            "--resume-digest", index_digest,
            "--resume-amd64-digest", staged["amd64"],
            "--resume-arm64-digest", staged["arm64"],
        )
        self.assertEqual(resume_plan.returncode, 0, resume_plan.stdout)
        self.assertIn("resume=true", resume_plan.stdout)

        resumed = self.cli(
            "publish", "--repo", self.repo, "--version", self.version,
            "--pinned-sha", self.sha, "--resume", "true",
            "--resume-digest", index_digest,
            "--resume-amd64-digest", staged["amd64"],
            "--resume-arm64-digest", staged["arm64"],
        )
        self.assertEqual(resumed.returncode, 0, resumed.stdout)
        self.assertIn("check=resumed_version_verified", resumed.stdout)
        self.assertEqual(self.inspect_digest(f"{self.repo}:latest"), index_digest)


if __name__ == "__main__":
    unittest.main()
