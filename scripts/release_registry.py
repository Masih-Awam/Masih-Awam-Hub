#!/usr/bin/env python3
"""Digest-bound private GHCR release state, staging, and promotion helper.

All Docker/registry output is captured in-process and never emitted. Public
output is limited to fixed safe status tokens. Release promotion consumes the
exact per-architecture digests emitted by successful native stage jobs and
verifies registry manifests, labels, and platform sets before and after writes.
"""

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from ghcr_bootstrap import classify_registry_error  # noqa: E402

VERSION_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
TAG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")
ARCHES = ("amd64", "arm64")
PUSH_DIGEST_RE = re.compile(r"(?m)\bdigest:\s*(sha256:[0-9a-f]{64})\b")
REVISION_LABEL = "org.opencontainers.image.revision"
VERSION_LABEL = "org.opencontainers.image.version"
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
NOT_FOUND_TERMS = (
    "not found",
    "manifest unknown",
    "name unknown",
    "repository not found",
)


class OperationFailed(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def validate_version(value):
    if not isinstance(value, str) or not VERSION_RE.fullmatch(value):
        raise OperationFailed("invalid_version")
    return value


def validate_sha(value):
    if not isinstance(value, str) or not SHA_RE.fullmatch(value):
        raise OperationFailed("invalid_pinned_sha")
    return value


def validate_digest(value, reason="invalid_digest"):
    if not isinstance(value, str) or not DIGEST_RE.fullmatch(value):
        raise OperationFailed(reason)
    return value


LOCAL_REGISTRY_RE = re.compile(
    r"^(?:localhost|127\.0\.0\.1)(?::[0-9]{1,5})?/[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9._-]*$"
)


def validate_repo(value):
    if not isinstance(value, str):
        raise OperationFailed("invalid_repository")
    if re.fullmatch(r"ghcr\.io/[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9._-]*", value):
        return value
    if (
        os.environ.get("NEXUS_RELEASE_LOCAL_REGISTRY_TEST") == "1"
        and LOCAL_REGISTRY_RE.fullmatch(value)
    ):
        return value
    raise OperationFailed("invalid_repository")


def validate_arch(value):
    if value not in ARCHES:
        raise OperationFailed("invalid_arch")
    return value


def validate_tag(value):
    if not isinstance(value, str) or not TAG_RE.fullmatch(value):
        raise OperationFailed("invalid_tag")
    return value


def default_run_command(command):
    result = subprocess.run(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    return result.returncode, result.stdout


def _registry_error(output, fallback):
    diag = classify_registry_error(output)
    reason = f"{fallback}_{diag.category}"
    if diag.http_status is not None:
        reason += f"_http_{diag.http_status}"
    return reason


def is_strict_not_found_output(output, ref):
    """Return True only for an exact registry absence line naming this ref.

    Generic substrings such as "not found", daemon/executable errors, auth
    failures, wrong-reference errors, HTTP 404 text, or ambiguous scanner
    errors are never treated as an absent tag.
    """
    if not isinstance(output, str) or not isinstance(ref, str) or not ref:
        return False
    clean = ANSI_RE.sub("", output)
    lines = [line.strip() for line in clean.splitlines() if line.strip()]
    if len(lines) != 1:
        return False
    line = re.sub(r"^(?:ERROR|error):\s*", "", lines[0])
    pattern = re.compile(
        r"^" + re.escape(ref) + r":\s*(?:" + "|".join(re.escape(term) for term in NOT_FOUND_TERMS) + r")\.?$",
        re.IGNORECASE,
    )
    return bool(pattern.fullmatch(line))


def lookup_ref(repo, reference, run_command):
    """Return digest for repo:tag/repo@digest, or None only on strict absence."""
    ref = f"{repo}:{reference}" if "@" not in reference else f"{repo}{reference}"
    rc, output = run_command(
        ["docker", "buildx", "imagetools", "inspect", "--format", "{{.Manifest.Digest}}", ref]
    )
    if rc == 0:
        digest = output.strip()
        if not DIGEST_RE.fullmatch(digest):
            raise OperationFailed("registry_digest_invalid")
        return digest
    if rc != 0 and is_strict_not_found_output(output, ref):
        return None
    raise OperationFailed(_registry_error(output, "registry_inspect_failed"))


def inspect_raw(repo, reference, run_command):
    ref = f"{repo}:{reference}" if "@" not in reference else f"{repo}{reference}"
    rc, output = run_command(
        ["docker", "buildx", "imagetools", "inspect", "--raw", ref]
    )
    if rc != 0:
        raise OperationFailed(_registry_error(output, "registry_inspect_failed"))
    try:
        data = json.loads(output)
    except (json.JSONDecodeError, TypeError, ValueError):
        raise OperationFailed("registry_manifest_invalid") from None
    if not isinstance(data, dict):
        raise OperationFailed("registry_manifest_invalid")
    return data


def inspect_image_metadata(repo, digest, expected_arch, run_command):
    ref = f"{repo}@{digest}"
    rc, output = run_command(
        [
            "docker", "buildx", "imagetools", "inspect",
            "--format", "{{json .Image}}", ref,
        ]
    )
    if rc != 0:
        raise OperationFailed(_registry_error(output, "registry_confirmation_failed"))
    try:
        data = json.loads(output)
    except (json.JSONDecodeError, TypeError, ValueError):
        raise OperationFailed("registry_image_metadata_invalid") from None
    if not isinstance(data, dict):
        raise OperationFailed("registry_image_metadata_invalid")
    if "architecture" not in data:
        # Some buildx versions return a platform-keyed map; accept only the
        # exact expected single platform.
        platform_key = f"linux/{expected_arch}"
        if len(data) == 1 and platform_key in data and isinstance(data[platform_key], dict):
            data = data[platform_key]
    if data.get("os") != "linux" or data.get("architecture") != expected_arch:
        raise OperationFailed("registry_image_arch_mismatch")
    return data


def verify_digest(repo, digest, expected_arch, pinned_sha, version, run_command):
    validate_repo(repo)
    validate_digest(digest)
    validate_arch(expected_arch)
    validate_sha(pinned_sha)
    validate_version(version)
    raw = inspect_raw(repo, f"@{digest}", run_command)
    if "manifests" in raw or not isinstance(raw.get("config"), dict):
        raise OperationFailed("registry_manifest_not_image")
    image = inspect_image_metadata(repo, digest, expected_arch, run_command)
    config = image.get("config")
    if not isinstance(config, dict):
        raise OperationFailed("registry_image_metadata_invalid")
    labels = config.get("Labels")
    if not isinstance(labels, dict):
        raise OperationFailed("registry_labels_missing")
    if labels.get(REVISION_LABEL) != pinned_sha or labels.get(VERSION_LABEL) != version:
        raise OperationFailed("registry_labels_mismatch")
    return image


def verify_local_image(image, expected_arch, pinned_sha, version, run_command):
    validate_arch(expected_arch)
    validate_sha(pinned_sha)
    validate_version(version)
    rc, output = run_command(["docker", "image", "inspect", image])
    if rc != 0:
        raise OperationFailed("local_image_inspect_failed")
    try:
        docs = json.loads(output)
    except (json.JSONDecodeError, TypeError, ValueError):
        raise OperationFailed("local_image_metadata_invalid") from None
    if not isinstance(docs, list) or len(docs) != 1 or not isinstance(docs[0], dict):
        raise OperationFailed("local_image_metadata_invalid")
    doc = docs[0]
    validate_digest(doc.get("Id"), "local_image_id_invalid")
    if doc.get("Os") != "linux" or doc.get("Architecture") != expected_arch:
        raise OperationFailed("local_image_arch_mismatch")
    config = doc.get("Config")
    labels = config.get("Labels") if isinstance(config, dict) else None
    if not isinstance(labels, dict):
        raise OperationFailed("local_image_labels_missing")
    if labels.get(REVISION_LABEL) != pinned_sha or labels.get(VERSION_LABEL) != version:
        raise OperationFailed("local_image_labels_mismatch")
    return doc


def parse_index_children(raw, expected_amd64=None, expected_arm64=None):
    if not isinstance(raw, dict):
        raise OperationFailed("release_index_invalid")
    manifests = raw.get("manifests")
    if not isinstance(manifests, list) or len(manifests) != 2:
        raise OperationFailed("release_index_platform_count")
    children = {}
    for entry in manifests:
        if not isinstance(entry, dict):
            raise OperationFailed("release_index_invalid")
        platform = entry.get("platform")
        if not isinstance(platform, dict) or platform.get("os") != "linux":
            raise OperationFailed("release_index_platform_invalid")
        arch = platform.get("architecture")
        if arch not in ARCHES or arch in children:
            raise OperationFailed("release_index_platform_invalid")
        child_digest = entry.get("digest")
        if not isinstance(child_digest, str) or not DIGEST_RE.fullmatch(child_digest):
            raise OperationFailed("release_index_invalid")
        children[arch] = child_digest
    if set(children) != set(ARCHES):
        raise OperationFailed("release_index_platforms_missing")
    if expected_amd64 is not None and children["amd64"] != expected_amd64:
        raise OperationFailed("release_index_children_mismatch")
    if expected_arm64 is not None and children["arm64"] != expected_arm64:
        raise OperationFailed("release_index_children_mismatch")
    return children


def verify_index(
    repo,
    digest,
    expected_amd64,
    expected_arm64,
    pinned_sha,
    version,
    run_command,
):
    validate_repo(repo)
    validate_digest(digest)
    validate_sha(pinned_sha)
    validate_version(version)
    if expected_amd64 is not None:
        validate_digest(expected_amd64)
    if expected_arm64 is not None:
        validate_digest(expected_arm64)
    observed = lookup_ref(repo, f"@{digest}", run_command)
    if observed != digest:
        raise OperationFailed("registry_digest_mismatch")
    raw = inspect_raw(repo, f"@{digest}", run_command)
    children = parse_index_children(raw, expected_amd64, expected_arm64)
    for arch in ARCHES:
        verify_digest(repo, children[arch], arch, pinned_sha, version, run_command)
    return children


def plan_release(
    repo,
    version,
    pinned_sha,
    run_command,
    bootstrap_required=False,
    resume_evidence_digest="",
    resume_evidence_amd64="",
    resume_evidence_arm64="",
):
    validate_repo(repo)
    validate_version(version)
    validate_sha(pinned_sha)
    evidence_values = [
        (resume_evidence_digest or "").strip(),
        (resume_evidence_amd64 or "").strip(),
        (resume_evidence_arm64 or "").strip(),
    ]
    evidence_any = any(evidence_values)
    evidence_complete = all(evidence_values)
    if bootstrap_required:
        if evidence_any:
            raise OperationFailed("resume_evidence_without_immutable_tags")
        return {
            "resume": False,
            "digest": "",
            "amd64_digest": "",
            "arm64_digest": "",
        }
    v_ref = f"v{version}"
    sha_ref = f"sha-{pinned_sha}"
    v_digest = lookup_ref(repo, v_ref, run_command)
    s_digest = lookup_ref(repo, sha_ref, run_command)
    if v_digest is not None or s_digest is not None:
        if v_digest is None or s_digest is None or v_digest != s_digest:
            raise OperationFailed("inconsistent_partial_release_tags")
        if evidence_any and not evidence_complete:
            raise OperationFailed("resume_evidence_incomplete")
        if not evidence_complete:
            raise OperationFailed("resume_evidence_required")
        for value in evidence_values:
            validate_digest(value, "invalid_resume_evidence_digest")
        if evidence_values[0] != v_digest:
            raise OperationFailed("resume_evidence_digest_mismatch")
        children = verify_index(
            repo,
            v_digest,
            evidence_values[1],
            evidence_values[2],
            pinned_sha,
            version,
            run_command,
        )
        return {
            "resume": True,
            "digest": v_digest,
            "amd64_digest": children["amd64"],
            "arm64_digest": children["arm64"],
        }
    if evidence_any:
        raise OperationFailed("resume_evidence_without_immutable_tags")
    amd64_stage = lookup_ref(repo, f"{sha_ref}-amd64", run_command)
    arm64_stage = lookup_ref(repo, f"{sha_ref}-arm64", run_command)
    if amd64_stage is not None or arm64_stage is not None:
        raise OperationFailed("stale_staging_tags_present")
    return {
        "resume": False,
        "digest": "",
        "amd64_digest": "",
        "arm64_digest": "",
    }


def stage_image(repo, arch, local_image, staging_tag, pinned_sha, version, run_command):
    validate_repo(repo)
    validate_arch(arch)
    validate_tag(staging_tag)
    validate_sha(pinned_sha)
    validate_version(version)
    if not isinstance(local_image, str) or not local_image or "\n" in local_image:
        raise OperationFailed("invalid_local_image")
    local_doc = verify_local_image(local_image, arch, pinned_sha, version, run_command)
    local_id = local_doc["Id"]
    if lookup_ref(repo, staging_tag, run_command) is not None:
        raise OperationFailed("staging_tag_already_exists")
    ref = f"{repo}:{staging_tag}"
    rc, output = run_command(["docker", "tag", local_image, ref])
    if rc != 0:
        raise OperationFailed(_registry_error(output, "staging_tag_failed"))
    rc, output = run_command(["docker", "image", "inspect", "--format", "{{.Id}}", ref])
    if rc != 0:
        raise OperationFailed("staging_tag_identity_unverified")
    tagged_id = output.strip()
    if not DIGEST_RE.fullmatch(tagged_id):
        raise OperationFailed("staging_tag_identity_unverified")
    if tagged_id != local_id:
        raise OperationFailed("staging_tag_identity_mismatch")
    rc, output = run_command(["docker", "push", ref])
    if rc != 0:
        raise OperationFailed(_registry_error(output, "staging_push_failed"))
    digests = {match.group(1) for match in PUSH_DIGEST_RE.finditer(output or "")}
    if len(digests) != 1:
        raise OperationFailed("staging_digest_unparseable")
    digest = next(iter(digests))
    verify_digest(repo, digest, arch, pinned_sha, version, run_command)
    return digest


def pull_resume_image(
    repo,
    digest,
    arch,
    local_tag,
    pinned_sha,
    version,
    run_command,
):
    validate_repo(repo)
    validate_digest(digest)
    validate_arch(arch)
    validate_sha(pinned_sha)
    validate_version(version)
    if local_tag != f"local/nexus:{arch}":
        raise OperationFailed("invalid_local_tag")
    remote_ref = f"{repo}@{digest}"
    rc, output = run_command(["docker", "pull", remote_ref])
    if rc != 0:
        raise OperationFailed(_registry_error(output, "resume_pull_failed"))
    verify_local_image(remote_ref, arch, pinned_sha, version, run_command)
    rc, output = run_command(["docker", "tag", remote_ref, local_tag])
    if rc != 0:
        raise OperationFailed(_registry_error(output, "resume_tag_failed"))
    verify_local_image(local_tag, arch, pinned_sha, version, run_command)
    return digest


def promote_release(
    repo,
    version,
    pinned_sha,
    amd64_digest,
    arm64_digest,
    run_command,
):
    validate_repo(repo)
    validate_version(version)
    validate_sha(pinned_sha)
    validate_digest(amd64_digest)
    validate_digest(arm64_digest)
    verify_digest(repo, amd64_digest, "amd64", pinned_sha, version, run_command)
    verify_digest(repo, arm64_digest, "arm64", pinned_sha, version, run_command)
    version_ref = f"v{version}"
    sha_ref = f"sha-{pinned_sha}"
    if lookup_ref(repo, version_ref, run_command) is not None:
        raise OperationFailed("release_version_tag_conflict")
    if lookup_ref(repo, sha_ref, run_command) is not None:
        raise OperationFailed("release_sha_tag_conflict")
    rc, output = run_command(
        [
            "docker", "buildx", "imagetools", "create",
            "-t", f"{repo}:{version_ref}",
            "-t", f"{repo}:{sha_ref}",
            f"{repo}@{amd64_digest}",
            f"{repo}@{arm64_digest}",
        ]
    )
    if rc != 0:
        raise OperationFailed(_registry_error(output, "release_manifest_create_failed"))
    v_digest = lookup_ref(repo, version_ref, run_command)
    s_digest = lookup_ref(repo, sha_ref, run_command)
    if v_digest is None or s_digest is None:
        raise OperationFailed("release_tags_missing_after_create")
    if v_digest != s_digest:
        raise OperationFailed("release_tags_differ_after_create")
    verify_index(
        repo, v_digest, amd64_digest, arm64_digest, pinned_sha, version, run_command
    )
    return v_digest


def verify_resume_release(
    repo,
    version,
    pinned_sha,
    resume_digest,
    amd64_digest,
    arm64_digest,
    run_command,
):
    validate_repo(repo)
    validate_version(version)
    validate_sha(pinned_sha)
    validate_digest(resume_digest)
    validate_digest(amd64_digest)
    validate_digest(arm64_digest)
    version_ref = f"v{version}"
    sha_ref = f"sha-{pinned_sha}"
    v_digest = lookup_ref(repo, version_ref, run_command)
    s_digest = lookup_ref(repo, sha_ref, run_command)
    if v_digest != resume_digest or s_digest != resume_digest:
        raise OperationFailed("inconsistent_partial_release_tags")
    verify_index(
        repo, resume_digest, amd64_digest, arm64_digest, pinned_sha, version, run_command
    )
    return resume_digest


def update_latest(repo, expected_digest, run_command):
    validate_repo(repo)
    validate_digest(expected_digest)
    rc, output = run_command(
        [
            "docker", "buildx", "imagetools", "create",
            "-t", f"{repo}:latest",
            f"{repo}@{expected_digest}",
        ]
    )
    if rc != 0:
        raise OperationFailed(_registry_error(output, "latest_update_failed"))
    latest_digest = lookup_ref(repo, "latest", run_command)
    if latest_digest != expected_digest:
        raise OperationFailed("latest_digest_mismatch")
    return latest_digest


def write_github_outputs(path, pairs):
    if not path:
        return
    with open(path, "a", encoding="utf-8") as handle:
        for key, value in pairs:
            if not re.fullmatch(r"[a-z][a-z0-9_]{0,40}", key):
                raise OperationFailed("invalid_github_output_key")
            if "\n" in str(value) or "\r" in str(value):
                raise OperationFailed("invalid_github_output_value")
            handle.write(f"{key}={value}\n")


def build_parser():
    parser = argparse.ArgumentParser(description="Digest-bound Nexus release helper")
    sub = parser.add_subparsers(dest="command", required=True)

    plan = sub.add_parser("plan")
    plan.add_argument("--repo", required=True)
    plan.add_argument("--version", required=True)
    plan.add_argument("--pinned-sha", required=True)
    plan.add_argument("--bootstrap-required", default="false")
    plan.add_argument("--resume-digest", default="")
    plan.add_argument("--resume-amd64-digest", default="")
    plan.add_argument("--resume-arm64-digest", default="")
    plan.add_argument("--github-output", default="")

    stage = sub.add_parser("stage")
    stage.add_argument("--repo", required=True)
    stage.add_argument("--arch", required=True)
    stage.add_argument("--local-image", required=True)
    stage.add_argument("--staging-tag", required=True)
    stage.add_argument("--pinned-sha", required=True)
    stage.add_argument("--version", required=True)
    stage.add_argument("--github-output", default="")

    pull_resume = sub.add_parser("pull-resume")
    pull_resume.add_argument("--repo", required=True)
    pull_resume.add_argument("--digest", required=True)
    pull_resume.add_argument("--arch", required=True)
    pull_resume.add_argument("--local-tag", required=True)
    pull_resume.add_argument("--pinned-sha", required=True)
    pull_resume.add_argument("--version", required=True)

    publish = sub.add_parser("publish")
    publish.add_argument("--repo", required=True)
    publish.add_argument("--version", required=True)
    publish.add_argument("--pinned-sha", required=True)
    publish.add_argument("--resume", default="false")
    publish.add_argument("--resume-digest", default="")
    publish.add_argument("--resume-amd64-digest", default="")
    publish.add_argument("--resume-arm64-digest", default="")
    publish.add_argument("--amd64-digest", default="")
    publish.add_argument("--arm64-digest", default="")
    publish.add_argument("--github-output", default="")
    return parser


def main(argv=None, *, run_command=None):
    args = build_parser().parse_args(argv)
    run_command = run_command or default_run_command
    try:
        if args.command == "plan":
            bootstrap_required = args.bootstrap_required.strip().lower()
            if bootstrap_required not in ("true", "false"):
                raise OperationFailed("invalid_bootstrap_flag")
            result = plan_release(
                args.repo,
                args.version,
                args.pinned_sha,
                run_command,
                bootstrap_required=bootstrap_required == "true",
                resume_evidence_digest=args.resume_digest,
                resume_evidence_amd64=args.resume_amd64_digest,
                resume_evidence_arm64=args.resume_arm64_digest,
            )
            write_github_outputs(
                args.github_output,
                [
                    ("resume", "true" if result["resume"] else "false"),
                    ("resume_digest", result["digest"]),
                    ("resume_amd64_digest", result["amd64_digest"]),
                    ("resume_arm64_digest", result["arm64_digest"]),
                ],
            )
            print(
                "status=PASS check=release_plan "
                f"resume={'true' if result['resume'] else 'false'} "
                f"version={args.version}"
            )
            return 0
        if args.command == "stage":
            digest = stage_image(
                args.repo,
                args.arch,
                args.local_image,
                args.staging_tag,
                args.pinned_sha,
                args.version,
                run_command,
            )
            write_github_outputs(args.github_output, [("digest", digest)])
            print(
                f"status=PASS check=staged_verified_digest arch={args.arch} digest={digest}"
            )
            return 0
        if args.command == "pull-resume":
            digest = pull_resume_image(
                args.repo,
                args.digest,
                args.arch,
                args.local_tag,
                args.pinned_sha,
                args.version,
                run_command,
            )
            print(
                f"status=PASS check=resume_image_prepared arch={args.arch} digest={digest}"
            )
            return 0
        if args.command == "publish":
            resume = args.resume.strip().lower()
            if resume not in ("true", "false"):
                raise OperationFailed("invalid_resume_flag")
            if resume == "true":
                index_digest = verify_resume_release(
                    args.repo,
                    args.version,
                    args.pinned_sha,
                    args.resume_digest,
                    args.resume_amd64_digest,
                    args.resume_arm64_digest,
                    run_command,
                )
                print(
                    "status=PASS check=resumed_version_verified "
                    f"version={args.version} digest={index_digest} "
                    f"amd64_digest={args.resume_amd64_digest} "
                    f"arm64_digest={args.resume_arm64_digest}"
                )
            else:
                index_digest = promote_release(
                    args.repo,
                    args.version,
                    args.pinned_sha,
                    args.amd64_digest,
                    args.arm64_digest,
                    run_command,
                )
                print(
                    "status=PASS check=version_manifest_published "
                    f"version={args.version} digest={index_digest} "
                    f"amd64_digest={args.amd64_digest} "
                    f"arm64_digest={args.arm64_digest}"
                )
            update_latest(args.repo, index_digest, run_command)
            write_github_outputs(args.github_output, [("digest", index_digest)])
            print(
                "status=PASS check=version_and_latest_published "
                f"version={args.version} digest={index_digest} "
                f"amd64_digest={args.resume_amd64_digest if resume == 'true' else args.amd64_digest} "
                f"arm64_digest={args.resume_arm64_digest if resume == 'true' else args.arm64_digest}"
            )
            return 0
    except OperationFailed as exc:
        print(f"status=FAIL reason={exc.reason}")
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
