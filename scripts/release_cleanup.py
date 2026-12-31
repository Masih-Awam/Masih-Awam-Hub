#!/usr/bin/env python3
"""Delete only orphaned per-arch staging tags without touching referenced manifests.

Cleanup is fail-closed: it skips when immutable current tags exist and protects
every manifest digest referenced by any non-deletion package version (including
previous release indexes and shared children) before issuing any delete.
"""

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from ghcr_bootstrap import ApiResponse, github_get  # noqa: E402

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
PACKAGE_PART_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")


class OperationFailed(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def http_delete(url, token, timeout=20):
    request = urllib.request.Request(
        url,
        method="DELETE",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return ApiResponse(response.status, None)
    except urllib.error.HTTPError as exc:
        return ApiResponse(exc.code, None)
    except (urllib.error.URLError, TimeoutError, OSError):
        return ApiResponse(None, None)


def safe_reason(prefix, status):
    if isinstance(status, int) and not isinstance(status, bool):
        return f"{prefix}_http_{status}"
    return prefix


def fetch_versions(api_get, api_base, org, package, token):
    versions = []
    base = f"{api_base.rstrip('/')}/orgs/{org}/packages/container/{package}/versions"
    for page in range(1, 101):
        response = api_get(f"{base}?per_page=100&page={page}", token)
        if response.status != 200:
            raise OperationFailed(safe_reason("cleanup_lookup_failed", response.status))
        if not isinstance(response.data, list) or any(
            not isinstance(item, dict) for item in response.data
        ):
            raise OperationFailed("cleanup_lookup_invalid")
        versions.extend(response.data)
        if len(response.data) < 100:
            return versions
    raise OperationFailed("cleanup_lookup_incomplete")


def version_tags(item):
    metadata = item.get("metadata")
    if metadata is None:
        return set()
    if not isinstance(metadata, dict):
        raise OperationFailed("cleanup_metadata_invalid")
    container = metadata.get("container")
    if container is None:
        return set()
    if not isinstance(container, dict):
        raise OperationFailed("cleanup_metadata_invalid")
    tags = container.get("tags")
    if tags is None:
        return set()
    if not isinstance(tags, list) or any(not isinstance(tag, str) for tag in tags):
        raise OperationFailed("cleanup_metadata_invalid")
    return set(tags)


def version_digest(item):
    digest = item.get("name")
    if not isinstance(digest, str) or not DIGEST_RE.fullmatch(digest):
        raise OperationFailed("cleanup_version_digest_invalid")
    return digest


def inspect_manifest(repo, digest, run_command):
    ref = f"{repo}@{digest}"
    rc, output = run_command(
        ["docker", "buildx", "imagetools", "inspect", "--raw", ref]
    )
    if rc != 0:
        raise OperationFailed("cleanup_protected_inspect_failed")
    try:
        data = json.loads(output)
    except (json.JSONDecodeError, TypeError, ValueError):
        raise OperationFailed("cleanup_protected_inspect_invalid") from None
    if not isinstance(data, dict):
        raise OperationFailed("cleanup_protected_inspect_invalid")
    return data


def referenced_child_digests(manifest):
    if not isinstance(manifest, dict):
        raise OperationFailed("cleanup_protected_inspect_invalid")
    entries = manifest.get("manifests")
    children = set()
    if entries is not None:
        if not isinstance(entries, list):
            raise OperationFailed("cleanup_protected_inspect_invalid")
        for entry in entries:
            if not isinstance(entry, dict):
                raise OperationFailed("cleanup_protected_inspect_invalid")
            digest = entry.get("digest")
            if not isinstance(digest, str) or not DIGEST_RE.fullmatch(digest):
                raise OperationFailed("cleanup_protected_inspect_invalid")
            children.add(digest)
    subject = manifest.get("subject")
    if subject is not None:
        if not isinstance(subject, dict):
            raise OperationFailed("cleanup_protected_inspect_invalid")
        digest = subject.get("digest")
        if not isinstance(digest, str) or not DIGEST_RE.fullmatch(digest):
            raise OperationFailed("cleanup_protected_inspect_invalid")
        children.add(digest)
    return children


def collect_referenced_manifests(repo, digest, run_command, protected, visited, depth=0):
    if digest in visited:
        return
    if depth > 64:
        raise OperationFailed("cleanup_manifest_depth_exceeded")
    visited.add(digest)
    protected.add(digest)
    manifest = inspect_manifest(repo, digest, run_command)
    for child in referenced_child_digests(manifest):
        collect_referenced_manifests(
            repo, child, run_command, protected, visited, depth + 1
        )


def cleanup_staging_tags(
    *,
    api_get,
    api_delete,
    run_command,
    api_base,
    org,
    package,
    repo,
    pinned_sha,
    version,
    token,
):
    if not SHA_RE.fullmatch(pinned_sha or ""):
        raise OperationFailed("invalid_pinned_sha")
    if not re.fullmatch(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", version or ""):
        raise OperationFailed("invalid_version")
    if not PACKAGE_PART_RE.fullmatch(org or "") or not PACKAGE_PART_RE.fullmatch(package or ""):
        raise OperationFailed("invalid_package")
    if not re.fullmatch(r"ghcr\.io/[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9._-]*", repo or ""):
        raise OperationFailed("invalid_repository")

    versions = fetch_versions(api_get, api_base, org, package, token)
    sha_ref = f"sha-{pinned_sha}"
    tags_to_drop = {f"{sha_ref}-amd64", f"{sha_ref}-arm64"}
    immutable_tags = {f"v{version}", sha_ref}

    parsed = []
    present_tags = set()
    for item in versions:
        tags = version_tags(item)
        present_tags.update(tags)
        parsed.append((item, tags))

    if present_tags & immutable_tags:
        return ["status=PASS check=cleanup_skipped_immutable_tags_present"]

    candidates = []
    retained = []
    for item, tags in parsed:
        digest = version_digest(item)
        is_candidate = bool(tags) and tags.issubset(tags_to_drop)
        if is_candidate:
            candidates.append((item["id"], digest, tags))
        else:
            retained.append(digest)

    if not candidates:
        return ["status=PASS check=cleanup_complete"]

    protected = set()
    visited = set()
    for digest in retained:
        collect_referenced_manifests(repo, digest, run_command, protected, visited)

    lines = []
    for item_id, digest, _tags in candidates:
        if digest in protected:
            lines.append("status=PASS check=cleanup_skipped_protected_shared_child")
            continue
        url = (
            f"{api_base.rstrip('/')}/orgs/{org}/packages/container/{package}"
            f"/versions/{item_id}"
        )
        response = api_delete(url, token)
        if response.status not in (200, 204):
            raise OperationFailed(safe_reason("cleanup_delete_failed", response.status))
        lines.append("status=PASS check=staging_tag_cleaned")
    lines.append("status=PASS check=cleanup_complete")
    return lines


def main(argv=None, *, api_get=None, api_delete=None, run_command=None):
    parser = argparse.ArgumentParser(description="Safe staging tag cleanup")
    parser.add_argument("--org", required=True)
    parser.add_argument("--package", required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--pinned-sha", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--token-env", default="REGISTRY_TOKEN")
    parser.add_argument(
        "--api-base",
        default=os.environ.get("GITHUB_API_URL", "https://api.github.com"),
    )
    args = parser.parse_args(argv)
    token = (os.environ.get(args.token_env) or "").strip()
    if not token:
        print("status=FAIL reason=missing_registry_token")
        return 1
    if run_command is None:
        import subprocess

        def run_command(command):
            result = subprocess.run(
                command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
            )
            return result.returncode, result.stdout

    try:
        lines = cleanup_staging_tags(
            api_get=api_get or github_get,
            api_delete=api_delete or http_delete,
            run_command=run_command,
            api_base=args.api_base,
            org=args.org,
            package=args.package,
            repo=args.repo,
            pinned_sha=args.pinned_sha,
            version=args.version,
            token=token,
        )
    except OperationFailed as exc:
        print(f"status=FAIL reason={exc.reason}")
        return 1
    for line in lines:
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
