#!/usr/bin/env python3
"""Private GHCR package inspection, safe first-release bootstrap, and verification.

Only an authenticated API-confirmed missing package can be bootstrapped with a
harmless non-proprietary FROM scratch placeholder tagged `bootstrap`. Existing
public packages, denied/unverifiable access, and races fail closed without
changing visibility or publishing proprietary content.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

BOOTSTRAP_TAG = "bootstrap"
PLACEHOLDER_TEXT = "Non-proprietary GHCR package bootstrap placeholder.\n"
IMAGE_PART_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
TAG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")


class OperationFailed(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


@dataclass
class ApiResponse:
    status: int | None
    data: object = None
    rate_limited: bool = False


@dataclass
class PackageCheck:
    kind: str
    reason: str | None = None
    visibility: str | None = None
    versions: list = field(default_factory=list)

    @property
    def bootstrap_required(self):
        return self.kind == "missing"


def github_get(url, token, timeout=20):
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    request = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read()
            status = response.status
        if not raw:
            return ApiResponse(status, None)
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return ApiResponse(status, None)
        return ApiResponse(status, data)
    except urllib.error.HTTPError as exc:
        rate_limited = (exc.headers.get("x-ratelimit-remaining") or "").strip() == "0"
        return ApiResponse(exc.code, None, rate_limited)
    except (urllib.error.URLError, TimeoutError, OSError):
        return ApiResponse(None, None)


def classify_failure(response, default_reason):
    if response.status == 401:
        return PackageCheck("auth_failed", "package_auth_failed")
    if response.status == 403:
        if response.rate_limited:
            return PackageCheck("unverifiable", "package_api_rate_limited")
        return PackageCheck("access_denied", "package_access_denied")
    if response.status is None:
        return PackageCheck("unverifiable", "package_api_unreachable")
    return PackageCheck("unverifiable", default_reason)


def package_base_url(api_base, org, package):
    quoted_org = urllib.parse.quote(org, safe="")
    quoted_package = urllib.parse.quote(package, safe="")
    return f"{api_base.rstrip('/')}/orgs/{quoted_org}/packages/container/{quoted_package}"


def fetch_versions(api_get, api_base, org, package, token):
    versions = []
    for page in range(1, 101):
        url = f"{package_base_url(api_base, org, package)}/versions?per_page=100&page={page}"
        response = api_get(url, token)
        if response.status != 200:
            return classify_failure(response, "package_versions_unavailable"), []
        if not isinstance(response.data, list) or any(
            not isinstance(item, dict) for item in response.data
        ):
            return PackageCheck("unverifiable", "package_versions_invalid"), []
        versions.extend(response.data)
        if len(response.data) < 100:
            return None, versions
    return PackageCheck("unverifiable", "package_versions_pagination_limit"), []


def existing_package_check(api_get, api_base, org, package, token, meta):
    if not isinstance(meta, dict):
        return PackageCheck("unverifiable", "package_metadata_invalid")
    name = meta.get("name")
    if not isinstance(name, str) or name.lower() != package.lower():
        return PackageCheck("unverifiable", "package_metadata_invalid")
    visibility = meta.get("visibility")
    if not isinstance(visibility, str):
        return PackageCheck("unverifiable", "package_metadata_invalid")
    if visibility != "private":
        return PackageCheck("existing_public", "package_not_private", visibility)
    error, versions = fetch_versions(api_get, api_base, org, package, token)
    if error is not None:
        return error
    return PackageCheck("existing_private", None, "private", versions)


def list_org_packages(api_get, api_base, org, token, package):
    quoted_org = urllib.parse.quote(org, safe="")
    for page in range(1, 101):
        url = (
            f"{api_base.rstrip('/')}/orgs/{quoted_org}/packages"
            f"?package_type=container&per_page=100&page={page}"
        )
        response = api_get(url, token)
        if response.status != 200:
            return classify_failure(response, "package_list_unverifiable"), False
        if not isinstance(response.data, list) or any(
            not isinstance(item, dict) for item in response.data
        ):
            return PackageCheck("unverifiable", "package_list_invalid"), False
        for item in response.data:
            name = item.get("name")
            if isinstance(name, str) and name.lower() == package.lower():
                return None, True
        if len(response.data) < 100:
            return None, False
    return PackageCheck("unverifiable", "package_list_pagination_limit"), False


def inspect_package(api_get, api_base, org, package, token):
    response = api_get(package_base_url(api_base, org, package), token)
    if response.status == 200:
        return existing_package_check(
            api_get, api_base, org, package, token, response.data
        )
    if response.status != 404:
        return classify_failure(response, "package_api_error")

    list_error, found = list_org_packages(api_get, api_base, org, token, package)
    if list_error is not None:
        return list_error
    if found:
        retry = api_get(package_base_url(api_base, org, package), token)
        if retry.status == 200:
            return existing_package_check(
                api_get, api_base, org, package, token, retry.data
            )
        return classify_failure(retry, "package_lookup_unverifiable")
    return PackageCheck("missing", "package_missing")


def extract_tags(versions):
    tags = set()
    for item in versions:
        if not isinstance(item, dict):
            raise ValueError("invalid version entry")
        metadata = item.get("metadata")
        if metadata is None:
            continue
        if not isinstance(metadata, dict):
            raise ValueError("invalid metadata")
        container = metadata.get("container")
        if container is None:
            continue
        if not isinstance(container, dict):
            raise ValueError("invalid container metadata")
        raw_tags = container.get("tags")
        if raw_tags is None:
            continue
        if not isinstance(raw_tags, list) or any(not isinstance(tag, str) for tag in raw_tags):
            raise ValueError("invalid tags")
        tags.update(raw_tags)
    return tags


def build_state(check, version, pinned_sha):
    tags = set()
    if check.kind == "existing_private":
        try:
            tags = extract_tags(check.versions)
        except ValueError:
            raise OperationFailed("package_versions_invalid") from None
    sha_tag = f"sha-{pinned_sha}"
    return {
        "package_exists": check.kind != "missing",
        "visibility": check.visibility,
        "bootstrap_required": check.kind == "missing",
        "version_tag_exists": f"v{version}" in tags,
        "sha_tag_exists": sha_tag in tags,
        "amd64_staging_exists": f"{sha_tag}-amd64" in tags,
        "arm64_staging_exists": f"{sha_tag}-arm64" in tags,
    }


def write_state_file(path, state):
    destination = Path(path)
    flags = os.O_CREAT | os.O_TRUNC | os.O_WRONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(destination, flags, 0o600)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            descriptor = -1
            json.dump(state, handle)
            handle.flush()
            os.fsync(handle.fileno())
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def write_placeholder_context(directory):
    root = Path(directory)
    (root / "Dockerfile").write_text(
        "FROM scratch\nCOPY placeholder.txt /bootstrap.txt\n", encoding="utf-8"
    )
    (root / "placeholder.txt").write_text(PLACEHOLDER_TEXT, encoding="utf-8")


def default_run_command(command):
    result = subprocess.run(
        command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
    )
    if result.stdout:
        print(result.stdout, file=sys.stderr, flush=True)
    return result.returncode, result.stdout


def validate_image_parts(org, package, registry):
    if not IMAGE_PART_RE.fullmatch(org):
        raise OperationFailed("invalid_org_name")
    if not IMAGE_PART_RE.fullmatch(package):
        raise OperationFailed("invalid_package_name")
    if not re.fullmatch(r"[a-z0-9.-]+(?::[0-9]+)?", registry):
        raise OperationFailed("invalid_registry")


def bootstrap_placeholder(
    api_get,
    api_base,
    org,
    package,
    token,
    run_command,
    registry="ghcr.io",
    build_root=None,
):
    validate_image_parts(org, package, registry)
    check = inspect_package(api_get, api_base, org, package, token)
    if check.kind == "existing_private":
        raise OperationFailed("bootstrap_race_retry_required")
    if check.kind == "existing_public":
        raise OperationFailed("package_not_private")
    if check.kind != "missing":
        raise OperationFailed(check.reason or "package_unverifiable")

    image = f"{registry}/{org}/{package}:{BOOTSTRAP_TAG}"
    context = Path(tempfile.mkdtemp(prefix="ghcr-bootstrap.", dir=build_root))
    try:
        write_placeholder_context(context)
        build_command = [
            "docker",
            "buildx",
            "build",
            "--platform",
            "linux/amd64",
            "--provenance=false",
            "--sbom=false",
            "--load",
            "-t",
            image,
            str(context),
        ]
        rc, _output = run_command(build_command)
        if rc != 0:
            raise OperationFailed("bootstrap_build_failed")
        push_command = ["docker", "push", image]
        rc, output = run_command(push_command)
        if rc != 0:
            after = inspect_package(api_get, api_base, org, package, token)
            if after.kind == "existing_public":
                raise OperationFailed("package_not_private")
            if after.kind == "existing_private":
                raise OperationFailed("bootstrap_race_retry_required")
            if after.kind == "access_denied":
                raise OperationFailed("package_access_denied")
            if after.kind == "auth_failed":
                raise OperationFailed("package_auth_failed")
            if after.kind == "missing" and re.search(
                r"denied|unauthorized|authentication required", output or "", re.IGNORECASE
            ):
                raise OperationFailed("package_access_denied")
            raise OperationFailed("bootstrap_push_failed")
    finally:
        shutil.rmtree(context, ignore_errors=True)
    return "ghcr_bootstrap_placeholder_pushed"


def verify_package(
    api_get,
    api_base,
    org,
    package,
    token,
    *,
    require_tag=BOOTSTRAP_TAG,
    only_tag=None,
    retries=5,
    retry_delay=2.0,
    sleep=time.sleep,
):
    if require_tag and not TAG_RE.fullmatch(require_tag):
        raise OperationFailed("invalid_required_tag")
    if only_tag and not TAG_RE.fullmatch(only_tag):
        raise OperationFailed("invalid_only_tag")
    last_reason = "bootstrap_verification_failed"
    for attempt in range(retries + 1):
        check = inspect_package(api_get, api_base, org, package, token)
        if check.kind == "existing_private":
            try:
                tags = extract_tags(check.versions)
            except ValueError:
                tags = None
            if tags is None:
                last_reason = "package_versions_invalid"
            elif require_tag and require_tag not in tags:
                last_reason = "bootstrap_tag_not_visible"
            elif only_tag and tags != {only_tag}:
                raise OperationFailed("bootstrap_race_retry_required")
            else:
                return "private_package_verified"
        elif check.kind == "existing_public":
            raise OperationFailed("package_not_private")
        elif check.kind == "access_denied":
            raise OperationFailed("package_access_denied")
        elif check.kind == "auth_failed":
            raise OperationFailed("package_auth_failed")
        elif check.kind == "missing":
            last_reason = "bootstrap_verification_failed"
        else:
            last_reason = check.reason or "package_unverifiable"
        if attempt < retries and retry_delay > 0:
            sleep(retry_delay)
    raise OperationFailed(last_reason)


def token_from_env(name):
    token = (os.environ.get(name) or "").strip()
    if not token:
        raise OperationFailed("missing_registry_token")
    return token


def add_common(parser):
    parser.add_argument("--org", required=True)
    parser.add_argument("--package", required=True)
    parser.add_argument("--token-env", default="REGISTRY_TOKEN")
    parser.add_argument(
        "--api-base",
        default=os.environ.get("GITHUB_API_URL", "https://api.github.com"),
    )


def build_parser():
    parser = argparse.ArgumentParser(description="GHCR package bootstrap helper")
    subparsers = parser.add_subparsers(dest="command", required=True)

    check = subparsers.add_parser("check")
    add_common(check)
    check.add_argument("--state-file", required=True)
    check.add_argument("--version", required=True)
    check.add_argument("--pinned-sha", required=True)

    bootstrap = subparsers.add_parser("bootstrap")
    add_common(bootstrap)
    bootstrap.add_argument("--registry", default="ghcr.io")

    verify = subparsers.add_parser("verify")
    add_common(verify)
    verify.add_argument("--require-tag", default=BOOTSTRAP_TAG)
    verify.add_argument("--only-tag", default=None)
    verify.add_argument("--retries", type=int, default=5)
    verify.add_argument("--retry-delay", type=float, default=2.0)
    return parser


def main(argv=None, *, api_get=None, run_command=None, sleep=time.sleep, build_root=None):
    args = build_parser().parse_args(argv)
    api_get = api_get or github_get
    run_command = run_command or default_run_command
    try:
        if args.command == "check":
            token = token_from_env(args.token_env)
            check = inspect_package(api_get, args.api_base, args.org, args.package, token)
            if check.kind not in ("existing_private", "missing"):
                print(f"status=FAIL reason={check.reason or 'package_unverifiable'}")
                return 1
            state = build_state(check, args.version, args.pinned_sha)
            write_state_file(args.state_file, state)
            if check.kind == "missing":
                print("status=PASS check=package_missing_bootstrap_required")
            else:
                print(
                    "status=PASS check=private_package "
                    f"version_tag_exists={str(state['version_tag_exists']).lower()} "
                    f"sha_tag_exists={str(state['sha_tag_exists']).lower()} "
                    "bootstrap_required=false"
                )
            return 0
        if args.command == "bootstrap":
            token = token_from_env(args.token_env)
            check = bootstrap_placeholder(
                api_get,
                args.api_base,
                args.org,
                args.package,
                token,
                run_command,
                registry=args.registry,
                build_root=build_root,
            )
            print(f"status=PASS check={check}")
            return 0
        if args.command == "verify":
            token = token_from_env(args.token_env)
            result = verify_package(
                api_get,
                args.api_base,
                args.org,
                args.package,
                token,
                require_tag=args.require_tag,
                only_tag=args.only_tag,
                retries=max(0, args.retries),
                retry_delay=max(0.0, args.retry_delay),
                sleep=sleep,
            )
            print(f"status=PASS check={result}")
            return 0
    except OperationFailed as exc:
        print(f"status=FAIL reason={exc.reason}")
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
