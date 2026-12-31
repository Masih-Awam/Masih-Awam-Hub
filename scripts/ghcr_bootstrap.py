#!/usr/bin/env python3
"""Named-package GHCR inspection, safe first-release bootstrap, and verification.

A direct named-package 404 is treated only as a bootstrap candidate: it cannot
prove that a hidden package or tag does not exist. Only a harmless non-proprietary
FROM scratch placeholder tagged `bootstrap` may be attempted for that candidate.
Registry authorization is authoritative for write access, and the direct
named-package API must confirm private visibility plus accessible versions/tags
before any actual Nexus image is built or pushed. No org-wide package listing is
required.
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


@dataclass(frozen=True)
class RegistryDiagnostic:
    category: str
    http_status: int | None = None

    def reason(self, prefix="bootstrap_push_failed", inspect_fallback=False):
        category = f"inspect_{self.category}" if inspect_fallback else self.category
        reason = f"{prefix}_{category}"
        if self.http_status is not None:
            reason += f"_http_{self.http_status}"
        return reason


ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
HTTP_STATUS_PATTERNS = (
    re.compile(
        r"\bHTTP(?:/\d(?:\.\d)?)?(?:\s+status)?\s*[:=]?\s*([45]\d{2})\b",
        re.IGNORECASE,
    ),
    re.compile(
        r'"(?:status|statusCode|status_code)"\s*:\s*([45]\d{2})\b',
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:status\s*code|statusCode|status_code|response\s+status|"
        r"unexpected\s+status|error\s+status|status)\s*[:=]?\s*([45]\d{2})\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b([45]\d{2})\s+(?:Bad Request|Unauthorized|Forbidden|Not Found|"
        r"Method Not Allowed|Request Timeout|Conflict|Payload Too Large|"
        r"Unprocessable Entity|Too Many Requests|Internal Server Error|"
        r"Not Implemented|Bad Gateway|Service Unavailable|Gateway Timeout|"
        r"Insufficient Storage)\b",
        re.IGNORECASE,
    ),
)
OCI_ERROR_CODES_RE = re.compile(
    r"\b(?:DENIED|UNAUTHORIZED|UNSUPPORTED|MANIFEST_INVALID|MANIFEST_UNKNOWN|"
    r"NAME_INVALID|NAME_UNKNOWN|BLOB_UPLOAD_INVALID|BLOB_UPLOAD_UNKNOWN|"
    r"DIGEST_INVALID|SIZE_INVALID|TOOMANYREQUESTS)\b"
)


def extract_http_status(text):
    for pattern in HTTP_STATUS_PATTERNS:
        match = pattern.search(text)
        if match:
            return int(match.group(1))
    return None


def classify_registry_error(output):
    """Map Docker/OCI output to a fixed safe category and optional HTTP status.

    Raw output is never emitted; only fixed category names and numeric HTTP
    status codes can leave this function.
    """
    text = ANSI_RE.sub("", output or "")
    lower = text.lower()
    status = extract_http_status(text)
    oci_codes = set(OCI_ERROR_CODES_RE.findall(text))

    def has(*needles):
        return any(needle in lower for needle in needles)

    if has(
        "an image does not exist locally with the tag",
        "no such image",
        "image does not exist locally",
    ):
        return RegistryDiagnostic("local_image_not_found", status)
    if (
        has(
            "denied",
            "unauthorized",
            "authentication required",
            "insufficient_scope",
            "permission denied",
            "access denied",
            "not authorized",
            "requested access to the resource is denied",
            "forbidden",
        )
        or oci_codes & {"DENIED", "UNAUTHORIZED"}
        or status in (401, 403)
    ):
        return RegistryDiagnostic("permission_denied", status)
    if has(
        "quota exceeded",
        "storage quota",
        "disk quota",
        "quota has been exceeded",
        "insufficient storage",
    ) or status == 507:
        return RegistryDiagnostic("quota_exceeded", status)
    if (
        has("too many requests", "rate limit", "ratelimit", "rate-limited")
        or "TOOMANYREQUESTS" in oci_codes
        or status == 429
    ):
        return RegistryDiagnostic("rate_limited", status)
    if (
        has(
            "unsupported manifest",
            "unsupported media type",
            "invalid media type",
            "manifest media type",
            "manifest invalid",
            "invalid manifest",
            "unsupported content type",
        )
        or oci_codes & {"UNSUPPORTED", "MANIFEST_INVALID"}
    ):
        return RegistryDiagnostic("unsupported_media_type", status)
    if (
        has(
            "invalid reference format",
            "invalid repository",
            "repository name must be lowercase",
            "invalid tag",
            "invalid repository name",
            "name contains invalid characters",
            "repository does not exist",
            "name unknown",
        )
        or oci_codes & {"NAME_INVALID", "NAME_UNKNOWN"}
    ):
        return RegistryDiagnostic("invalid_repository", status)
    if (
        has("upload unknown", "blob upload", "digest invalid", "size invalid")
        or oci_codes
        & {
            "BLOB_UPLOAD_INVALID",
            "BLOB_UPLOAD_UNKNOWN",
            "DIGEST_INVALID",
            "SIZE_INVALID",
        }
    ):
        return RegistryDiagnostic("upload_rejected", status)
    if (
        has(
            "connection refused",
            "connection reset",
            "i/o timeout",
            "context deadline exceeded",
            "deadline exceeded",
            "tls handshake",
            "no such host",
            "network is unreachable",
            "broken pipe",
            "temporary failure in name resolution",
            "proxyconnect",
            "dial tcp",
            "unexpected eof",
            "transport error",
        )
        or status == 408
    ):
        return RegistryDiagnostic("transport_error", status)
    if status is not None and 500 <= status <= 599:
        return RegistryDiagnostic("registry_server_error", status)
    if status is not None and 400 <= status <= 499:
        return RegistryDiagnostic("registry_http_error", status)
    if (
        has("manifest unknown", "no such manifest", "repository not found", "name unknown")
        or "MANIFEST_UNKNOWN" in oci_codes
    ):
        return RegistryDiagnostic("not_found", status)
    return RegistryDiagnostic("unknown", status)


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
        return self.kind == "bootstrap_candidate"


def reason_with_http(reason, status):
    if isinstance(status, int) and not isinstance(status, bool):
        return f"{reason}_http_{status}"
    return reason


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
        return PackageCheck("auth_failed", reason_with_http("package_auth_failed", response.status))
    if response.status == 403:
        if response.rate_limited:
            return PackageCheck(
                "unverifiable", reason_with_http("package_api_rate_limited", response.status)
            )
        return PackageCheck(
            "access_denied", reason_with_http("package_access_denied", response.status)
        )
    if response.status is None:
        return PackageCheck("unverifiable", "package_api_unreachable")
    return PackageCheck("unverifiable", reason_with_http(default_reason, response.status))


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
            return PackageCheck(
                "unverifiable", reason_with_http("package_versions_invalid", response.status)
            ), []
        versions.extend(response.data)
        if len(response.data) < 100:
            return None, versions
    return PackageCheck(
        "unverifiable", reason_with_http("package_versions_pagination_limit", response.status)
    ), []


def existing_package_check(api_get, api_base, org, package, token, meta):
    invalid = reason_with_http("package_metadata_invalid", 200)
    if not isinstance(meta, dict):
        return PackageCheck("unverifiable", invalid)
    name = meta.get("name")
    if not isinstance(name, str) or name.lower() != package.lower():
        return PackageCheck("unverifiable", invalid)
    visibility = meta.get("visibility")
    if not isinstance(visibility, str):
        return PackageCheck("unverifiable", invalid)
    if visibility != "private":
        return PackageCheck(
            "existing_public", reason_with_http("package_not_private", 200), visibility
        )
    error, versions = fetch_versions(api_get, api_base, org, package, token)
    if error is not None:
        return error
    return PackageCheck("existing_private", None, "private", versions)


def inspect_package(api_get, api_base, org, package, token):
    response = api_get(package_base_url(api_base, org, package), token)
    if response.status == 200:
        return existing_package_check(
            api_get, api_base, org, package, token, response.data
        )
    if response.status == 404:
        return PackageCheck("bootstrap_candidate", "package_lookup_http_404")
    return classify_failure(response, "package_api_error")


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
        "package_exists": check.kind == "existing_private",
        "visibility": check.visibility,
        "bootstrap_required": check.kind == "bootstrap_candidate",
        "lookup_http_status": 200 if check.kind == "existing_private" else 404,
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
    # Raw registry/Docker output is returned only for fixed-token classification;
    # it is never written to stdout/stderr or public workflow logs.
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
        raise OperationFailed(check.reason or "package_not_private_http_200")
    if check.kind != "bootstrap_candidate":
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

        # Recheck immediately before registry push so a newly visible package,
        # public visibility, or a known existing bootstrap/release tag cannot
        # be overwritten by the placeholder attempt.
        recheck = inspect_package(api_get, api_base, org, package, token)
        if recheck.kind == "existing_private":
            raise OperationFailed("bootstrap_race_retry_required")
        if recheck.kind == "existing_public":
            raise OperationFailed(recheck.reason or "package_not_private_http_200")
        if recheck.kind != "bootstrap_candidate":
            raise OperationFailed(recheck.reason or "package_unverifiable")

        inspect_tag_command = ["docker", "buildx", "imagetools", "inspect", image]
        rc, inspect_output = run_command(inspect_tag_command)
        if rc == 0:
            raise OperationFailed("bootstrap_tag_already_exists")
        inspect_diag = classify_registry_error(inspect_output)

        push_command = ["docker", "push", image]
        rc, output = run_command(push_command)
        if rc != 0:
            push_diag = classify_registry_error(output)
            after = inspect_package(api_get, api_base, org, package, token)
            if after.kind == "existing_public":
                raise OperationFailed(after.reason or "package_not_private_http_200")
            if after.kind == "existing_private":
                raise OperationFailed("bootstrap_race_retry_required")
            if push_diag.category != "unknown" or push_diag.http_status is not None:
                raise OperationFailed(push_diag.reason())
            if after.kind in ("access_denied", "auth_failed"):
                raise OperationFailed(after.reason or "package_access_denied")
            if (
                inspect_diag.category not in ("unknown", "not_found")
                or inspect_diag.http_status is not None
            ):
                raise OperationFailed(inspect_diag.reason(inspect_fallback=True))
            if after.kind == "unverifiable":
                raise OperationFailed(after.reason or "bootstrap_verification_failed")
            raise OperationFailed("bootstrap_push_failed_unknown")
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
            raise OperationFailed(check.reason or "package_not_private_http_200")
        elif check.kind == "access_denied":
            raise OperationFailed(check.reason or "package_access_denied")
        elif check.kind == "auth_failed":
            raise OperationFailed(check.reason or "package_auth_failed")
        elif check.kind == "bootstrap_candidate":
            last_reason = check.reason or "package_lookup_http_404"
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
            if check.kind not in ("existing_private", "bootstrap_candidate"):
                print(f"status=FAIL reason={check.reason or 'package_unverifiable'}")
                return 1
            state = build_state(check, args.version, args.pinned_sha)
            write_state_file(args.state_file, state)
            if check.kind == "bootstrap_candidate":
                print("status=PASS check=package_lookup_http_404_bootstrap_candidate")
            else:
                print("status=PASS check=private_package")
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
