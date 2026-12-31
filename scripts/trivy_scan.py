#!/usr/bin/env python3
"""Run one Trivy image scan with an isolated JSON report and safe live output.

Raw scanner stdout/stderr and the JSON report stay in a private runner-local
directory (mode 0700/0600) and are removed on every exit path. Public output is
limited to lifecycle progress, aggregate policy counts, and sanitized failure
categories.
"""

import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path

ALLOWED_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}
MAX_REPORT_BYTES = 64 * 1024 * 1024
STEP_RE = re.compile(r"^[A-Za-z0-9._-]+$")
ARCH_RE = re.compile(r"^(amd64|arm64)$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


class ReportError(Exception):
    def __init__(self, reason, detail=None):
        super().__init__(reason)
        self.reason = reason
        self.detail = detail


def emit(line):
    print(line, flush=True)


def _require_digest(value, field):
    if not isinstance(value, str) or not DIGEST_RE.fullmatch(value):
        raise ReportError("trivy_report_schema_invalid", field)
    return value


def validate_report_metadata(data, expected_image, local_image):
    """Verify target identity, report identity, and complete image metadata.

    A missing/null/empty Results list is accepted only after this independent
    local-image and complete report-metadata validation succeeds.
    """
    trivy = data.get("Trivy")
    if not isinstance(trivy, dict) or not isinstance(trivy.get("Version"), str) or not trivy["Version"]:
        raise ReportError("trivy_report_schema_invalid", "Trivy")
    report_id = data.get("ReportID")
    if not isinstance(report_id, str) or not report_id:
        raise ReportError("trivy_report_schema_invalid", "ReportID")
    created_at = data.get("CreatedAt")
    if not isinstance(created_at, str) or not created_at:
        raise ReportError("trivy_report_schema_invalid", "CreatedAt")
    try:
        datetime.fromisoformat(created_at.replace("Z", "+00:00"))
    except ValueError:
        raise ReportError("trivy_report_schema_invalid", "CreatedAt") from None

    metadata = data.get("Metadata")
    if not isinstance(metadata, dict):
        raise ReportError("trivy_report_schema_invalid", "Metadata")
    if metadata.get("Reference") != expected_image:
        raise ReportError("trivy_report_target_mismatch", "Metadata.Reference")
    image_id = _require_digest(metadata.get("ImageID"), "Metadata.ImageID")
    repo_tags = metadata.get("RepoTags")
    if not isinstance(repo_tags, list) or any(not isinstance(tag, str) for tag in repo_tags):
        raise ReportError("trivy_report_schema_invalid", "Metadata.RepoTags")
    if "@" not in expected_image and expected_image not in repo_tags:
        raise ReportError("trivy_report_target_mismatch", "Metadata.RepoTags")
    diff_ids = metadata.get("DiffIDs")
    if not isinstance(diff_ids, list) or any(
        not isinstance(item, str) or not DIGEST_RE.fullmatch(item) for item in diff_ids
    ):
        raise ReportError("trivy_report_schema_invalid", "Metadata.DiffIDs")
    layers = metadata.get("Layers")
    if not isinstance(layers, list) or len(layers) != len(diff_ids):
        raise ReportError("trivy_report_schema_invalid", "Metadata.Layers")
    layer_diff_ids = []
    for layer in layers:
        if not isinstance(layer, dict):
            raise ReportError("trivy_report_schema_invalid", "Metadata.Layers")
        layer_diff_ids.append(_require_digest(layer.get("DiffID"), "Metadata.Layers.DiffID"))
    if layer_diff_ids != diff_ids:
        raise ReportError("trivy_report_schema_invalid", "Metadata.Layers.DiffID")
    image_config = metadata.get("ImageConfig")
    if not isinstance(image_config, dict):
        raise ReportError("trivy_report_schema_invalid", "Metadata.ImageConfig")
    os_name = image_config.get("os")
    arch = image_config.get("architecture")
    if not isinstance(os_name, str) or not os_name:
        raise ReportError("trivy_report_schema_invalid", "Metadata.ImageConfig.os")
    if not isinstance(arch, str) or not arch:
        raise ReportError("trivy_report_schema_invalid", "Metadata.ImageConfig.architecture")
    rootfs = image_config.get("rootfs")
    if not isinstance(rootfs, dict) or rootfs.get("diff_ids") != diff_ids:
        raise ReportError("trivy_report_schema_invalid", "Metadata.ImageConfig.rootfs")
    if not isinstance(local_image, dict):
        raise ReportError("trivy_local_image_metadata_invalid", "local")
    if image_id != local_image.get("ImageID"):
        raise ReportError("trivy_report_image_metadata_mismatch", "ImageID")
    if os_name != local_image.get("Os"):
        raise ReportError("trivy_report_image_metadata_mismatch", "Os")
    if arch != local_image.get("Architecture"):
        raise ReportError("trivy_report_image_metadata_mismatch", "Architecture")
    if diff_ids != local_image.get("DiffIDs"):
        raise ReportError("trivy_report_image_metadata_mismatch", "DiffIDs")


def evaluate_report(data, expected_image, local_image):
    """Validate a Trivy JSON report and return policy counts."""
    if not isinstance(data, dict):
        raise ReportError("trivy_report_schema_invalid", "root")
    schema_version = data.get("SchemaVersion")
    if isinstance(schema_version, bool) or not isinstance(schema_version, int):
        raise ReportError("trivy_report_schema_invalid", "SchemaVersion")
    if schema_version != 2:
        raise ReportError("trivy_report_schema_invalid", "SchemaVersion")
    artifact_name = data.get("ArtifactName")
    if not isinstance(artifact_name, str) or not artifact_name:
        raise ReportError("trivy_report_schema_invalid", "ArtifactName")
    if artifact_name != expected_image:
        raise ReportError("trivy_report_target_mismatch", "ArtifactName")
    if data.get("ArtifactType") != "container_image":
        raise ReportError("trivy_report_schema_invalid", "ArtifactType")
    validate_report_metadata(data, expected_image, local_image)

    if "Results" not in data or data.get("Results") is None:
        return {
            "critical": 0,
            "fixable_high": 0,
            "unfixed_high": 0,
            "results": 0,
            "inventory": "none",
        }
    results = data.get("Results")
    if not isinstance(results, list):
        raise ReportError("trivy_report_schema_invalid", "Results")
    if not results:
        return {
            "critical": 0,
            "fixable_high": 0,
            "unfixed_high": 0,
            "results": 0,
            "inventory": "none",
        }

    critical = fixable_high = unfixed_high = 0
    for result in results:
        if not isinstance(result, dict):
            raise ReportError("trivy_report_schema_invalid", "Results")
        target = result.get("Target")
        if not isinstance(target, str) or not target:
            raise ReportError("trivy_report_schema_invalid", "Target")
        vulnerabilities = result.get("Vulnerabilities")
        if vulnerabilities is None:
            continue
        if not isinstance(vulnerabilities, list):
            raise ReportError("trivy_report_schema_invalid", "Vulnerabilities")
        for vuln in vulnerabilities:
            if not isinstance(vuln, dict):
                raise ReportError("trivy_report_schema_invalid", "Vulnerabilities")
            severity = vuln.get("Severity")
            if not isinstance(severity, str) or severity not in ALLOWED_SEVERITIES:
                raise ReportError("trivy_report_schema_invalid", "Severity")
            fixed_version = vuln.get("FixedVersion")
            if fixed_version is not None and not isinstance(fixed_version, str):
                raise ReportError("trivy_report_schema_invalid", "FixedVersion")
            if severity == "CRITICAL":
                critical += 1
            elif severity == "HIGH":
                if isinstance(fixed_version, str) and fixed_version.strip():
                    fixable_high += 1
                else:
                    unfixed_high += 1
    return {
        "critical": critical,
        "fixable_high": fixable_high,
        "unfixed_high": unfixed_high,
        "results": len(results),
        "inventory": "present",
    }


def classify_scanner_failure(stderr_text, returncode):
    lower = (stderr_text or "").lower()
    if returncode in (125, 126, 127) or "cannot connect to the docker daemon" in lower:
        return "container_runtime_unavailable"
    if "no such image" in lower or "manifest unknown" in lower or "pull access denied" in lower:
        return "scanner_or_target_image_unavailable"
    if "failed to download" in lower or "vulnerability db" in lower or "db repository" in lower:
        return "vulnerability_db_unavailable"
    if "context deadline exceeded" in lower or "timed out" in lower or "timeout" in lower:
        return "scanner_timeout"
    if "unauthorized" in lower or "authentication required" in lower:
        return "registry_auth_failed"
    if returncode == 1:
        return "scanner_exit_nonzero"
    return "scanner_failure"


def load_report(report_path):
    if not report_path.is_file():
        raise ReportError("trivy_report_missing", "report")
    size = report_path.stat().st_size
    if size == 0:
        raise ReportError("trivy_report_empty", "report")
    if size > MAX_REPORT_BYTES:
        raise ReportError("trivy_report_too_large", "report")
    try:
        raw = report_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        raise ReportError("trivy_report_invalid_json", "report") from None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        raise ReportError("trivy_report_invalid_json", "report") from None


def inspect_local_image(image):
    """Read local Docker image identity/rootfs metadata for independent binding."""
    if not image or any(ch in image for ch in "\r\n"):
        raise ReportError("trivy_local_image_metadata_invalid", "image")
    try:
        result = subprocess.run(
            ["docker", "image", "inspect", image],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        raise ReportError("trivy_local_image_inspect_failed", "docker") from None
    if result.returncode != 0:
        raise ReportError("trivy_local_image_inspect_failed", "docker")
    try:
        docs = json.loads(result.stdout)
    except (json.JSONDecodeError, TypeError, ValueError):
        raise ReportError("trivy_local_image_metadata_invalid", "json") from None
    if not isinstance(docs, list) or len(docs) != 1 or not isinstance(docs[0], dict):
        raise ReportError("trivy_local_image_metadata_invalid", "shape")
    doc = docs[0]
    rootfs = doc.get("RootFS")
    layers = rootfs.get("Layers") if isinstance(rootfs, dict) else None
    if not isinstance(doc.get("Id"), str) or not isinstance(doc.get("Os"), str) or not isinstance(doc.get("Architecture"), str):
        raise ReportError("trivy_local_image_metadata_invalid", "fields")
    if not isinstance(layers, list) or any(
        not isinstance(item, str) or not DIGEST_RE.fullmatch(item) for item in layers
    ):
        raise ReportError("trivy_local_image_metadata_invalid", "layers")
    return {
        "ImageID": doc["Id"],
        "Os": doc["Os"],
        "Architecture": doc["Architecture"],
        "DiffIDs": layers,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="Shared Trivy report helper")
    parser.add_argument("--step", required=True)
    parser.add_argument("--arch", required=True)
    parser.add_argument("--image", required=True)
    args = parser.parse_args(argv)

    if not STEP_RE.fullmatch(args.step):
        emit("step=invalid phase=end status=FAIL exit=2 reason=invalid_step_name")
        return 2
    if not ARCH_RE.fullmatch(args.arch):
        emit(f"step={args.step} phase=end status=FAIL exit=2 reason=invalid_arch")
        return 2
    if not args.image or "\n" in args.image or "\r" in args.image:
        emit(f"step={args.step} phase=end status=FAIL exit=2 reason=invalid_image")
        return 2
    trivy_image = os.environ.get("TRIVY_IMAGE", "").strip()
    if not trivy_image:
        emit(f"step={args.step} phase=end status=FAIL exit=2 reason=missing_TRIVY_IMAGE")
        return 2

    try:
        interval = float(os.environ.get("NEXUS_PROGRESS_INTERVAL_SECONDS", "10"))
    except ValueError:
        interval = 10.0
    if interval < 0.1 or interval > 3600:
        interval = 10.0

    log_root = Path(os.environ.get("NEXUS_PRIVATE_LOG_DIR", "/tmp/nexus-private-logs"))
    os.umask(0o077)
    log_root.mkdir(parents=True, exist_ok=True)
    os.chmod(log_root, 0o700)
    scan_dir = Path(tempfile.mkdtemp(prefix=f"{args.step}.", dir=log_root))
    os.chmod(scan_dir, 0o700)
    report_path = scan_dir / "report.json"
    report_fd = os.open(report_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(report_fd)
    os.chmod(report_path, 0o600)
    stdout_path = scan_dir / "stdout.log"
    stderr_path = scan_dir / "stderr.log"

    started = time.monotonic()
    proc = None
    interrupted = None

    def handle_signal(signum, _frame):
        nonlocal interrupted
        interrupted = signum
        if proc is not None and proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass

    old_term = signal.signal(signal.SIGTERM, handle_signal)
    old_int = signal.signal(signal.SIGINT, handle_signal)

    emit(f"step={args.step} phase=start profile=trivy arch={args.arch}")
    returncode = None
    try:
        with open(stdout_path, "wb") as out_handle, open(stderr_path, "wb") as err_handle:
            os.chmod(stdout_path, 0o600)
            os.chmod(stderr_path, 0o600)
            command = [
                "docker",
                "run",
                "--rm",
                "-v",
                f"{scan_dir}:/out:rw",
                "-v",
                "/var/run/docker.sock:/var/run/docker.sock",
                trivy_image,
                "image",
                "--scanners",
                "vuln",
                "--severity",
                "HIGH,CRITICAL",
                "--format",
                "json",
                "--output",
                "/out/report.json",
                args.image,
            ]
            proc = subprocess.Popen(
                command,
                stdout=out_handle,
                stderr=err_handle,
                start_new_session=True,
                close_fds=True,
            )
            next_progress = started + interval
            while proc.poll() is None:
                now = time.monotonic()
                if now >= next_progress:
                    emit(
                        f"step={args.step} phase=running elapsed_s={now - started:.1f} "
                        f"arch={args.arch}"
                    )
                    next_progress += interval
                time.sleep(min(0.1, max(0.01, next_progress - time.monotonic())))
            returncode = proc.wait()

        duration = time.monotonic() - started
        if interrupted is not None or returncode in (-signal.SIGTERM, -signal.SIGINT):
            exit_code = 128 + (interrupted or signal.SIGTERM)
            emit(
                f"step={args.step} phase=end status=FAIL exit={exit_code} "
                f"duration_s={duration:.1f} arch={args.arch} reason=trivy_interrupted"
            )
            return exit_code

        if returncode != 0:
            try:
                stderr_text = stderr_path.read_text(encoding="utf-8", errors="replace")[
                    -65536:
                ]
            except OSError:
                stderr_text = ""
            category = classify_scanner_failure(stderr_text, returncode)
            emit(
                f"step={args.step} phase=end status=FAIL exit={returncode} "
                f"duration_s={duration:.1f} arch={args.arch} "
                f"reason=trivy_scanner_failed category={category}"
            )
            return returncode

        try:
            data = load_report(report_path)
            local_image = inspect_local_image(args.image)
            counts = evaluate_report(data, args.image, local_image)
        except ReportError as err:
            detail = f" field={err.detail}" if err.detail else ""
            emit(
                f"step={args.step} phase=end status=FAIL exit=1 "
                f"duration_s={duration:.1f} arch={args.arch} reason={err.reason}{detail}"
            )
            return 1

        emit(
            f"scan step={args.step} arch={args.arch} critical={counts['critical']} "
            f"fixable_high={counts['fixable_high']} "
            f"unfixed_high={counts['unfixed_high']} results={counts['results']} "
            f"inventory={counts['inventory']}"
        )
        if counts["critical"] > 0 or counts["fixable_high"] > 0:
            emit(
                f"step={args.step} phase=end status=FAIL exit=1 duration_s={duration:.1f} "
                f"arch={args.arch} reason=trivy_policy_violation "
                f"critical={counts['critical']} fixable_high={counts['fixable_high']} "
                f"unfixed_high={counts['unfixed_high']}"
            )
            return 1
        emit(
            f"step={args.step} phase=end status=PASS exit=0 duration_s={duration:.1f} "
            f"arch={args.arch} check=trivy_policy critical={counts['critical']} "
            f"fixable_high={counts['fixable_high']} "
            f"unfixed_high={counts['unfixed_high']}"
        )
        return 0
    except OSError:
        duration = time.monotonic() - started
        emit(
            f"step={args.step} phase=end status=FAIL exit=1 duration_s={duration:.1f} "
            f"arch={args.arch} reason=trivy_helper_io_error"
        )
        return 1
    finally:
        signal.signal(signal.SIGTERM, old_term)
        signal.signal(signal.SIGINT, old_int)
        if proc is not None and proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait()
        shutil.rmtree(scan_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
