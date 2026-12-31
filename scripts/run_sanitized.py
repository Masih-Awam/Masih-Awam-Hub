#!/usr/bin/env python3
"""Run one command with private raw logs and allowlisted live progress/output.

Raw stdout/stderr goes only to a 0600 runner-local file. Public output contains
lifecycle events, periodic elapsed time, and narrowly parsed safe fields. Any
unrecognized output remains private by default.
"""

import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

STEP_RE = re.compile(r"^[A-Za-z0-9._-]+$")
ARCH_RE = re.compile(r"^(amd64|arm64)$")
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
SAFE_CODE_RE = re.compile(r"^(?:clippy::[a-z0-9_]{1,64}|[A-Z][0-9]{4})$")
STRUCTURED_VALUE_PATTERNS = {
    "status": re.compile(r"^(?:PASS|FAIL)$"),
    "check": re.compile(r"^[a-z0-9_]{1,64}$"),
    "reason": re.compile(r"^[a-z0-9_]{1,64}$"),
    "run_id": re.compile(r"^[0-9]{1,12}$"),
    "jobs": re.compile(r"^[0-9]{1,4}$"),
    "version": re.compile(r"^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)$"),
    "digest": re.compile(r"^sha256:[0-9a-f]{64}$"),
    "amd64_digest": re.compile(r"^sha256:[0-9a-f]{64}$"),
    "arm64_digest": re.compile(r"^sha256:[0-9a-f]{64}$"),
    "resume": re.compile(r"^(?:true|false)$"),
    "sha": re.compile(r"^[0-9a-f]{40}$"),
    "arch": re.compile(r"^(?:amd64|arm64)$"),
    "pinned_nexus_sha": re.compile(r"^[0-9a-f]{40}$"),
}
ALLOWED_STRUCTURED_KEYS = set(STRUCTURED_VALUE_PATTERNS)
ARCHITECTURE_SELF_TEST_LINE = (
    "check-architecture self-test: PASS (positive + 3 negative suites verified)"
)
ARCHITECTURE_GUARD_LINE = (
    "check-architecture: PASS (0 cycles, 0 forbidden edges, "
    "public entrypoints verified, all files <= 800 lines)"
)
PROFILES = {
    "generic",
    "structured",
    "rust-fmt",
    "clippy",
    "rust-build",
    "rust-test",
    "web-npm-ci",
    "web-audit",
    "web-lint",
    "web-build",
    "web-test",
    "cargo-audit",
    "cargo-install",
    "docker-build",
    "registry",
    "runtime",
    "architecture",
}
BASE_FAILURE = {
    "rust-fmt": "formatting_diff_detected",
    "clippy": "rust_clippy_failed",
    "rust-build": "rust_build_failed",
    "rust-test": "rust_test_failed",
    "cargo-audit": "cargo_audit_failed",
    "cargo-install": "cargo_audit_install_failed",
    "web-audit": "npm_audit_failed",
    "web-lint": "web_lint_failed",
    "web-build": "web_build_failed",
    "web-test": "web_test_failed",
    "web-npm-ci": "npm_ci_failed",
    "docker-build": "docker_build_failed",
    "registry": "registry_operation_failed",
    "runtime": "runtime_check_failed",
    "architecture": "architecture_guard_failed",
    "structured": "structured_command_failed",
    "generic": "command_failed",
}
RAW_PROFILES = {"web-audit", "cargo-audit"}


def emit(line):
    print(line, flush=True)


def parse_json_object(text):
    index = text.find("{")
    if index < 0:
        return None
    try:
        value, _ = json.JSONDecoder().raw_decode(text[index:])
    except (json.JSONDecodeError, TypeError, ValueError):
        return None
    return value if isinstance(value, dict) else None


def parse_int(value):
    return value if isinstance(value, int) and not isinstance(value, bool) else None


class Sanitizer:
    def __init__(self, step, profile, arch):
        self.step = step
        self.profile = profile
        self.arch = arch
        self.seen_diagnostics = set()
        self.seen_docker_phases = set()
        self.errors = 0
        self.warnings = 0
        self.lints = set()
        self.suites = 0
        self.passed = 0
        self.failed = 0
        self.ignored = 0
        self.web_files_passed = 0
        self.web_files_failed = 0
        self.web_tests_passed = 0
        self.web_tests_failed = 0
        self.lint_errors = None
        self.lint_warnings = None
        self.docker_phases = 0
        self.architecture_self_test = False
        self.architecture_guard = False
        self.architecture_events = set()

    def event(self, body):
        return f"step={self.step} event={body}"

    def _rust_diagnostic(self, tool, level, code):
        raw_code = code.get("code") if isinstance(code, dict) else None
        safe_code = raw_code if isinstance(raw_code, str) and SAFE_CODE_RE.fullmatch(raw_code) else "none"
        if level == "error":
            self.errors += 1
        elif level == "warning":
            self.warnings += 1
        else:
            return []
        if safe_code != "none":
            self.lints.add(safe_code)
        key = (level, safe_code)
        if key in self.seen_diagnostics:
            return []
        self.seen_diagnostics.add(key)
        return [self.event(f"rust_diagnostic tool={tool} level={level} code={safe_code}")]

    def consume_line(self, line):
        clean = ANSI_RE.sub("", line.rstrip("\r\n"))
        if not clean:
            return []
        profile = self.profile
        if profile == "structured":
            tokens = clean.split()
            if not 1 <= len(tokens) <= 8:
                return []
            keys = []
            for token in tokens:
                key, sep, value = token.partition("=")
                pattern = STRUCTURED_VALUE_PATTERNS.get(key)
                if not sep or pattern is None or not pattern.fullmatch(value):
                    return []
                keys.append(key)
            if keys[0] != "status":
                return []
            return [self.event(f"structured {clean}")]
        if profile == "architecture":
            if clean == ARCHITECTURE_SELF_TEST_LINE:
                self.architecture_self_test = True
                if "self_test" not in self.architecture_events:
                    self.architecture_events.add("self_test")
                    return [self.event("architecture_self_test status=PASS")]
                return []
            if clean == ARCHITECTURE_GUARD_LINE:
                self.architecture_guard = True
                if "guard" not in self.architecture_events:
                    self.architecture_events.add("guard")
                    return [self.event("architecture_guard status=PASS")]
                return []
            return []
        if profile in ("clippy", "rust-build"):
            if not clean.startswith("{"):
                return []
            try:
                message = json.loads(clean)
            except json.JSONDecodeError:
                return []
            if not isinstance(message, dict) or message.get("reason") != "compiler-message":
                return []
            inner = message.get("message")
            if not isinstance(inner, dict):
                return []
            level = inner.get("level")
            if level not in ("error", "warning"):
                return []
            tool = "clippy" if profile == "clippy" else "rustc"
            return self._rust_diagnostic(tool, level, inner.get("code"))
        if profile == "rust-test":
            result = re.match(
                r"^test result: (?:ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;",
                clean,
            )
            if result:
                self.suites += 1
                self.passed += int(result.group(1))
                self.failed += int(result.group(2))
                self.ignored += int(result.group(3))
                return []
            error = re.match(r"^error(?:\[([A-Z][0-9]{4})\])?:", clean)
            if error:
                return self._rust_diagnostic("rustc", "error", {"code": error.group(1)})
            return []
        if profile == "web-lint":
            summary = re.search(
                r"(\d+)\s+problems?\s+\((\d+)\s+errors?,\s+(\d+)\s+warnings?\)", clean
            )
            if summary:
                self.lint_errors = int(summary.group(2))
                self.lint_warnings = int(summary.group(3))
            return []
        if profile == "web-test":
            files = re.match(r"^\s*Test Files\s+(.*)\((\d+)\)\s*$", clean)
            tests = re.match(r"^\s*Tests\s+(.*)\((\d+)\)\s*$", clean)
            if files:
                counts = files.group(1)
                self.web_files_failed = int(
                    (re.search(r"(\d+)\s+failed", counts) or [0, 0])[1]
                )
                self.web_files_passed = int(
                    (re.search(r"(\d+)\s+passed", counts) or [0, 0])[1]
                )
            elif tests:
                counts = tests.group(1)
                self.web_tests_failed = int(
                    (re.search(r"(\d+)\s+failed", counts) or [0, 0])[1]
                )
                self.web_tests_passed = int(
                    (re.search(r"(\d+)\s+passed", counts) or [0, 0])[1]
                )
            return []
        if profile == "docker-build":
            phase = re.match(r"^#\d+\s+\[([A-Za-z0-9_.-]+)(?:\s+(\d+/\d+))?\]", clean)
            if not phase:
                return []
            stage_map = {
                "web-builder": "web_assets",
                "rust-builder": "rust_binary",
                "runtime": "runtime_image",
            }
            mapped = stage_map.get(phase.group(1))
            step_group = phase.group(2)
            if not mapped or not step_group:
                return []
            key = (mapped, step_group)
            if key in self.seen_docker_phases:
                return []
            self.seen_docker_phases.add(key)
            self.docker_phases += 1
            return [
                self.event(
                    f"docker_phase arch={self.arch} stage={mapped} step={step_group}"
                )
            ]
        return []

    def base_reason(self):
        if self.profile == "generic":
            if self.step.startswith("nexus-"):
                return "nexus_git_operation_failed"
            if self.step.startswith(("fresh-", "legacy-", "runtime-")):
                return "runtime_check_failed"
        return BASE_FAILURE.get(self.profile, "command_failed")

    def finalize(self, rc, raw_text):
        lines = []
        reason = None
        force_fail = False
        profile = self.profile
        if profile == "clippy":
            lines.append(
                self.event(
                    f"rust_summary tool=clippy errors={self.errors} "
                    f"warnings={self.warnings} lints={len(self.lints)}"
                )
            )
            if rc != 0 and self.errors > 0:
                reason = "clippy_diagnostics_found"
            elif rc != 0 and self.warnings > 0:
                reason = "clippy_warnings_found"
        elif profile == "rust-build":
            lines.append(
                self.event(
                    f"rust_summary tool=rustc errors={self.errors} warnings={self.warnings}"
                )
            )
            if rc != 0 and self.errors > 0:
                reason = "rust_compile_errors"
        elif profile == "rust-test":
            lines.append(
                self.event(
                    f"test_summary profile=rust-test suites={self.suites} "
                    f"passed={self.passed} failed={self.failed} ignored={self.ignored}"
                )
            )
            if rc != 0:
                if self.failed > 0:
                    reason = "rust_tests_failed"
                elif self.errors > 0:
                    reason = "rust_test_compile_failed"
        elif profile == "web-test":
            lines.append(
                self.event(
                    f"test_summary profile=web-test files_passed={self.web_files_passed} "
                    f"files_failed={self.web_files_failed} tests_passed={self.web_tests_passed} "
                    f"tests_failed={self.web_tests_failed}"
                )
            )
            if rc != 0 and (self.web_tests_failed > 0 or self.web_files_failed > 0):
                reason = "web_tests_failed"
        elif profile == "web-lint":
            if self.lint_errors is not None:
                lines.append(
                    self.event(
                        f"lint_summary profile=web-lint errors={self.lint_errors} "
                        f"warnings={self.lint_warnings}"
                    )
                )
            if rc != 0 and (self.lint_errors or 0) > 0:
                reason = "web_lint_errors"
        elif profile == "web-audit":
            data = parse_json_object(raw_text)
            vulns = data.get("metadata", {}).get("vulnerabilities") if data else None
            if isinstance(vulns, dict):
                counts = {key: parse_int(vulns.get(key)) for key in
                          ("info", "low", "moderate", "high", "critical", "total")}
                if all(value is not None for value in counts.values()):
                    lines.append(
                        self.event(
                            "audit_summary profile=web-audit "
                            + " ".join(f"{key}={value}" for key, value in counts.items())
                        )
                    )
                    if counts["total"] > 0:
                        force_fail = True
                        reason = "npm_audit_vulnerabilities_found"
                else:
                    data = None
            if not data or not isinstance(vulns, dict):
                lines.append(self.event("audit_summary profile=web-audit parse=failed"))
                if rc == 0:
                    force_fail = True
                    reason = "npm_audit_report_unparseable"
        elif profile == "cargo-audit":
            data = parse_json_object(raw_text)
            vuln_count = warning_count = None
            if data:
                vulns = data.get("vulnerabilities")
                if isinstance(vulns, dict):
                    vuln_count = parse_int(vulns.get("count"))
                    if vuln_count is None and isinstance(vulns.get("list"), list):
                        vuln_count = len(vulns["list"])
                warnings = data.get("warnings")
                if isinstance(warnings, dict):
                    warning_count = sum(
                        len(items) for items in warnings.values() if isinstance(items, list)
                    )
                elif isinstance(warnings, list):
                    warning_count = len(warnings)
                elif warnings is None:
                    warning_count = 0
            if vuln_count is not None and warning_count is not None:
                lines.append(
                    self.event(
                        f"audit_summary profile=cargo-audit vulnerabilities={vuln_count} "
                        f"warnings={warning_count}"
                    )
                )
                if vuln_count > 0:
                    force_fail = True
                    reason = "cargo_audit_vulnerabilities_found"
                elif warning_count > 0:
                    force_fail = True
                    reason = "cargo_audit_warnings"
            else:
                lines.append(self.event("audit_summary profile=cargo-audit parse=failed"))
                if rc == 0:
                    force_fail = True
                    reason = "cargo_audit_report_unparseable"
        elif profile == "docker-build":
            lines.append(
                self.event(
                    f"docker_summary arch={self.arch} phases={self.docker_phases}"
                )
            )
        elif profile == "architecture":
            self_test = "pass" if self.architecture_self_test else "fail"
            guard = "pass" if self.architecture_guard else "fail"
            if self.architecture_self_test and self.architecture_guard:
                lines.append(
                    self.event(
                        "architecture_summary status=PASS self_test=pass guard=pass "
                        "cycles=0 forbidden_edges=0 max_lines=pass public_entrypoints=pass"
                    )
                )
            else:
                lines.append(
                    self.event(
                        f"architecture_summary status=FAIL self_test={self_test} guard={guard}"
                    )
                )
            if rc != 0:
                reason = (
                    "architecture_guard_failed"
                    if self.architecture_self_test
                    else "architecture_self_test_failed"
                )
            elif not (self.architecture_self_test and self.architecture_guard):
                force_fail = True
                reason = "architecture_guard_unparseable"
        return lines, reason, force_fail


def read_new_lines(handle, buffer):
    chunk = handle.read()
    if not chunk:
        return buffer, []
    buffer += chunk
    parts = buffer.split(b"\n")
    return parts[-1], [part.decode("utf-8", errors="replace") for part in parts[:-1]]


def run_step(step, profile, arch, command, log_root, interval):
    os.umask(0o077)
    log_root.mkdir(parents=True, exist_ok=True)
    os.chmod(log_root, 0o700)
    log_path = log_root / f"{step}.log"
    flags = os.O_CREAT | os.O_TRUNC | os.O_WRONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(log_path, flags, 0o600)
    os.chmod(log_path, 0o600)
    started = time.monotonic()
    sanitizer = Sanitizer(step, profile, arch)
    proc = None
    interrupted = None
    arch_suffix = f" arch={arch}" if arch != "unknown" else ""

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
    emit(f"step={step} phase=start profile={profile}{arch_suffix}")
    try:
        with os.fdopen(fd, "wb") as log_handle:
            proc = subprocess.Popen(
                command,
                stdout=log_handle,
                stderr=subprocess.STDOUT,
                start_new_session=True,
                close_fds=True,
            )
            log_handle.flush()
            reader = log_path.open("rb")
            buffer = b""
            next_progress = started + interval
            while proc.poll() is None:
                buffer, lines = read_new_lines(reader, buffer)
                for line in lines:
                    for safe_line in sanitizer.consume_line(line):
                        emit(safe_line)
                now = time.monotonic()
                if now >= next_progress:
                    emit(
                        f"step={step} phase=running elapsed_s={now - started:.1f}"
                        f"{arch_suffix}"
                    )
                    next_progress += interval
                time.sleep(0.05)
            buffer, lines = read_new_lines(reader, buffer)
            for line in lines:
                for safe_line in sanitizer.consume_line(line):
                    emit(safe_line)
            if buffer:
                for safe_line in sanitizer.consume_line(
                    buffer.decode("utf-8", errors="replace")
                ):
                    emit(safe_line)
            reader.close()
            rc = proc.wait()

        duration = time.monotonic() - started
        exit_code = rc
        reason = None
        if interrupted is not None or rc < 0:
            exit_code = 128 + (interrupted if interrupted is not None else -rc)
            reason = "interrupted"
        else:
            raw_text = ""
            if profile in RAW_PROFILES:
                raw_text = log_path.read_text(encoding="utf-8", errors="replace")
            final_lines, reason, force_fail = sanitizer.finalize(exit_code, raw_text)
            for line in final_lines:
                emit(line)
            if exit_code != 0:
                reason = reason or sanitizer.base_reason()
            elif force_fail:
                exit_code = 1
            else:
                reason = None
        if exit_code != 0:
            emit(
                f"step={step} phase=end status=FAIL exit={exit_code} "
                f"duration_s={duration:.1f}{arch_suffix} "
                f"reason={reason or sanitizer.base_reason()}"
            )
        else:
            emit(
                f"step={step} phase=end status=PASS exit=0 "
                f"duration_s={duration:.1f}{arch_suffix}"
            )
        return exit_code
    except OSError:
        duration = time.monotonic() - started
        emit(
            f"step={step} phase=end status=FAIL exit=1 duration_s={duration:.1f}"
            f"{arch_suffix} reason=command_launch_failed"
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


def _canary_run(command, *, profile="generic", interval="0.2", log_root, extra_env=None):
    env = os.environ.copy()
    env.update(
        {
            "NEXUS_PRIVATE_LOG_DIR": str(log_root),
            "NEXUS_PROGRESS_INTERVAL_SECONDS": interval,
            "NEXUS_STEP_PROFILE": profile,
        }
    )
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        [sys.executable, str(Path(__file__).resolve()), "canary-fixture", "--", *command],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )


def canary_checks():
    cases = 0
    with tempfile.TemporaryDirectory() as tmp:
        log_root = Path(tmp) / "logs"
        python = sys.executable
        marker_command = (
            "import sys,time; m='NEXUS_LEAK_CANARY_DO_NOT_LOG_12345'; "
            "print(m); print(m, file=sys.stderr); "
            "print('source=/private/src/lib.rs line=42'); "
            "print('-----BEGIN PRIVATE KEY-----'); print('credential=super-secret'); "
            "print('-----END PRIVATE KEY-----'); time.sleep(0.75)"
        )
        result = _canary_run([python, "-c", marker_command], log_root=log_root)
        out = result.stdout + result.stderr
        cases += 1
        if (
            result.returncode != 0
            or "phase=start" not in out
            or "phase=running" not in out
            or "phase=end status=PASS exit=0" not in out
            or any(token in out for token in
                   ("NEXUS_LEAK_CANARY", "/private/src", "PRIVATE KEY", "super-secret"))
        ):
            emit("step=canary-test status=FAIL reason=fixture_output_case_failed")
            return 1

        fail_command = "import sys; print('NEXUS_LEAK_CANARY_FAIL', file=sys.stderr); raise SystemExit(7)"
        result = _canary_run([python, "-c", fail_command], log_root=log_root)
        out = result.stdout + result.stderr
        cases += 1
        if (
            result.returncode != 7
            or "status=FAIL exit=7" not in out
            or "reason=command_failed" not in out
            or "NEXUS_LEAK_CANARY_FAIL" in out
        ):
            emit("step=canary-test status=FAIL reason=fixture_failure_case_failed")
            return 1

        diagnostic = {
            "reason": "compiler-message",
            "manifest_path": "/private/src/Cargo.toml",
            "message": {
                "level": "error",
                "code": {"code": "clippy::items_after_test_module"},
                "message": "NEXUS_LEAK_CANARY_SOURCE /private/src/lib.rs",
                "rendered": "-----BEGIN PRIVATE KEY----- credential=leak",
                "spans": [{"file_name": "/private/src/lib.rs"}],
            },
        }
        diag_command = (
            "import json,sys; print(json.dumps(" + repr(diagnostic) + ")); "
            "print('raw secret /private/src/lib.rs', file=sys.stderr); raise SystemExit(1)"
        )
        result = _canary_run([python, "-c", diag_command], profile="clippy", log_root=log_root)
        out = result.stdout + result.stderr
        cases += 1
        if (
            result.returncode != 1
            or "rust_diagnostic tool=clippy level=error code=clippy::items_after_test_module" not in out
            or "rust_summary tool=clippy errors=1 warnings=0 lints=1" not in out
            or "reason=clippy_diagnostics_found" not in out
            or any(token in out for token in
                   ("NEXUS_LEAK_CANARY", "/private/src", "PRIVATE KEY", "credential=leak"))
        ):
            emit("step=canary-test status=FAIL reason=fixture_diagnostic_case_failed")
            return 1

        test_command = (
            "import sys; print('test private_name_should_not_publish ... ok'); "
            "print('test result: ok. 16 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.1s')"
        )
        result = _canary_run([python, "-c", test_command], profile="rust-test", log_root=log_root)
        out = result.stdout + result.stderr
        cases += 1
        if (
            result.returncode != 0
            or "test_summary profile=rust-test suites=1 passed=16 failed=0 ignored=0" not in out
            or "private_name_should_not_publish" in out
        ):
            emit("step=canary-test status=FAIL reason=fixture_test_summary_case_failed")
            return 1

        arch_pass = (
            "check-architecture self-test: PASS (positive + 3 negative suites verified)\n"
            "check-architecture: PASS (0 cycles, 0 forbidden edges, "
            "public entrypoints verified, all files <= 800 lines)\n"
            f"NEXUS_LEAK_CANARY_ARCH /private/Nexus/src/lib.rs\n"
        )
        result = _canary_run(
            [python, "-c", f"print({arch_pass!r}, end='')"],
            profile="architecture",
            log_root=log_root,
        )
        out = result.stdout + result.stderr
        cases += 1
        if (
            result.returncode != 0
            or "architecture_summary status=PASS self_test=pass guard=pass" not in out
            or "NEXUS_LEAK_CANARY_ARCH" in out
            or "/private/Nexus" in out
        ):
            emit("step=canary-test status=FAIL reason=fixture_architecture_pass_case_failed")
            return 1

        arch_fail = (
            "check-architecture self-test: PASS (positive + 3 negative suites verified)\n"
            "FAIL: Web feature cycle: NEXUS_LEAK_CANARY_ARCH /private/Nexus\n"
        )
        result = _canary_run(
            [python, "-c", f"import sys; print({arch_fail!r}, end=''); sys.exit(1)"],
            profile="architecture",
            log_root=log_root,
        )
        out = result.stdout + result.stderr
        cases += 1
        if (
            result.returncode != 1
            or "architecture_summary status=FAIL self_test=pass guard=fail" not in out
            or "reason=architecture_guard_failed" not in out
            or "NEXUS_LEAK_CANARY_ARCH" in out
            or "/private/Nexus" in out
        ):
            emit("step=canary-test status=FAIL reason=fixture_architecture_fail_case_failed")
            return 1
    emit(f"step=canary-test status=PASS marker_leaked=false cases={cases}")
    return 0


def main(argv):
    if argv[1:] == ["--canary-test"]:
        return canary_checks()
    if len(argv) < 4 or argv[2] != "--":
        emit("step=invalid phase=end status=FAIL exit=2 reason=usage_error")
        return 2
    step = argv[1]
    command = argv[3:]
    if not STEP_RE.fullmatch(step):
        emit("step=invalid phase=end status=FAIL exit=2 reason=invalid_step_name")
        return 2
    profile = os.environ.get("NEXUS_STEP_PROFILE", "generic")
    if profile not in PROFILES:
        profile = "generic"
    arch = os.environ.get("NEXUS_STEP_ARCH", "unknown")
    if not ARCH_RE.fullmatch(arch):
        arch = "unknown"
    try:
        interval = float(os.environ.get("NEXUS_PROGRESS_INTERVAL_SECONDS", "10"))
    except ValueError:
        interval = 10.0
    if interval < 0.1 or interval > 3600:
        interval = 10.0
    log_root = Path(os.environ.get("NEXUS_PRIVATE_LOG_DIR", "/tmp/nexus-private-logs"))
    return run_step(step, profile, arch, command, log_root, interval)


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except KeyboardInterrupt:
        emit("step=interrupted phase=end status=FAIL exit=130 reason=interrupted")
        sys.exit(130)
