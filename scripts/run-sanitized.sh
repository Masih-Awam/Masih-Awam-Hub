#!/usr/bin/env bash
set -euo pipefail

# Runs a command with raw stdout/stderr in a private 0600 runner-local log and
# emits only live lifecycle progress plus allowlisted sanitized summaries.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 "${SCRIPT_DIR}/run_sanitized.py" "$@"
