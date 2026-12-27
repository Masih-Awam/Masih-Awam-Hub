#!/usr/bin/env bash
set -euo pipefail

# Runs a command while redirecting all raw stdout/stderr to an ephemeral private
# runner-local log file (mode 0600). Only sanitized pass/fail status lines are
# emitted to public GitHub Actions logs.

LOG_DIR="${NEXUS_PRIVATE_LOG_DIR:-/tmp/nexus-private-logs}"
mkdir -p "${LOG_DIR}"
chmod 700 "${LOG_DIR}"

if [ "${1:-}" = "--canary-test" ]; then
  CANARY="NEXUS_LEAK_CANARY_DO_NOT_LOG_$(date +%s)"
  OUTPUT="$("$0" "canary-test" -- bash -c "echo ${CANARY}; echo ${CANARY} >&2; exit 0")"
  if echo "${OUTPUT}" | grep -q "${CANARY}"; then
    echo "step=canary-test status=FAIL reason=marker_leaked_to_public_stdout"
    exit 1
  fi
  rm -f "${LOG_DIR}/canary-test.log"
  echo "step=canary-test status=PASS marker_leaked=false"
  exit 0
fi

if [ "$#" -lt 3 ] || [ "${2:-}" != "--" ]; then
  echo "usage: run-sanitized.sh <step-name> -- <command> [args...]" >&2
  exit 2
fi

STEP_NAME="$1"
shift 2

if ! echo "${STEP_NAME}" | grep -Eq '^[A-Za-z0-9._-]+$'; then
  echo "step=invalid status=FAIL reason=invalid_step_name"
  exit 2
fi

LOG_FILE="${LOG_DIR}/${STEP_NAME}.log"
umask 077
set +e
"$@" >"${LOG_FILE}" 2>&1
RC=$?
set -e
chmod 600 "${LOG_FILE}" 2>/dev/null || true

if [ "${RC}" -eq 0 ]; then
  echo "step=${STEP_NAME} status=PASS exit=0"
else
  echo "step=${STEP_NAME} status=FAIL exit=${RC}"
fi
exit "${RC}"
