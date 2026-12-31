#!/usr/bin/env bash
set -euo pipefail

# Verifies the single pinned Nexus image natively for <amd64|arm64>:
# non-root/minimal runtime, fresh DB migration + identity flow, legacy fixture
# migration + identity flow, pre-migration backup/restore, and metrics.
# All raw output is captured by scripts/run-sanitized.sh and purged after the run.

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
  echo "usage: verify-runtime.sh <amd64|arm64> [nexus-dir]" >&2
  exit 2
fi
ARCH="$1"
if [ "${ARCH}" != "amd64" ] && [ "${ARCH}" != "arm64" ]; then
  echo "status=FAIL reason=invalid_arch" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
NEXUS_DIR="${2:-${REPO_ROOT}/nexus}"
RUN_SAN="${SCRIPT_DIR}/run-sanitized.sh"
SMOKE="${SCRIPT_DIR}/smoke_identity.py"
LOG_DIR="${NEXUS_PRIVATE_LOG_DIR:-/tmp/nexus-private-logs}"
LOCAL_IMAGE="${NEXUS_LOCAL_IMAGE:-local/nexus:${ARCH}}"
PORT="${NEXUS_SMOKE_PORT:-8790}"
PUBLIC_ORIGIN="https://nexus.localhost"
ORIGIN_HOST="nexus.localhost"
SECRET_KEY="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
LEGACY_SECRET_KEY="0707070707070707070707070707070707070707070707070707070707070707"
FRESH_PROJECT="nexus-smoke-fresh-${ARCH}-$$"
LEGACY_PROJECT="nexus-smoke-legacy-${ARCH}-$$"
FRESH_ENV="${LOG_DIR}/fresh-${ARCH}.env"
LEGACY_ENV="${LOG_DIR}/legacy-${ARCH}.env"
BACKUP_FILE="${LOG_DIR}/legacy-${ARCH}.dump"

mkdir -p "${LOG_DIR}"
chmod 700 "${LOG_DIR}"

cleanup() {
  for project in "${FRESH_PROJECT}" "${LEGACY_PROJECT}"; do
    env_file="${FRESH_ENV}"
    [ "${project}" = "${LEGACY_PROJECT}" ] && env_file="${LEGACY_ENV}"
    if [ -f "${env_file}" ]; then
      docker compose -f "${NEXUS_DIR}/compose.yaml" --env-file "${env_file}" -p "${project}" down -v --remove-orphans >/dev/null 2>&1 || true
    fi
  done
  rm -f "${FRESH_ENV}" "${LEGACY_ENV}" "${BACKUP_FILE}"
}
trap cleanup EXIT

# 1. Minimal non-root scratch runtime checks (host-side; no shell in image).
"${RUN_SAN}" "runtime-image-${ARCH}" -- python3 - "${LOCAL_IMAGE}" "${ARCH}" "${LOG_DIR}" <<'PY'
import json, os, stat, subprocess, sys, tarfile, tempfile

image, arch, log_dir = sys.argv[1], sys.argv[2], sys.argv[3]
inspect = json.loads(subprocess.check_output(["docker", "image", "inspect", image], text=True))[0]
assert inspect.get("Os") == "linux", f"unexpected os: {inspect.get('Os')}"
assert inspect.get("Architecture") == arch, f"unexpected arch: {inspect.get('Architecture')}"
cfg = inspect.get("Config") or {}
assert cfg.get("User") == "65532:65532", f"unexpected user: {cfg.get('User')}"
assert cfg.get("Entrypoint") == ["/usr/local/bin/nexus"], f"unexpected entrypoint: {cfg.get('Entrypoint')}"

cid = subprocess.check_output(["docker", "create", image], text=True).strip()
bin_path = None
try:
    proc = subprocess.Popen(["docker", "export", cid], stdout=subprocess.PIPE)
    assert proc.stdout is not None
    found_nexus = False
    found_ca = False
    forbidden = {
        "bin/sh",
        "bin/bash",
        "usr/bin/node",
        "usr/local/bin/node",
        "usr/bin/npm",
        "usr/bin/cargo",
        "usr/bin/chromium",
        "app/web/dist",
        "app/web/dist/index.html",
    }
    with tempfile.NamedTemporaryFile(prefix=f"nexus-{arch}-", dir=log_dir, delete=False) as tmp:
        bin_path = tmp.name
        with tarfile.open(fileobj=proc.stdout, mode="r|") as tf:
            for member in tf:
                name = member.name.lstrip("./")
                assert name not in forbidden and not name.startswith("app/web/dist/"), f"forbidden path: {name}"
                if name == "usr/local/bin/nexus":
                    assert member.isfile(), "nexus is not a regular file"
                    assert member.mode & stat.S_IXUSR, "nexus is not executable"
                    src = tf.extractfile(member)
                    assert src is not None
                    tmp.write(src.read())
                    found_nexus = True
                elif name == "etc/ssl/certs/ca-certificates.crt":
                    assert member.isfile() and member.size > 0, "CA bundle missing or empty"
                    found_ca = True
    assert proc.wait() == 0, "docker export failed"
    assert found_nexus, "missing /usr/local/bin/nexus"
    assert found_ca, "missing /etc/ssl/certs/ca-certificates.crt"

    header = subprocess.check_output(["readelf", "-h", bin_path], text=True)
    expected_machine = "Advanced Micro Devices X86-64" if arch == "amd64" else "AArch64"
    assert expected_machine in header, f"ELF machine mismatch for {arch}"
    phdrs = subprocess.check_output(["readelf", "-l", bin_path], text=True)
    assert "INTERP" not in phdrs, "binary must not have PT_INTERP dynamic interpreter"
    dyn = subprocess.check_output(["readelf", "-d", bin_path], text=True)
    assert "(NEEDED)" not in dyn, "binary must not have DT_NEEDED shared libraries"
    bin_bytes = os.path.getsize(bin_path)
    print(f"metric arch={arch} binary_bytes={bin_bytes} static_elf=true")
finally:
    subprocess.run(["docker", "rm", "-f", cid], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if bin_path and os.path.exists(bin_path):
        os.unlink(bin_path)
PY

umask 077
cat > "${FRESH_ENV}" <<ENV
NEXUS_IMAGE=${LOCAL_IMAGE}
NEXUS_BIND_HOST=127.0.0.1
NEXUS_PORT=${PORT}
POSTGRES_DB=masih_awam
POSTGRES_USER=nexus
POSTGRES_PASSWORD=ci-temp-pg-password
PUBLIC_ORIGIN=${PUBLIC_ORIGIN}
NEXUS_SECRET_KEY=${SECRET_KEY}
NEXUS_OWNER_EMAIL=owner@example.test
NEXUS_OWNER_PASSWORD=ci-owner-password-123
ENV
chmod 600 "${FRESH_ENV}"

# 2. Fresh database migration and container identity smoke.
START_MS="$(python3 -c 'import time; print(int(time.time()*1000))')"
"${RUN_SAN}" "fresh-up-${ARCH}" -- \
  docker compose -f "${NEXUS_DIR}/compose.yaml" --env-file "${FRESH_ENV}" -p "${FRESH_PROJECT}" up -d postgres nexus
for _ in $(seq 1 60); do
  if curl -fsS "http://127.0.0.1:${PORT}/healthz/ready" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
END_MS="$(python3 -c 'import time; print(int(time.time()*1000))')"
STARTUP_MS=$((END_MS - START_MS))

"${RUN_SAN}" "fresh-health-${ARCH}" -- curl -fsS "http://127.0.0.1:${PORT}/healthz/ready"
"${RUN_SAN}" "fresh-discovery-${ARCH}" -- python3 - "$PORT" "${PUBLIC_ORIGIN}" <<'PY'
import json, sys, urllib.request
port, origin = sys.argv[1], sys.argv[2]
with urllib.request.urlopen(f"http://127.0.0.1:{port}/oidc/.well-known/openid-configuration", timeout=10) as r:
    doc = json.load(r)
assert doc["issuer"] == f"{origin}/oidc", doc.get("issuer")
assert doc["authorization_endpoint"] == f"{origin}/oidc/auth"
assert doc["token_endpoint"] == f"{origin}/oidc/token"
assert doc["jwks_uri"] == f"{origin}/oidc/jwks"
assert doc["end_session_endpoint"] == f"{origin}/oidc/session/end"
with urllib.request.urlopen(f"http://127.0.0.1:{port}/oidc/jwks", timeout=10) as r:
    jwks = json.load(r)
assert jwks.get("keys") and all("d" not in key for key in jwks["keys"])
PY
"${RUN_SAN}" "fresh-no-ai-route-${ARCH}" -- python3 - "$PORT" <<'PY'
import sys, urllib.error, urllib.request
port = sys.argv[1]
try:
    urllib.request.urlopen(f"http://127.0.0.1:{port}/api/v1/chat/messages", timeout=10)
    raise SystemExit(1)
except urllib.error.HTTPError as exc:
    if exc.code != 404:
        raise SystemExit(1)
PY
"${RUN_SAN}" "fresh-identity-${ARCH}" -- \
  python3 "${SMOKE}" --base-url "http://127.0.0.1:${PORT}" --public-origin "${PUBLIC_ORIGIN}" \
  --origin-host "${ORIGIN_HOST}" --email owner@example.test --password ci-owner-password-123
"${RUN_SAN}" "fresh-db-${ARCH}" -- bash -c "
  set -e
  count=\"\$(docker compose -f '${NEXUS_DIR}/compose.yaml' --env-file '${FRESH_ENV}' -p '${FRESH_PROJECT}' exec -T postgres psql -U nexus -d masih_awam -tAc \"SELECT count(*) FROM nexus.accounts WHERE role = 'owner'\" | tr -d '[:space:]')\"
  test \"\${count}\" = '1'
  tables=\"\$(docker compose -f '${NEXUS_DIR}/compose.yaml' --env-file '${FRESH_ENV}' -p '${FRESH_PROJECT}' exec -T postgres psql -U nexus -d masih_awam -tAc \"SELECT count(*) FROM information_schema.tables WHERE table_schema = 'nexus'\" | tr -d '[:space:]')\"
  test \"\${tables}\" -ge 8
"

"${RUN_SAN}" "fresh-assets-${ARCH}" -- python3 - "$PORT" <<'PY'
import re, sys, urllib.error, urllib.request
port = sys.argv[1]
base = f"http://127.0.0.1:{port}"
with urllib.request.urlopen(f"{base}/", timeout=10) as r:
    assert r.status == 200
    html = r.read().decode("utf-8")
assert "nexus-seo-data" in html, "missing nexus-seo-data on landing"
m = re.search(r'src="(/static/[^"]+\.js)"', html)
assert m, "missing /static/*.js reference in landing HTML"
asset_url = f"{base}{m.group(1)}"
with urllib.request.urlopen(asset_url, timeout=10) as r:
    assert r.status == 200
    assert "immutable" in (r.headers.get("Cache-Control") or "")
    assert "javascript" in (r.headers.get("Content-Type") or "")
req = urllib.request.Request(asset_url, method="HEAD")
with urllib.request.urlopen(req, timeout=10) as r:
    assert r.status == 200
    assert r.read() == b""
for bad in ["/static/missing.js", "/static/%2e%2e/index.html"]:
    try:
        urllib.request.urlopen(f"{base}{bad}", timeout=10)
        raise SystemExit(1)
    except urllib.error.HTTPError as exc:
        assert exc.code == 404, f"expected 404 for {bad}, got {exc.code}"
PY

NEXUS_CONTAINER="$(docker compose -f "${NEXUS_DIR}/compose.yaml" --env-file "${FRESH_ENV}" -p "${FRESH_PROJECT}" ps -q nexus)"
IMAGE_BYTES="$(docker image inspect --format '{{.Size}}' "${LOCAL_IMAGE}")"
IDLE_MEM="$(docker stats --no-stream --format '{{.MemUsage}}' "${NEXUS_CONTAINER}" | awk '{print $1}')"
echo "metric arch=${ARCH} image_bytes=${IMAGE_BYTES} startup_ms=${STARTUP_MS} idle_mem=${IDLE_MEM}"

"${RUN_SAN}" "fresh-sigterm-${ARCH}" -- bash -c "
  set -e
  docker stop --time 10 '${NEXUS_CONTAINER}' >/dev/null
  code=\"\$(docker inspect --format '{{.State.ExitCode}}' '${NEXUS_CONTAINER}')\"
  test \"\${code}\" = '0'
"

"${RUN_SAN}" "fresh-down-${ARCH}" -- \
  docker compose -f "${NEXUS_DIR}/compose.yaml" --env-file "${FRESH_ENV}" -p "${FRESH_PROJECT}" down -v --remove-orphans

# 3. Legacy fixture migration, preserved key/account/sub, and backup/restore.
cat > "${LEGACY_ENV}" <<ENV
NEXUS_IMAGE=${LOCAL_IMAGE}
NEXUS_BIND_HOST=127.0.0.1
NEXUS_PORT=${PORT}
POSTGRES_DB=masih_awam
POSTGRES_USER=nexus
POSTGRES_PASSWORD=ci-temp-pg-password
PUBLIC_ORIGIN=${PUBLIC_ORIGIN}
NEXUS_SECRET_KEY=${LEGACY_SECRET_KEY}
NEXUS_OWNER_EMAIL=operator-overwrite@example.test
NEXUS_OWNER_PASSWORD=operator-overwrite-password-123
ENV
chmod 600 "${LEGACY_ENV}"

"${RUN_SAN}" "legacy-postgres-up-${ARCH}" -- \
  docker compose -f "${NEXUS_DIR}/compose.yaml" --env-file "${LEGACY_ENV}" -p "${LEGACY_PROJECT}" up -d postgres
for _ in $(seq 1 40); do
  if docker compose -f "${NEXUS_DIR}/compose.yaml" --env-file "${LEGACY_ENV}" -p "${LEGACY_PROJECT}" exec -T postgres pg_isready -U nexus -d masih_awam >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
"${RUN_SAN}" "legacy-fixture-${ARCH}" -- bash -c \
  "docker compose -f '${NEXUS_DIR}/compose.yaml' --env-file '${LEGACY_ENV}' -p '${LEGACY_PROJECT}' exec -T postgres psql -v ON_ERROR_STOP=1 -U nexus -d masih_awam < '${NEXUS_DIR}/tests/fixtures/legacy.sql' >/dev/null"
"${RUN_SAN}" "legacy-backup-${ARCH}" -- bash -c \
  "docker compose -f '${NEXUS_DIR}/compose.yaml' --env-file '${LEGACY_ENV}' -p '${LEGACY_PROJECT}' exec -T postgres pg_dump -U nexus -Fc masih_awam > '${BACKUP_FILE}'"

"${RUN_SAN}" "legacy-nexus-up-${ARCH}" -- \
  docker compose -f "${NEXUS_DIR}/compose.yaml" --env-file "${LEGACY_ENV}" -p "${LEGACY_PROJECT}" up -d nexus
for _ in $(seq 1 60); do
  if curl -fsS "http://127.0.0.1:${PORT}/healthz/ready" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
"${RUN_SAN}" "legacy-jwks-${ARCH}" -- bash -c \
  "curl -fsS 'http://127.0.0.1:${PORT}/oidc/jwks' | grep -q 'legacy-key-1'"
"${RUN_SAN}" "legacy-identity-${ARCH}" -- \
  python3 "${SMOKE}" --base-url "http://127.0.0.1:${PORT}" --public-origin "${PUBLIC_ORIGIN}" \
  --origin-host "${ORIGIN_HOST}" --email owner@masihawam.com --password 'legacy password 123' \
  --expect-sub 11111111-1111-4111-8111-111111111111
"${RUN_SAN}" "legacy-db-preserved-${ARCH}" -- bash -c "
  set -e
  query() {
    docker compose -f '${NEXUS_DIR}/compose.yaml' --env-file '${LEGACY_ENV}' -p '${LEGACY_PROJECT}' exec -T postgres psql -U nexus -d masih_awam -tAc \"\$1\" | tr -d '[:space:]'
  }
  test \"\$(query \"SELECT count(*) FROM nexus.accounts\")\" = '2'
  test \"\$(query \"SELECT count(*) FROM nexus.oidc_models\")\" = '1'
  test \"\$(query \"SELECT count(*) FROM nexus.app_sessions\")\" = '1'
  test \"\$(query \"SELECT count(*) FROM nexus.signing_keys WHERE kid = 'legacy-key-1'\")\" = '1'
"

"${RUN_SAN}" "legacy-restore-${ARCH}" -- bash -c "
  set -e
  docker compose -f '${NEXUS_DIR}/compose.yaml' --env-file '${LEGACY_ENV}' -p '${LEGACY_PROJECT}' exec -T postgres createdb -U nexus masih_awam_restore
  docker compose -f '${NEXUS_DIR}/compose.yaml' --env-file '${LEGACY_ENV}' -p '${LEGACY_PROJECT}' exec -T postgres pg_restore -U nexus -d masih_awam_restore < '${BACKUP_FILE}'
  restored=\"\$(docker compose -f '${NEXUS_DIR}/compose.yaml' --env-file '${LEGACY_ENV}' -p '${LEGACY_PROJECT}' exec -T postgres psql -U nexus -d masih_awam_restore -tAc \"SELECT count(*) FROM nexus.accounts\" | tr -d '[:space:]')\"
  test \"\${restored}\" = '2'
  key=\"\$(docker compose -f '${NEXUS_DIR}/compose.yaml' --env-file '${LEGACY_ENV}' -p '${LEGACY_PROJECT}' exec -T postgres psql -U nexus -d masih_awam_restore -tAc \"SELECT count(*) FROM nexus.signing_keys WHERE kid = 'legacy-key-1'\" | tr -d '[:space:]')\"
  test \"\${key}\" = '1'
"

echo "status=PASS check=verify_runtime arch=${ARCH}"
