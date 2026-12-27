#!/usr/bin/env bash
set -euo pipefail

# Verifies runtime health and isolation boundaries for locally loaded Nexus images:
#   local/nexus-api:<arch>
#   local/nexus-browser-worker:<arch>
#   local/nexus-cli-worker:<arch>
# All raw output is captured via scripts/run-sanitized.sh (mode 0600, never echoed).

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
LOG_DIR="${NEXUS_PRIVATE_LOG_DIR:-/tmp/nexus-private-logs}"
COMPOSE_PROJECT="nexus-verify-${ARCH}-$$"
ENV_FILE="${LOG_DIR}/verify-${ARCH}.env"

mkdir -p "${LOG_DIR}"
chmod 700 "${LOG_DIR}"

cleanup() {
  if [ -f "${ENV_FILE}" ]; then
    docker compose -f "${NEXUS_DIR}/compose.yaml" --env-file "${ENV_FILE}" -p "${COMPOSE_PROJECT}" down -v --remove-orphans >/dev/null 2>&1 || true
    rm -f "${ENV_FILE}"
  else
    docker compose -f "${NEXUS_DIR}/compose.yaml" -p "${COMPOSE_PROJECT}" down -v --remove-orphans >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

API_IMG="local/nexus-api:${ARCH}"
BW_IMG="local/nexus-browser-worker:${ARCH}"
CLI_IMG="local/nexus-cli-worker:${ARCH}"

# 1. Native @node-rs/argon2 hash/verify in API image
"${RUN_SAN}" "runtime-argon2-${ARCH}" -- \
  docker run --rm "${API_IMG}" node -e \
  "import('@node-rs/argon2').then(async ({ hash, verify }) => { const h = await hash('nexus-ci-check'); if (!await verify(h, 'nexus-ci-check')) process.exit(1); })"

# 2. Sandboxed Chromium inside Alpine 3.24 browser-worker with cap_drop=ALL + no-new-privileges + seccomp
"${RUN_SAN}" "runtime-chromium-${ARCH}" -- \
  docker run --rm --cap-drop=ALL --security-opt no-new-privileges:true \
  --security-opt "seccomp=${NEXUS_DIR}/docker/chromium-seccomp.json" \
  "${BW_IMG}" node -e \
  "import('playwright-core').then(async ({ chromium }) => { const b = await chromium.launch({ headless: true, chromiumSandbox: true, executablePath: '/usr/bin/chromium' }); const p = await b.newPage(); await p.setContent('<h1>ok</h1>'); if ((await p.textContent('h1')) !== 'ok') process.exit(1); await b.close(); })"

# 3. cli-worker fail-closed production check (missing HTTPS_PROXY rejected) + auth + real vendor subcommands
"${RUN_SAN}" "runtime-cli-worker-failclosed-${ARCH}" -- \
  docker run --rm --cap-drop=ALL --security-opt no-new-privileges:true \
  -e NODE_ENV=production -e NEXUS_CLI_WORKER_TOKEN=ci-cli-tok \
  "${CLI_IMG}" node -e \
  "import('/app/dist/ai/subscriptions/cli-worker.js').then(async ({ startCliWorkerServer }) => { try { await startCliWorkerServer({ port: 0, token: 'ci-cli-tok' }); process.exit(1); } catch (e) { if (!String(e.message).includes('HTTPS_PROXY')) process.exit(1); } })"

"${RUN_SAN}" "runtime-cli-worker-rpc-${ARCH}" -- \
  docker run --rm --cap-drop=ALL --security-opt no-new-privileges:true \
  -e NODE_ENV=production -e HTTPS_PROXY=http://127.0.0.1:8792 \
  "${CLI_IMG}" node -e "
import('/app/dist/ai/subscriptions/cli-worker.js').then(async ({ startCliWorkerServer }) => {
  const tok = 'ci-cli-tok';
  const hdr = { authorization: 'Bearer ' + tok, 'content-type': 'application/json' };
  const s = await startCliWorkerServer({ port: 0, token: tok });
  try {
    const h = await fetch(s.url + '/health').then(x => x.json());
    if (!h.ok || !h.programs.codex || !h.programs.claude || h.maxConcurrentSessions < 1) process.exit(1);
    const u = await fetch(s.url + '/which?program=codex');
    if (u.status !== 401) process.exit(1);
    const wc = await fetch(s.url + '/which?program=codex', { headers: hdr });
    const wl = await fetch(s.url + '/which?program=claude', { headers: hdr });
    if (wc.status !== 200 || wl.status !== 200) process.exit(1);
    const rc = await fetch(s.url + '/run', { method: 'POST', headers: hdr, body: JSON.stringify({ program: 'codex', args: ['-c', 'cli_auth_credentials_store=\"file\"', 'login', 'status'], timeoutMs: 15000 }) });
    if (rc.status !== 200) process.exit(1);
    const rl = await fetch(s.url + '/run', { method: 'POST', headers: hdr, body: JSON.stringify({ program: 'claude', args: ['auth', 'status'], timeoutMs: 15000 }) });
    if (rl.status !== 200) process.exit(1);
  } finally {
    await s.close();
  }
});"

# 4. Full 5-service Compose runtime, egress, CIDR-deny, RPC, and state persistence checks
umask 077
cat > "${ENV_FILE}" <<ENV
POSTGRES_DB=masih_awam
POSTGRES_USER=nexus
POSTGRES_PASSWORD=ci-temp-pg-password
EGRESS_PROXY_USER=mawam
EGRESS_PROXY_PASS=ci-temp-proxy-pass
NEXUS_BROWSER_WORKER_TOKEN=ci-temp-worker-token-32bytes-min-ok
NEXUS_CLI_WORKER_TOKEN=ci-temp-cli-token-32bytes-min-ok
NEXUS_SECRET_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
PUBLIC_ORIGIN=https://nexus.example.invalid
NEXUS_API_IMAGE=${API_IMG}
NEXUS_BROWSER_WORKER_IMAGE=${BW_IMG}
NEXUS_CLI_WORKER_IMAGE=${CLI_IMG}
ENV
chmod 600 "${ENV_FILE}"

"${RUN_SAN}" "compose-up-${ARCH}" -- \
  docker compose -f "${NEXUS_DIR}/compose.yaml" --env-file "${ENV_FILE}" -p "${COMPOSE_PROJECT}" up -d

"${RUN_SAN}" "compose-ready-${ARCH}" -- \
  bash -c 'for i in $(seq 1 40); do curl -sf http://127.0.0.1:3000/healthz >/dev/null && curl -sf http://127.0.0.1:3000/healthz/ready >/dev/null && exit 0; sleep 2; done; exit 1'

# Browser-worker blocked from nexus:3000 with 403 forbidden_client_network
"${RUN_SAN}" "compose-browser-isolation-${ARCH}" -- \
  docker compose -f "${NEXUS_DIR}/compose.yaml" --env-file "${ENV_FILE}" -p "${COMPOSE_PROJECT}" exec -T browser-worker node -e \
  "fetch('http://nexus:3000/healthz').then(async r => { const t = await r.text(); process.exit(r.status === 403 && t.includes('forbidden_client_network') ? 0 : 1); }).catch(() => process.exit(1))"

# cli-worker: zero secrets, blocked from nexus:3000 (403), postgres:5432, browser-worker:8791, and direct external/metadata IPs
"${RUN_SAN}" "compose-cli-isolation-${ARCH}" -- \
  docker compose -f "${NEXUS_DIR}/compose.yaml" --env-file "${ENV_FILE}" -p "${COMPOSE_PROJECT}" exec -T cli-worker \
  env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy -u NODE_USE_ENV_PROXY node -e "
Promise.all([import('node:http'), import('node:net')]).then(async ([{ default: http }, { createConnection }]) => {
  if (process.env.DATABASE_URL || process.env.NEXUS_SECRET_KEY || process.env.NEXUS_BROWSER_WORKER_TOKEN) {
    console.error('unexpected secret env present in cli-worker');
    process.exit(1);
  }
  const { status, body } = await new Promise((resolve, reject) => {
    const req = http.request({ host: 'nexus', port: 3000, path: '/healthz', method: 'GET' }, (res) => {
      let data = '';
      res.on('data', (c) => (data += c));
      res.on('end', () => resolve({ status: res.statusCode, body: data }));
    });
    req.on('error', reject);
    req.end();
  });
  if (status !== 403 || !body.includes('forbidden_client_network')) {
    console.error('direct nexus check unexpected:', status, body.slice(0, 200));
    process.exit(1);
  }
  const mustFail = (host, port) => new Promise((ok, fail) => {
    const s = createConnection(port, host);
    const t = setTimeout(() => { s.destroy(); ok(); }, 1500);
    s.on('connect', () => { clearTimeout(t); s.destroy(); fail(new Error('unexpected connect ' + host + ':' + port)); });
    s.on('error', () => { clearTimeout(t); ok(); });
  });
  await mustFail('postgres', 5432);
  await mustFail('browser-worker', 8791);
  await mustFail('1.1.1.1', 443);
  await mustFail('169.254.169.254', 80);
});"

# cli-worker -> egress-proxy auth (407 without auth) and SSRF blocks (403 for internal/metadata targets)
"${RUN_SAN}" "compose-cli-proxy-ssrf-${ARCH}" -- \
  docker compose -f "${NEXUS_DIR}/compose.yaml" --env-file "${ENV_FILE}" -p "${COMPOSE_PROJECT}" exec -T cli-worker \
  env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy -u NODE_USE_ENV_PROXY node -e "
import('node:http').then(async ({ default: http }) => {
  const req = (path, headers = {}) => new Promise((resolve, reject) => {
    const r = http.request({ host: 'egress-proxy', port: 8792, method: 'GET', path, headers }, (res) => {
      res.resume();
      res.on('end', () => resolve(res.statusCode));
    });
    r.on('error', reject);
    r.end();
  });
  const unauthStatus = await req('http://nexus:3000/healthz');
  if (unauthStatus !== 407) {
    console.error('proxy unauth status unexpected:', unauthStatus);
    process.exit(1);
  }
  const auth = 'Basic ' + Buffer.from((process.env.EGRESS_PROXY_USER || 'mawam') + ':ci-temp-proxy-pass').toString('base64');
  for (const blocked of ['http://nexus:3000/healthz', 'http://127.0.0.1/', 'http://169.254.169.254/']) {
    const s = await req(blocked, { 'proxy-authorization': auth });
    if (s !== 403) {
      console.error('proxy blocked target unexpected:', blocked, s);
      process.exit(1);
    }
  }
  const connectStatus = await new Promise((resolve, reject) => {
    const r = http.request({ host: 'egress-proxy', port: 8792, method: 'CONNECT', path: '169.254.169.254:443', headers: { 'proxy-authorization': auth } });
    r.on('connect', (res, sock) => { sock.destroy(); resolve(res.statusCode); });
    r.on('response', (res) => { res.resume(); resolve(res.statusCode); });
    r.on('error', reject);
    r.end();
  });
  if (connectStatus !== 403) {
    console.error('proxy connect status unexpected:', connectStatus);
    process.exit(1);
  }
});"

# nexus -> cli-worker RPC: 401 unauth, /which, real codex/claude status subcommands, nexus has no nexus_state mount
"${RUN_SAN}" "compose-nexus-cli-rpc-${ARCH}" -- \
  docker compose -f "${NEXUS_DIR}/compose.yaml" --env-file "${ENV_FILE}" -p "${COMPOSE_PROJECT}" exec -T nexus node -e "
import('node:fs').then(async ({ existsSync }) => {
  if (existsSync('/var/lib/nexus/state')) process.exit(1);
  const base = process.env.NEXUS_CLI_WORKER_URL;
  const tok = process.env.NEXUS_CLI_WORKER_TOKEN;
  const hdr = { authorization: 'Bearer ' + tok, 'content-type': 'application/json' };
  if ((await fetch(base + '/which?program=codex')).status !== 401) process.exit(1);
  const wc = await fetch(base + '/which?program=codex', { headers: hdr });
  const wl = await fetch(base + '/which?program=claude', { headers: hdr });
  if (wc.status !== 200 || wl.status !== 200) process.exit(1);
  const rc = await fetch(base + '/run', { method: 'POST', headers: hdr, body: JSON.stringify({ program: 'codex', args: ['-c', 'cli_auth_credentials_store=\"file\"', 'login', 'status'], timeoutMs: 15000 }) });
  if (rc.status !== 200) process.exit(1);
  const rl = await fetch(base + '/run', { method: 'POST', headers: hdr, body: JSON.stringify({ program: 'claude', args: ['auth', 'status'], timeoutMs: 15000 }) });
  if (rl.status !== 200) process.exit(1);
});"

# Persistent nexus_state volume survives cli-worker restart
"${RUN_SAN}" "compose-cli-restart-${ARCH}" -- \
  bash -c "docker compose -f '${NEXUS_DIR}/compose.yaml' --env-file '${ENV_FILE}' -p '${COMPOSE_PROJECT}' exec -T cli-worker test -f /var/lib/nexus/state/codex/config.toml \
    && docker compose -f '${NEXUS_DIR}/compose.yaml' --env-file '${ENV_FILE}' -p '${COMPOSE_PROJECT}' restart cli-worker \
    && for i in \$(seq 1 20); do docker compose -f '${NEXUS_DIR}/compose.yaml' --env-file '${ENV_FILE}' -p '${COMPOSE_PROJECT}' exec -T cli-worker test -f /var/lib/nexus/state/codex/config.toml && exit 0; sleep 1; done; exit 1"

echo "status=PASS check=verify_runtime arch=${ARCH}"
