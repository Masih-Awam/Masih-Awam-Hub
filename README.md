# Masih Awam Hub

CI/CD and container release orchestration repository for Masih Awam.

## Security & Confidentiality Policy

- This repository is **public** and stores **no proprietary source code, prompts, internal schemas, credentials, SBOMs, or unredacted logs**.
- Application source lives in the private [`Masih-Awam/Masih-Awam-Nexus`](https://github.com/Masih-Awam/Masih-Awam-Nexus) repository, referenced here strictly as a SHA-pinned git submodule (`nexus/`).
- **Zero public caches, artifacts, provenance, or raw logs**:
  - Docker `type=gha` caching and `setup-node` automatic caching are **disabled**.
  - BuildKit `provenance: false` and `sbom: false` are enforced on all image builds.
  - No GitHub Actions artifacts or SARIF reports are uploaded from this repository.
  - `scripts/run-sanitized.sh` captures raw command stdout/stderr in ephemeral runner-local `0600` files (`/tmp/nexus-private-logs/`, purged in `if: always()`) and emits only sanitized `step=<name> status=PASS|FAIL` and aggregate metrics. A `--canary-test` confirms synthetic markers never leak to public stdout.

## Workflow Trigger Policy (`workflow_dispatch` Only)

All GitHub Actions workflows in this repository are **manually triggered only** via `workflow_dispatch` and restricted to `refs/heads/main`:

- No `push`, `pull_request`, tag, release, or `schedule` triggers are enabled.
- All GitHub Actions are pinned to immutable 40-character commit SHAs.
- Run workflows only when explicitly approved for final verification or release.

| Workflow | Purpose | Required Secrets |
| --- | --- | --- |
| `.github/workflows/ci.yml` | Canary leak check, deterministic Node 24 root + `web/` `npm ci`, strict `npm audit` (any severity), `typecheck`, `lint`, `build`, `test:coverage` (>90% aggregate check), and **native** `ubuntu-24.04` (`amd64`) + `ubuntu-24.04-arm` (`arm64`) Docker build, full Trivy scan (no `ignore-unfixed`), `@node-rs/argon2`, sandboxed Chromium, and Compose isolation checks | `NEXUS_SUBMODULE_SSH_KEY` (read-only deploy key for `Masih-Awam-Nexus`) |
| `.github/workflows/release.yml` | Fail-closed preflight (explicit approval, exact `expected_nexus_sha`, passing exact-Hub-SHA CI run, private GHCR visibility & no tag overwrite), pre-publish native dual-arch Trivy scans (fail on any `CRITICAL` or fixable `HIGH`), and digest-pinned multi-arch push to **private GHCR** | `NEXUS_SUBMODULE_SSH_KEY`, `GHCR_TOKEN` (private GHCR write token) |

## Target Images (Private GHCR)

- `ghcr.io/masih-awam/masih-awam-nexus-api` (`linux/amd64`, `linux/arm64`)
- `ghcr.io/masih-awam/masih-awam-nexus-browser-worker` (`linux/amd64`, `linux/arm64`)

Both images are published digest-pinned (`@sha256:...`) to **private GHCR**. `linux/arm/v7` is not a supported release target.

## Required Repository Secrets

Do **not** provision secrets or dispatch workflows until security review approves the workflow commits:

1. `NEXUS_SUBMODULE_SSH_KEY`: read-only SSH deploy key authorized for `Masih-Awam/Masih-Awam-Nexus`.
2. `GHCR_TOKEN`: token with `write:packages` scope authorized for the private `ghcr.io/masih-awam` packages (required only for `release.yml`).
