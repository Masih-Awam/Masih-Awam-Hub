# Masih Awam Hub

CI/CD and container release orchestration repository for Masih Awam.

## Security & Confidentiality Policy

- This repository is **public** and stores **no proprietary source code, prompts, internal schemas, credentials, SBOMs, or unredacted logs**.
- Application source lives in the private [`Masih-Awam/Masih-Awam-Nexus`](https://github.com/Masih-Awam/Masih-Awam-Nexus) repository, referenced here strictly as a SHA-pinned git submodule (`nexus/`).
- **Zero public caches, build records, summaries, artifacts, provenance, or raw logs**:
  - Docker `type=gha` caching and `setup-node` caching (`package-manager-cache: false`) are **disabled**.
  - `DOCKER_BUILD_RECORD_UPLOAD=false`, `DOCKER_BUILD_SUMMARY=false`, `DOCKER_BUILD_NO_SUMMARY=true`, and `BUILDX_NO_DEFAULT_ATTESTATIONS=1` are set globally.
  - `release.yml` uses sanitized Docker CLI (`imagetools create`) instead of `docker/build-push-action`.
  - No GitHub Actions artifacts or SARIF reports are uploaded from this repository.
  - `scripts/run-sanitized.sh` captures raw output in ephemeral runner-local `0600` files (`/tmp/nexus-private-logs/`, purged in `if: always()`) and emits only sanitized `step=<name> status=PASS|FAIL` and aggregate metrics.

## Workflow Trigger Policy (`workflow_dispatch` Only)

All GitHub Actions workflows in this repository are **manually triggered only** via `workflow_dispatch`, restricted to `refs/heads/main`, and gated behind protected GitHub Environments:

| Workflow | Environment | Purpose |
| --- | --- | --- |
| `.github/workflows/ci.yml` | `nexus-ci` | Canary leak check, deterministic Node 24 root + `web/` `npm ci`, strict `npm audit`, `typecheck`, `lint`, `build`, `npm test` (critical-path testing policy), and **native** `ubuntu-24.04` (`amd64`) + `ubuntu-24.04-arm` (`arm64`) build, digest-pinned Trivy scan (`no ignore-unfixed`), `@node-rs/argon2`, sandboxed Chromium, `cli-worker`, and 5-service Compose isolation checks |
| `.github/workflows/release.yml` | `nexus-release` | Fail-closed preflight (explicit approval, exact `expected_nexus_sha`, all 3 exact-Hub-SHA CI jobs `success`, all 3 GHCR packages exist as `private`, paginated no-overwrite check for release + SHA + `sha-<arch>` tags), native dual-arch build/Trivy-scan/`verify-runtime.sh`/stage, zero-rebuild manifest promotion via `imagetools create` (preserving promoted child manifests), and paginated `cleanup-on-failure` job |

## Target Images (Private GHCR)

- `ghcr.io/masih-awam/masih-awam-nexus-api` (`linux/amd64`, `linux/arm64`)
- `ghcr.io/masih-awam/masih-awam-nexus-browser-worker` (`linux/amd64`, `linux/arm64`)
- `ghcr.io/masih-awam/masih-awam-nexus-cli-worker` (`linux/amd64`, `linux/arm64`)

All three images are published digest-pinned (`@sha256:...`) to **private GHCR**. `linux/arm/v7` is not a supported release target.

## Required Protected Environments & Secrets (Owner Setup)

**Never store `NEXUS_SUBMODULE_SSH_KEY` as a repository-level secret.** Configure protected GitHub Environments restricted to branch `main` under **Settings → Environments**:

1. **`nexus-ci`** (deployment branch policy: `main` only):
   - Secret `NEXUS_SUBMODULE_SSH_KEY`: read-only SSH deploy key for `Masih-Awam/Masih-Awam-Nexus`.
   - No registry token is needed for CI.
2. **`nexus-release`** (deployment branch policy: `main` only + required reviewer):
   - Secret `NEXUS_SUBMODULE_SSH_KEY`: read-only SSH deploy key for `Masih-Awam/Masih-Awam-Nexus`.
   - **GHCR bootstrap (one-time before first release)**: GHCR creates packages on first push (**private by default**, never via a UI "create package" button). Push a non-proprietary `FROM scratch` `:bootstrap-placeholder` image to each of the 3 package names under `ghcr.io/masih-awam/`, verify all 3 show **Private** visibility, and grant `Masih-Awam/Masih-Awam-Hub` **Write** access under Package Settings → Manage Actions access. Do **not** link the packages to this public repository.
   - **GHCR publishing auth**: `release.yml` uses built-in `GITHUB_TOKEN` (`permissions: { contents: read, actions: read, packages: read }` on `preflight`, and `packages: write` on `stage-and-scan`, `publish`, and `cleanup-on-failure`) by default. If your org package visibility API requires a separate org-scoped token, set optional Environment secret `GHCR_TOKEN` (least-privilege `read:packages` + `write:packages`).
