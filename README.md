# Masih Awam Hub

CI/CD and container release orchestration repository for Masih Awam.

## Security & Confidentiality Policy

- This repository is **public** and stores **no proprietary source code, prompts, internal schemas, credentials, SBOMs, or unredacted logs**.
- Application source lives in the private [`Masih-Awam/Masih-Awam-Nexus`](https://github.com/Masih-Awam/Masih-Awam-Nexus) repository, referenced here strictly as a SHA-pinned git submodule (`nexus/`).
- No GitHub Actions artifacts or SARIF files containing proprietary source paths or SBOM details are uploaded from this repository.

## Workflow Trigger Policy (`workflow_dispatch` Only)

All GitHub Actions workflows in this repository are **manually triggered only** via `workflow_dispatch`:

- No `push`, `pull_request`, tag, release, or `schedule` triggers are enabled.
- All third-party and first-party GitHub Actions are pinned to immutable 40-character commit SHAs.
- Run workflows only when explicitly needed for final verification before issue closure or production release.

| Workflow | Purpose | Required Secrets |
| --- | --- | --- |
| `.github/workflows/ci.yml` | Checkout pinned private `nexus` submodule, run root + `web/` quality gates (`audit`, `typecheck`, `lint`, `build`, `test:coverage` >90%), build multi-arch (`linux/amd64`, `linux/arm64`) images, and run Trivy scans | `NEXUS_SUBMODULE_SSH_KEY` (read-only deploy key for `Masih-Awam-Nexus`) |
| `.github/workflows/release.yml` | Manually confirmed multi-arch build & push of `api` and `browser-worker` images to **private GHCR** with digest output and Trivy scan | `NEXUS_SUBMODULE_SSH_KEY`, `GHCR_TOKEN` (private GHCR write token) |

## Target Images (Private GHCR)

- `ghcr.io/masih-awam/masih-awam-nexus-api` (`linux/amd64`, `linux/arm64`)
- `ghcr.io/masih-awam/masih-awam-nexus-browser-worker` (`linux/amd64`, `linux/arm64`)

Both images are published digest-pinned (`@sha256:...`) to **private GHCR**. `linux/arm/v7` is not a supported release target.

## Required Repository Secrets

Configure these under **Settings → Secrets and variables → Actions** before dispatching workflows:

1. `NEXUS_SUBMODULE_SSH_KEY`: read-only SSH deploy key authorized for `Masih-Awam/Masih-Awam-Nexus`.
2. `GHCR_TOKEN`: token with `write:packages` scope authorized for the private `ghcr.io/masih-awam` packages (required only for `release.yml`).
