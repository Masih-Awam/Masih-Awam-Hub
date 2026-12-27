# Masih Awam Hub

Public CI/CD and private container release orchestration for Masih Awam Nexus.

## Security & Confidentiality Policy

- This repository is **public** and stores **no proprietary source code, prompts, internal schemas, credentials, SBOMs, artifacts, or unredacted logs**.
- Application source lives in the private [`Masih-Awam/Masih-Awam-Nexus`](https://github.com/Masih-Awam/Masih-Awam-Nexus) repository, referenced here only as a SHA-pinned git submodule (`nexus/`) with a read-only deploy key.
- **Zero public caches, build records, summaries, artifacts, provenance, or raw logs**:
  - Docker `type=gha` caching and `setup-node` caching (`package-manager-cache: false`) are disabled.
  - `DOCKER_BUILD_RECORD_UPLOAD=false`, `DOCKER_BUILD_SUMMARY=false`, `DOCKER_BUILD_NO_SUMMARY=true`, and `BUILDX_NO_DEFAULT_ATTESTATIONS=1` are set globally.
  - Release promotion uses sanitized Docker CLI (`imagetools create`) instead of `docker/build-push-action`.
  - No GitHub Actions artifacts or SARIF reports are uploaded.
  - `scripts/run-sanitized.sh` captures raw output in ephemeral runner-local `0600` files (`/tmp/nexus-private-logs/`, purged in `if: always()`) and emits live lifecycle progress plus only explicitly allowlisted safe fields (tool/diagnostic identifiers, aggregate test/audit counts, Docker phases, and sanitized failure categories; source, paths, snippets, test names, and raw logs remain private and are never emitted).
  - `scripts/trivy_scan.py` writes Trivy JSON directly to an isolated runner-local `0700` directory/report (`0600`), keeps scanner stderr/stdout separate, validates schema/target/severities/results (failing closed on missing/empty/malformed data), emits only aggregate policy counts and failure reasons, and removes the raw report on every exit path. Publicly uploaded artifacts/caches/raw reports remain zero.
- Private Nexus logs, images, and source must never be copied into this public repository or public package registries.

## Authorization & Role Separation Policy

- **Contributor vs reviewer:** Every implementation agent, including an agent acting on behalf of the owner or using the owner's authenticated GitHub account, is a **CONTRIBUTOR** unless the human owner explicitly designates it as an independent reviewer for a separate contribution. A contributor cannot self-review, appoint itself or a subagent as reviewer, change roles, or treat an internal review as independent approval. Owner-branch privileges are not owner decision-making authority.
- **Reserved actions:** Only the owner-designated independent reviewer may issue `REVIEWER — APPROVED` / `CHANGES REQUESTED` / `BLOCKED` in the private Nexus issue. Only the human owner may authorize a specific CI dispatch or rerun, merge, package publication, release, deployment, or issue closure following the required independent review. Approval of code is not permission to execute any reserved action. Manual-only `workflow_dispatch` configuration is not authorization to trigger a workflow.
- **No inferred authorization:** Never infer permission from repository access, broad task-completion instructions, a self-authored comment, a self-generated review, green checks, prior approval, or shared GitHub account identity. A material change invalidates prior exact-SHA review approval.
- **Contributor hard stop:** After posting `CONTRIBUTOR — READY FOR REVIEW` or `CONTRIBUTOR — BLOCKED` with exact Nexus/Hub SHAs and actual evidence, the contributor stops implementation and all repository/workflow mutations for that task. Resume only on explicit new owner or designated-reviewer direction. No dispatch, rerun, merge, publication, deployment, or closure without specific owner authorization.
- **No bypass:** Do not bypass a hold through workflow edits, settings changes, credential access, new branches, subagents, or indirect commands. Preserve logs and evidence. If authorization is unclear, stop and report a blocker.
- **Technical controls vs documentation:** Owner-controlled environment approval and separate credentials/identities should be evaluated as technical controls and not claimed configured unless verified. Shared account access and this document cannot provide a hard security boundary.

## Workflow Trigger Policy (`workflow_dispatch` Only)

Both workflows are **manually triggered only**, restricted to trusted `refs/heads/main`, and designed to require owner-configured protected GitHub Environments. Manual-only configuration is never permission to dispatch: each dispatch requires specific explicit owner authorization after independent review.

| Workflow | Environment | Purpose |
| --- | --- | --- |
| `.github/workflows/ci.yml` | `nexus-ci` | Pinned Rust 1.100.1 (from Nexus `rust-toolchain.toml`) fmt/clippy (`-D warnings`)/locked release build/tests + `cargo audit`, deterministic `web/` npm ci/lint/build/test/audit, and native `linux/amd64` + `linux/arm64` single-image build, Trivy scan (CRITICAL / fixable HIGH fail policy), non-root/minimal runtime check, fresh-PostgreSQL identity smoke, legacy migration smoke, and pre-migration backup/restore verification |
| `.github/workflows/release.yml` | `nexus-release` | Fail-closed preflight (explicit `confirm_release`, exact Hub SHA full 3-job CI pass, Nexus commit merged to Nexus main, private GHCR package verification, Hub tag/release collision checks, recoverable partial-release detection), automatic next Nexus patch derivation from completed Hub release records (`nexus-vX.Y.Z`), native build/scan/runtime verification, immutable `vX.Y.Z` + `sha-<nexus-sha>` manifest promotion without rebuild, `latest` update only after version publication, public Hub release/tag with non-sensitive version/digest/status, and per-arch staging tag cleanup on failure |

No `push`, `pull_request`, tag, schedule, release, or workflow-run triggers exist.

## Target Image (Private GHCR)

- `ghcr.io/masih-awam/masih-awam-nexus` (`linux/amd64`, `linux/arm64`)
- Published digest-pinned (`@sha256:...`) to **private GHCR**. `linux/arm/v7` is not supported.
- Release tags: immutable `v0.1.0`, `v0.1.1`, ... (first production release `v0.1.0`; subsequent releases increment Nexus patch automatically); mutable `latest` points to the same verified multi-arch manifest digest after successful version publication.

## Required Protected Environments & Secrets (Owner Setup)

Configure protected GitHub Environments limited to branch `main` under **Settings → Environments**. Verify the actual protection/reviewer configuration before relying on it; do not assume it is configured from this document alone:

1. **`nexus-ci`** (deployment branch policy: `main` only):
   - Secret `NEXUS_SUBMODULE_SSH_KEY`: read-only SSH deploy key for `Masih-Awam/Masih-Awam-Nexus`.
2. **`nexus-release`** (deployment branch policy: `main` only + required reviewer):
   - Secret `NEXUS_SUBMODULE_SSH_KEY`: read-only SSH deploy key for `Masih-Awam/Masih-Awam-Nexus`.
   - **GHCR bootstrap prerequisite (one-time external prerequisite)**: the private package `ghcr.io/masih-awam/masih-awam-nexus` must already exist with **Private** visibility and `Masih-Awam/Masih-Awam-Hub` must have package write access. Bootstrap safely by pushing a non-proprietary `FROM scratch` placeholder to the private package name and verifying visibility before the first release; do not link the package to this public repository.
   - **GHCR publishing auth**: uses built-in `GITHUB_TOKEN` (`packages: read/write` scoped per job) by default. If org package visibility/version APIs require an org-scoped token, set optional Environment secret `GHCR_TOKEN` (least privilege).
   - Release must be run with explicit owner approval via `confirm_release=true`. No release before independent review and owner authorization.

## Version Derivation & Recovery

- Completed Nexus release records are public Hub releases tagged `nexus-vMAJOR.MINOR.PATCH` with non-sensitive version/digest/status metadata. Drafts, prereleases, and unrelated Hub project tags/releases are ignored; malformed `nexus-v...` tags fail closed.
- `scripts/release_version.py` derives the next patch numerically (`0.1.9` -> `0.1.10`, not lexicographic) and rejects tag collisions. Local checks: `python3 scripts/test_release_version.py`.
- **Partial-failure recovery**: if version promotion succeeded but `latest`/release recording failed, the immutable `vX.Y.Z` and `sha-<nexus-sha>` tags both exist with the same manifest digest and no completed Hub release record. Re-running the manual release resumes from that verified digest (`resume=true`), updates `latest` to the same digest, and records the release without rebuilding or overwriting immutable tags. Inconsistent tag states (only one tag, mismatched digests, or a pre-existing tag without release) fail closed and require documented owner cleanup before retry.
