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
| `.github/workflows/release.yml` | `nexus-release` | Fail-closed preflight (explicit `confirm_release`, full 3-job CI evidence on exact Hub SHA or a verified release-only-diff ancestor per the rule below, Nexus commit merged to Nexus main, direct named-package private GHCR inspection/tag checks, Hub tag/release collision checks, recoverable partial-release detection), automatic harmless `FROM scratch` `bootstrap`-tag placeholder creation only for a direct named-package-404 bootstrap candidate followed by direct private-visibility/access verification, automatic next Nexus patch derivation from completed Hub release records (`nexus-vX.Y.Z`), native build/scan/runtime verification, immutable `vX.Y.Z` + `sha-<nexus-sha>` manifest promotion without rebuild, `latest` update only after version publication, public Hub release/tag with non-sensitive version/digest/status, and per-arch staging tag cleanup on failure |

No `push`, `pull_request`, tag, schedule, release, or workflow-run triggers exist.

## CI Evidence Reuse Rule (Release-Only Hub Changes)

Release preflight accepts a completed successful manual `Nexus CI Verification` run on the current Hub SHA or on a reachable ancestor of the current trusted Hub `main` SHA only when all of the following hold:

- The run identity is valid (`Nexus CI Verification`, `.github/workflows/ci.yml`, `workflow_dispatch`, `main`, this repository), all three expected jobs (`Static Gates & Tests (Rust + Web)`, `Native Build, Scan & Runtime (amd64)`, `Native Build, Scan & Runtime (arm64)`) are complete and successful, and newer failed/in-progress runs on a reachable candidate are not bypassed by older evidence.
- The `nexus` gitlink is identical between the CI run commit, the current Hub candidate, and the current pinned Nexus SHA.
- The complete Git tree diff between the CI run SHA and the current Hub SHA is limited to these exact release-only paths (no broad directory globs): `.github/workflows/release.yml`, `scripts/ghcr_bootstrap.py`, `scripts/test_ghcr_bootstrap.py`, `scripts/release_version.py`, `scripts/test_release_version.py`, `README.md`, `scripts/release_ci_evidence.py`, `scripts/test_release_ci_evidence.py`.

Preflight uses full Git history and fails closed on unknown paths, missing/shallow history, gitlink mismatch, non-ancestor runs, invalid run/workflow identity, incomplete/failed jobs, or API errors. Any Nexus source, CI workflow, shared sanitizer/build/scan/runtime script, or toolchain change still requires fresh owner-authorized full CI. Reuse of existing CI evidence is not permission to skip or override failed or missing CI, and changed release code still requires designated independent review before owner-authorized dispatch or release.

## Target Image (Private GHCR)

- `ghcr.io/masih-awam/masih-awam-nexus` (`linux/amd64`, `linux/arm64`)
- Published digest-pinned (`@sha256:...`) to **private GHCR**. `linux/arm/v7` is not supported.
- Release tags: immutable `v0.1.0`, `v0.1.1`, ... (first production release `v0.1.0`; subsequent releases increment Nexus patch automatically); mutable `latest` points to the same verified multi-arch manifest digest after successful version publication. The first-release bootstrap placeholder uses only the non-release `bootstrap` tag; it is never used for production or `latest` and does not change version derivation or latest-promotion behavior.

## Required Protected Environments & Secrets (Owner Setup)

Configure protected GitHub Environments limited to branch `main` under **Settings → Environments**. Verify the actual protection/reviewer configuration before relying on it; do not assume it is configured from this document alone:

1. **`nexus-ci`** (deployment branch policy: `main` only):
   - Secret `NEXUS_SUBMODULE_SSH_KEY`: read-only SSH deploy key for `Masih-Awam/Masih-Awam-Nexus`.
2. **`nexus-release`** (deployment branch policy: `main` only + required reviewer):
   - Secret `NEXUS_SUBMODULE_SSH_KEY`: read-only SSH deploy key for `Masih-Awam/Masih-Awam-Nexus`.
   - **Automatic private GHCR bootstrap**: preflight inspects the direct named package `ghcr.io/masih-awam/masih-awam-nexus` via authenticated API; a visible private package bypasses bootstrap and a public package blocks it. A direct named-package `404` is ambiguous (missing or hidden), so it is treated only as a harmless bootstrap candidate — never as proof of absence, private visibility, or authorization; no organization-wide package listing is required. On that candidate, a dedicated cloud-runner bootstrap job with job-scoped `packages: write` authenticates with the existing `GITHUB_TOKEN` (no new PAT, owner-local build, or manual package creation). It rechecks the named package immediately before push, checks the registry tag before pushing so an existing `bootstrap` tag is never overwritten, and pushes only a harmless non-proprietary `FROM scratch` placeholder tagged `bootstrap` — no Nexus source/binary, no labels linking the public repository, no secrets/private content, and never `vX.Y.Z` or `latest`; existing known bootstrap/release tags are not overwritten. Registry authorization is authoritative for write access. After placeholder push, the direct named-package API must confirm **Private** visibility plus accessible versions/tag metadata, with no conflicting tags, before any actual Nexus image is built/pushed; if metadata is inaccessible or the package is not private, the workflow stops. Private visibility is never inferred from successful Docker login or push.
   - **GHCR auth and genuine owner-only blockers**: inspection uses job-scoped `packages: read`; `packages: write` is granted only to bootstrap, stage-and-scan, and publish jobs. Existing optional `GHCR_TOKEN` override remains supported, but no new credentials are created automatically. Explicit direct-lookup `401`/`403`/network/malformed/other errors fail closed with a safe numeric HTTP status diagnostic (`..._http_<code>`), without raw response bodies, credentials, or URLs. Placeholder push/tag-inspect failures are reduced to fixed secret-safe categories such as `bootstrap_push_failed_permission_denied[_http_403]`, `_unsupported_media_type`, `_invalid_repository`, `_quota_exceeded`, `_rate_limited`, `_transport_error`, `_registry_server_error`, `_registry_http_error`, `_upload_rejected`, `_not_found`, or `_unknown` (and `_inspect_<category>` when only tag-inspect output provides the diagnostic); raw Docker/OCI output, auth headers, signed URLs, tokens, environment, and source are never emitted. A generic/unknown failure is not inferred to be permission denied. If registry push is denied or post-push direct visibility/metadata verification fails, the workflow fails closed without changing visibility or publishing proprietary content and reports the actual sanitized failure; only then is an owner-only setting needed (for example allowing this repository's `GITHUB_TOKEN` package write/private package creation or granting package access/private visibility, without relying on org-wide listing). Verify actual `nexus-release` environment protection/reviewer settings before relying on them.
   - Release must be run with explicit owner approval via `confirm_release=true`. No release before independent review and owner authorization.

## Version Derivation & Recovery

- Completed Nexus release records are public Hub releases tagged `nexus-vMAJOR.MINOR.PATCH` with non-sensitive version/digest/status metadata. Drafts, prereleases, and unrelated Hub project tags/releases are ignored; malformed `nexus-v...` tags fail closed.
- `scripts/release_version.py` derives the next patch numerically (`0.1.9` -> `0.1.10`, not lexicographic) and rejects tag collisions. Local checks: `python3 scripts/test_release_version.py`.
- **Partial-failure recovery**: if version promotion succeeded but `latest`/release recording failed, the immutable `vX.Y.Z` and `sha-<nexus-sha>` tags both exist with the same manifest digest and no completed Hub release record. Re-running the manual release resumes from that verified digest (`resume=true`), updates `latest` to the same digest, and records the release without rebuilding or overwriting immutable tags. Inconsistent tag states (only one tag, mismatched digests, or a pre-existing tag without release) fail closed and require documented owner cleanup before retry.
