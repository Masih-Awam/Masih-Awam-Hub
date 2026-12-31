# Masih Awam Hub — Agent Instructions & Operational Invariants

## 0. Scope & Confidentiality

- This repository is **PUBLIC**. Never add or print proprietary Nexus source, private logs, dependency inventories, SBOMs, artifacts, secrets, internal paths, or sensitive implementation details here or in public issues/PRs/logs.
- Private application source lives only in `Masih-Awam/Masih-Awam-Nexus`. Verify its private visibility with authenticated GitHub metadata before inspecting private inputs (e.g., `gh repo view Masih-Awam/Masih-Awam-Nexus --json visibility`). Report inaccessible environment/settings as blockers, never assume passes.
- Work on a separate branch from trusted `main` for issue changes; do not push `main`. Do not cancel, rerun, or modify a currently running CI run. Manual-only `workflow_dispatch` configuration is never authorization to dispatch; only the human owner may authorize a specific dispatch/rerun, merge, publication, release, deployment, or issue closure after independent review. No merge/pin update/dispatch/publication/deployment/closure without explicit owner approval.
- Contributors stop after posting `CONTRIBUTOR — READY FOR REVIEW` or `CONTRIBUTOR — BLOCKED` with exact Hub/Nexus SHAs and sanitized evidence; resume only on explicit new owner or designated-reviewer direction. Never self-review or treat an internal/subagent check as independent reviewer approval.

## 1. Workflow Invariants (`.github/workflows/ci.yml`, `release.yml`)

- Both workflows are `workflow_dispatch` only, restricted to `refs/heads/main`, with explicit trusted-ref checks and protected environments (`nexus-ci` / `nexus-release`).
- Keep all third-party `uses:` pinned to full 40-character commit SHAs; keep `persist-credentials: false`; keep private checkout using only the read-only deploy key secret; keep `submodules: false` for Hub metadata checkout.
- Keep `package-manager-cache: false`, no `actions/cache`, no `type=gha`, no artifacts/tests reports/SARIF, no public build records or default attestations. Keep `DOCKER_BUILD_RECORD_UPLOAD=false`, `DOCKER_BUILD_SUMMARY=false`, `DOCKER_BUILD_NO_SUMMARY=true`, `BUILDX_NO_DEFAULT_ATTESTATIONS=1`, and `--provenance=false --sbom=false` on image builds.
- Never add a `push`, `pull_request`, tag, schedule, `workflow_run`, or release trigger.
- CI is read-only/independent and must not have a cross-run concurrency lock. Release mutates shared GHCR tags/releases and keeps `concurrency: nexus-release` with `cancel-in-progress: false`.
- All job preflight gates fail closed if runner debug logging is enabled (`RUNNER_DEBUG=1` / `ACTIONS_STEP_DEBUG=true`). Do not enable Actions debug logs for runs that checkout/process private Nexus inputs.
- Cleanup is mandatory on failure/cancellation: each job purges `/tmp/nexus-private-logs` with `if: always()` and helper-created private temp files/directories are removed in `finally`. Runner-local files are ephemeral; never upload them.
- Keep least privilege: CI `contents: read`; release preflight `contents/actions/packages: read`; bootstrap `packages: write`; stage `packages: write`; publish `contents: write` + `packages: write`; cleanup `packages: write`. Do not broaden permissions.
- Avoid `${{ needs.*.outputs.* }}` or `${{ steps.*.outputs.* }}` interpolation inside `run:` shell blocks. Pass workflow outputs through `env:` variables and validate formats in Python/shell before use.
- Required CI gates must remain explicit: pinned Rust toolchain, npm ci/lint/build/test/audit, Rust fmt/clippy/release build/tests/cargo audit, private architecture guard (`node scripts/check-architecture.mjs --self-test && node scripts/check-architecture.mjs`), native amd64/arm64 image build, Trivy policy scan, runtime/identity/DB/migration/backup smoke, and log purge. Do not weaken or remove gates for speed.
- Manual/reviewer gates (OWASP Top 10 review of changed private code, docs/config consistency, exact-SHA independent review) remain required human responsibilities; do not imply CI automates them.
- Architecture guard output must run through `scripts/run_sanitized.sh` with `NEXUS_STEP_PROFILE=architecture`; only exact fixed pass lines may be emitted. Never emit raw `FAIL:` source/path output.

## 2. Sanitizer & Helper Invariants

- All private command output must go through `scripts/run_sanitized.sh` (or `scripts/trivy_scan.py` for Trivy) and stay in mode `0700` dirs / `0600` files. Helpers must never print raw subprocess/API/registry output or exception messages containing raw output.
- Allowlisted profiles only: `generic`, `structured`, `rust-fmt`, `clippy`, `rust-build`, `rust-test`, `web-npm-ci`, `web-audit`, `web-lint`, `web-build`, `web-test`, `cargo-audit`, `cargo-install`, `docker-build`, `registry`, `runtime`, `architecture`.
- `structured` tokens are validated per key (status/check/reason/run_id/jobs/version/digest/resume/sha/arch/pinned_nexus_sha); never widen patterns to raw/free-form strings. `web-audit` and `cargo-audit` must fail closed on nonzero findings even if the command exit code is zero.
- Always run `./scripts/run-sanitized.sh --canary-test` after sanitizer changes; canary cases cover raw output, secrets, source snippets, diagnostics, test names, and architecture success/failure leaks. Add negative fixture tests for any new profile/field.
- `scripts/trivy_scan.py` must verify scanner exit 0, schema/target/type, report identity/timestamps, complete image metadata/rootfs/layer metadata, and local `docker image inspect` identity before policy evaluation. Absent/null/empty `Results` is valid only after independently verifying the expected minimal Nexus scratch rootfs contract via Docker export/create (expected `linux/<args.arch>`, only static `usr/local/bin/nexus` ELF matching arch with no PT_INTERP/DT_NEEDED and CA PEM, no unexpected files) and metadata matches expected arch. Non-scratch empty-inventory, wrong arch, unexpected/missing files, bad ELF/CA, wrong-type Results, truncated metadata, target/image mismatch, malformed report, nonzero exit, DB/scanner failure, and policy violations fail closed. Output must label `inventory=none coverage=lockfile_audits_required assessment=not_measured`; never equate no image inventory with zero vulnerabilities; lockfile audits remain mandatory. Raw reports stay private and are removed on every path; scanner errors are reduced to fixed categories only.
- `scripts/ghcr_bootstrap.py` treats direct named-package 404 only as a harmless bootstrap candidate; never list org packages as mandatory; never infer private visibility from login/push; only the fixed `FROM scratch` `bootstrap` placeholder may be pushed, never release/latest tags; preserve secret-safe fixed category/numeric HTTP diagnostics.
- `scripts/release_ci_evidence.py` requires: full non-shallow Hub history at exact HEAD, valid manual main workflow run identity and run attempt, exact three jobs bound to run ID/head SHA/branch/attempt, all required job steps present/completed/successful (including architecture guard), exact Nexus gitlink equality, and changed paths restricted to `RELEASE_ONLY_PATHS`. Any newer failed/in-progress reachable run must not be bypassed. Do not broaden the allowlist to include CI/shared sanitizer/build/scan/runtime/helper changes.
- `scripts/release_registry.py` is the only release state/promotion helper:
  - `plan` must classify absent/only-one/divergent/stale-staging/both-matching-valid states; resume requires both tags same digest, exact two-platform index (`linux/amd64` + `linux/arm64`), matching revision/version labels on both child images, AND explicit complete dispatch evidence (`resume_digest`, `resume_amd64_digest`, `resume_arm64_digest`) matching tags/index/children. Missing/incomplete/mismatched evidence fails closed; never auto-resume from registry labels/digests alone.
  - Resume stage jobs must not rely on supplied digests/labels alone: pull each exact per-arch digest image from private GHCR via `pull-resume`, validate local architecture/revision/version labels, and rerun Trivy scan + native runtime/identity/DB/migration/backup smoke before publish is allowed. Publish requires both resume verification jobs successful.
  - `stage` validates local image ID/architecture/labels, refuses overwrite of an existing staging tag, runs `docker tag <local-image> <repo:staging-tag>`, verifies the tagged ref's Docker image ID equals the verified local image ID, only then pushes, parses the pushed digest from push output (not tag re-resolution), and confirms registry digest/labels/architecture by digest. Tag or identity failure must prevent push; missing local tags classify as `local_image_not_found`.
  - `publish` consumes exact per-arch job-output digests (or evidence-bound resume digest/children), rechecks labels/arch and target tag absence before fresh promotion, creates the index only from digest references, verifies resulting index/child/platform/label invariants, emits safe `version_manifest_published` evidence fields (`digest`, `amd64_digest`, `arm64_digest`) before attempting `latest`, updates `latest` only by exact digest, and verifies latest digest. Final pass line also emits exact evidence fields.
  - Never overwrite `vX.Y.Z` or `sha-<nexus-sha>`; never use mutable staging tags as authority; no compare-and-swap exists in GHCR tags, so preserve prechecks/post-verification and document race limitations.
  - Registry absence classification must be strict and unambiguous: the entire cleaned output must be a single exact `<inspected-ref>: not found|manifest unknown|name unknown|repository not found` line (optional single `ERROR:` prefix) naming the exact inspected ref; generic `not found`, HTTP 404 text, extra lines, mixed auth/daemon errors, or wrong-ref errors fail closed.
- `scripts/release_cleanup.py` must skip entirely if any current immutable tag exists and must recursively protect every digest referenced by any retained package version (previous releases, nested indexes, OCI subjects, shared children, untagged manifests) before deleting any orphan staging tag. Handle cycles safely, bound recursion depth, and fail closed before any delete on API/inspection ambiguity; never delete untagged versions or indexes referenced by published manifests.

## 3. Release State & Recovery Invariants

- Neither tag exists + no staging tags: fresh staging/promotion.
- Only version or only SHA tag, divergent tags, or stale staging tag in fresh state: fail closed; owner cleanup required.
- Both tags matching with valid digest/labels/platforms: resume without rebuild; publish verifies/updates latest by digest and records release.
- Staging failure/cancellation: prior `latest` unchanged; cleanup removes only unprotected orphan staging tags.
- Version manifest create failure/partial tags: fail closed; cleanup never deletes shared/published manifests.
- Latest update failure: immutable tags remain; prior `latest` preserved; cleanup skips because immutable tags exist; rerun resumes to retry latest/release record.
- Release-record failure: immutable tags/latest remain; rerun resumes and creates record.
- Partial-release recovery must use explicit verified evidence from prior successful stage/manifest-publication logs (`digest`, `amd64_digest`, `arm64_digest`); missing/mismatched evidence fails closed. Never perform destructive live-registry experiments in tests; use mocked registry/API only.

## 4. Change & Verification Workflow

- Before editing, inspect both workflows, every invoked script/helper/test, and docs. Keep changes scoped; no unnecessary infrastructure or refactors.
- Add/adjust focused offline tests whenever changing release state, digest binding, cleanup, CI evidence, sanitizer, or workflow structure. Tests must use mocked registry/API/runner and include failure paths plus success paths.
- Required local verification before commit/push (manual; no dispatch):
  ```bash
  for f in scripts/test_*.py; do python3 "$f"; done
  ./scripts/run-sanitized.sh --canary-test
  actionlint .github/workflows/ci.yml .github/workflows/release.yml   # when available; or ACTIONLINT_BIN
  ```
- Workflow changes to `ci.yml`, sanitizer, Trivy helper, or shared runtime scripts invalidate reusable CI evidence; release requires a fresh owner-authorized CI run after review/merge. Release-only helper/docs changes may reuse verified equivalent-input CI evidence only under the exact allowlist rules. When adding a release-only test/helper file, update `RELEASE_ONLY_PATHS` and README allowlist explicitly with a regression test.
- Optional local-registry integration fixture (`RUN_LOCAL_REGISTRY_INTEGRATION=1 python3 scripts/test_release_registry_integration.py`) must remain skipped by default, harmless/synthetic-only, pinned local fixture image, and clean up containers/images/tags; never point it at an external registry or private Nexus data.
- Report before/after workflow structure, measured timings (from actual sanitized metadata; do not invent speedups), exact commit SHA, changed files, test commands/results, remaining risks, and owner-only checks (environment protections, branch protection, GHCR permissions/visibility, debug logging disabled, concurrent writer control). Keep public handoff sanitized.
- Do not add public SBOM/provenance/signing/attestations or external cache infrastructure; document deferred options and preserve lockfile audits. Trivy scratch scan is not equivalent to Rust `cargo audit`.
- Stop for independent review before merge/release. Never claim independent approval or closure.
