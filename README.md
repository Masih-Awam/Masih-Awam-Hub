# Masih Awam Hub

Public CI/CD and private container release orchestration for Masih Awam Nexus.

## Security & Confidentiality Policy

- This repository is **public** and stores **no proprietary source code, prompts, internal schemas, credentials, SBOMs, artifacts, or unredacted logs**.
- Application source lives in the private [`Masih-Awam/Masih-Awam-Nexus`](https://github.com/Masih-Awam/Masih-Awam-Nexus) repository, referenced here only as a SHA-pinned git submodule (`nexus/`) with a read-only deploy key.
- **Zero public caches, build records, summaries, artifacts, provenance, or raw logs**:
  - Docker `type=gha` caching and `setup-node` caching (`package-manager-cache: false`) are disabled.
  - `DOCKER_BUILD_RECORD_UPLOAD=false`, `DOCKER_BUILD_SUMMARY=false`, `DOCKER_BUILD_NO_SUMMARY=true`, and `BUILDX_NO_DEFAULT_ATTESTATIONS=1` are set globally.
  - No GitHub Actions artifacts, cache exports, SARIF reports, public build records, or public attestations are uploaded.
  - `scripts/run-sanitized.sh` / `scripts/run_sanitized.py` capture raw output in ephemeral runner-local `0600` files (`/tmp/nexus-private-logs/`, mode `0700`, purged in `if: always()` steps) and emit only live lifecycle progress plus explicitly allowlisted safe fields. Profiles validate exact fixed output shapes; unrecognized or malformed output remains private.
  - `scripts/trivy_scan.py` writes Trivy JSON directly to an isolated runner-local `0700` directory/report (`0600`), keeps scanner output separate, validates schema/target/severity/results, emits only aggregate counts/fixed failure categories, and removes the report on every exit path.
  - `scripts/ghcr_bootstrap.py`, `scripts/release_registry.py`, and `scripts/release_cleanup.py` capture raw Docker/registry/API output and emit only fixed safe status tokens, numeric HTTP status diagnostics, validated digests, and allowlisted values.
- Private Nexus logs, images, and source must never be copied into this public repository or public package registries.

## Authorization & Role Separation Policy

- **Contributor vs reviewer:** Every implementation agent, including an agent acting on behalf of the owner or using the owner's authenticated GitHub account, is a **CONTRIBUTOR** unless the human owner explicitly designates it as an independent reviewer for a separate contribution. A contributor cannot self-review, appoint itself or a subagent as reviewer, change roles, or treat an internal review as independent approval.
- **Reserved actions:** Only the owner-designated independent reviewer may issue `REVIEWER — APPROVED` / `CHANGES REQUESTED` / `BLOCKED` in the private Nexus issue. Only the human owner may authorize a specific CI dispatch or rerun, merge, package publication, release, deployment, or issue closure following the required independent review. Manual-only `workflow_dispatch` configuration is not authorization to trigger a workflow.
- **No inferred authorization:** Never infer permission from repository access, broad task-completion instructions, a self-authored comment, a self-generated review, green checks, prior approval, or shared GitHub account identity. A material change invalidates prior exact-SHA review approval.
- **Contributor hard stop:** After posting `CONTRIBUTOR — READY FOR REVIEW` or `CONTRIBUTOR — BLOCKED` with exact Nexus/Hub SHAs and actual evidence, the contributor stops implementation and all repository/workflow mutations for that task. Resume only on explicit new owner or designated-reviewer direction. No dispatch, rerun, merge, publication, deployment, or closure without specific owner authorization.
- **No bypass:** Do not bypass a hold through workflow edits, settings changes, credential access, new branches, subagents, or indirect commands. Preserve logs and evidence. If authorization is unclear, stop and report a blocker.
- **Technical controls vs documentation:** Owner-controlled environment approval and separate credentials/identities should be evaluated as technical controls and not claimed configured unless verified. Shared account access and this document cannot provide a hard security boundary.

## Workflow Trigger Policy (`workflow_dispatch` Only)

Both workflows are **manually triggered only**, restricted to trusted `refs/heads/main`, and require owner-configured protected GitHub Environments. Manual-only configuration is never permission to dispatch: each dispatch requires specific explicit owner authorization after independent review.

```mermaid
flowchart LR
  subgraph CI["ci.yml (nexus-ci)"]
    Q["quality-gates: lint, tests, audit, architecture guard"] --> A["runtime matrix: amd64 + arm64 native build, Trivy, runtime/DB/migration smoke"]
  end
  subgraph REL["release.yml (nexus-release)"]
    P["preflight: approval, ancestry, CI evidence, release state plan"] --> B["bootstrap if named package is a 404 candidate"]
    P --> S1["stage-amd64: build, scan, runtime verify, digest output"]
    P --> S2["stage-arm64: build, scan, runtime verify, digest output"]
    B --> S1
    B --> S2
    S1 --> PUB["publish: digest-bound index, latest by digest, Hub release record"]
    S2 --> PUB
    S1 -. failure/cancel .-> C["cleanup-on-failure: safe orphan staging cleanup"]
    S2 -. failure/cancel .-> C
  end
```

| Workflow | Environment | Purpose |
| --- | --- | --- |
| `.github/workflows/ci.yml` | `nexus-ci` | Pinned Rust 1.100.1 fmt/clippy (`-D warnings`)/locked release build/tests + `cargo audit`, deterministic `web/` npm ci/lint/build/test/audit, explicit private architecture guard (`node scripts/check-architecture.mjs --self-test && node scripts/check-architecture.mjs`), and native `linux/amd64` + `linux/arm64` single-image build, Trivy scan (CRITICAL / fixable HIGH fail policy), non-root/minimal runtime check, fresh-PostgreSQL identity smoke, legacy migration smoke, and pre-migration backup/restore verification |
| `.github/workflows/release.yml` | `nexus-release` | Fail-closed preflight (explicit `confirm_release`, full 3-job CI evidence including required steps on exact Hub SHA or verified release-only-diff ancestor, Nexus commit merged to Nexus main, release-state plan, private GHCR inspection/tag checks), harmless `FROM scratch` `bootstrap` placeholder only for a direct named-package-404 candidate, digest-bound native stage jobs whose job outputs are the only promotion authority, immutable `vX.Y.Z` + `sha-<nexus-sha>` index creation from exact per-arch digests, `latest` update by exact digest, public Hub release/tag with non-sensitive metadata, and safe cleanup of unprotected orphan staging tags |

No `push`, `pull_request`, tag, schedule, release, or workflow-run triggers exist.

### Concurrency and cancellation

- `ci.yml` has **no concurrency lock**: CI verification is read-only on isolated GitHub-hosted runners and independent runs do not share mutable state, so unrelated verification is not unnecessarily serialized.
- `release.yml` keeps `concurrency: nexus-release` with `cancel-in-progress: false` because release jobs mutate private GHCR tags and public release records.
- Both workflows reject runs when runner debug logging is enabled (`RUNNER_DEBUG=1` / `ACTIONS_STEP_DEBUG=true`) and contain no artifacts/caches to leak on cancellation. Cleanup steps use `if: always()` and runner-local `/tmp/nexus-private-logs` is ephemeral and purged.
- Checkout/setup actions use full 40-character SHA pins, `persist-credentials: false`, `submodules: false` for Hub metadata, and a read-only deploy key secret for the private submodule.

## CI Evidence Reuse Rule (Release-Only Hub Changes)

Release preflight accepts a completed successful manual `Nexus CI Verification` run on the current Hub SHA or on a reachable ancestor of the current trusted Hub `main` SHA only when all of the following hold:

- The run identity is valid (`Nexus CI Verification`, `.github/workflows/ci.yml`, `workflow_dispatch`, `main`, this repository), the run attempt is valid, all three expected jobs (`Static Gates & Tests (Rust + Web)`, `Native Build, Scan & Runtime (amd64)`, `Native Build, Scan & Runtime (arm64)`) are complete/successful and bound to the same run ID, head SHA, head branch, and run attempt, and newer failed/in-progress runs on a reachable candidate are not bypassed by older evidence.
- Every job's required gate steps are present, completed, and successful, including `Run log-leak canary check`, `Architecture guard`, web/Rust lint-build-test-audit steps, native build, Trivy scan, runtime verification, and private log purge.
- The `nexus` gitlink is identical between the CI run commit, the current Hub candidate, and the current pinned Nexus SHA.
- The complete Git tree diff between the CI run SHA and the current Hub SHA is limited to these exact release-only paths (no broad directory globs): `.github/workflows/release.yml`, `AGENTS.md`, `scripts/ghcr_bootstrap.py`, `scripts/test_ghcr_bootstrap.py`, `scripts/release_version.py`, `scripts/test_release_version.py`, `scripts/release_registry.py`, `scripts/test_release_registry.py`, `scripts/test_release_registry_integration.py`, `scripts/release_cleanup.py`, `scripts/test_release_cleanup.py`, `README.md`, `scripts/release_ci_evidence.py`, `scripts/test_release_ci_evidence.py`.

Preflight uses full Git history and fails closed on unknown paths, missing/shallow history, gitlink mismatch, non-ancestor runs, invalid run/workflow identity, incomplete/failed jobs or steps, missing required steps, or API errors. Any Nexus source, CI workflow, shared sanitizer/build/scan/runtime script, or toolchain change still requires fresh owner-authorized full CI. Reuse of existing CI evidence is not permission to skip or override failed or missing CI, and changed release code still requires designated independent review before owner-authorized dispatch or release.

## Private Registry Release State Machine

Release preflight inspects both immutable target tags (`vX.Y.Z`, `sha-<nexus-sha>`) and per-arch staging tags before staging:

| Observed state | Action |
| --- | --- |
| Neither `vX.Y.Z` nor `sha-<nexus-sha>` exists, no staging tags | Fresh release; native stage jobs run and output exact verified digests |
| Only `vX.Y.Z` or only `sha-<nexus-sha>` exists | Fail closed (`inconsistent_partial_release_tags`); owner cleanup required |
| Both exist with divergent digests | Fail closed (`inconsistent_partial_release_tags`) |
| Both exist with same digest, valid labels and exact `linux/amd64` + `linux/arm64` children, dispatch supplies exact previously verified `resume_digest` + `resume_amd64_digest` + `resume_arm64_digest` evidence matching tags/index/labels/platforms, AND both native resume jobs re-pull and re-verify the exact digest images (label/arch check + Trivy scan + runtime/DB/migration/backup smoke) | Resume path (`resume=true`) bound to verified evidence and fresh native re-verification of exact digest images; no rebuild/staging push; publish re-verifies tags/index/children/labels and updates `latest` by digest |
| Both target tags match but verified resume evidence inputs are missing, incomplete, or mismatched, or exact digest re-verification fails | Fail closed (`resume_evidence_required` / `resume_evidence_incomplete` / `resume_evidence_digest_mismatch` / index mismatch / resume verification job failure); no automatic resume from registry labels/digests alone |
| Both target tags absent but an old per-arch staging tag exists | Fail closed (`stale_staging_tags_present`); owner cleanup required |
| Staging job fails/cancels before promotion | Version/tag/latest unchanged; safe cleanup removes only unreferenced current per-arch staging tags |
| Version manifest creation fails or leaves partial/divergent target tags | Fail closed; cleanup never deletes manifests referenced by any published index or partial immutable tag |
| Version manifest succeeds, `latest` update fails | Immutable version/SHA tags remain matching; prior `latest` preserved; cleanup skips immutable state; rerun resumes by verified digest and retries `latest` update |
| `latest` succeeds, Hub release record fails | Immutable tags and `latest` remain; rerun resumes by verified digest, re-verifies `latest`, and creates the release record |

Digest binding invariants:

- Stage jobs are separate per-arch jobs; each validates the local image ID/labels/architecture, verifies the staging tag is absent, applies `docker tag <local> <staging-ref>`, verifies the tagged ref's Docker image ID equals the validated local image ID, and only then pushes. Missing local-image tags classify as `local_image_not_found` rather than unknown. Each emits its exact pushed digest as a job output after validating registry digest/labels/architecture.
- Publish consumes only those job outputs (or preflight's evidence-bound resume digest/children) and verifies each image by `repo@sha256:...`; it never re-resolves mutable staging tags as promotion authority.
- Resume never infers authority solely from matching registry tags, labels, or self-consistent registry digests. For partial-release recovery, the owner supplies the exact multi-arch index digest and both per-arch digests from previously verified stage/manifest-publication evidence (sanitized `version_manifest_published` / `version_and_latest_published` fields: `digest`, `amd64_digest`, `arm64_digest`). Preflight validates all three evidence digests, tags, index children, labels, and platforms; missing/incomplete/mismatched evidence fails closed. Resume stage jobs then explicitly re-pull each exact digest image from private GHCR, validate local labels/architecture, and rerun Trivy policy scanning plus native runtime/identity/migration/backup smoke before publish is allowed. Publish re-verifies the same evidence before updating `latest`; labels alone are never treated as sufficient verification.
- Fresh promotion creates the multi-arch index from exact `repo@<amd64-digest>` and `repo@<arm64-digest>` sources after rechecking target tags are absent; it verifies index digest, exact child digests, exact two-platform set (`linux/amd64`, `linux/arm64`), and `org.opencontainers.image.revision`/`version` labels. `latest` is updated from `repo@<index-digest>`, never from a mutable version tag.
- Workflow outputs are passed through environment variables and validated by helpers; shell interpolation of `needs.*.outputs` into `run:` scripts is avoided.
- **Registry limitation:** OCI Distribution/GHCR tag creation is not compare-and-swap. Pre-write absence checks plus post-write verification detect many races, but a concurrent external writer can still overwrite tags between operations. The release concurrency group serializes Hub-triggered releases; owner must prevent external concurrent writers. Not-found classification is strict and unambiguous: the entire cleaned output must be a single exact registry absence line naming the exact inspected reference; generic `not found`, HTTP 404 text, extra lines, mixed auth/daemon errors, or mismatched-reference errors fail closed. Cleanup is conservative: it skips when current immutable tags exist, recursively inspects every retained manifest/index/referrer and protects every recursively referenced digest (including previous releases, nested indexes, subjects, and shared children), and fails closed if API/inspection is ambiguous or recursion is unbounded. Cleanup never performs destructive live-registry experiments in tests.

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
   - **Automatic private GHCR bootstrap**: preflight inspects the direct named package `ghcr.io/masih-awam/masih-awam-nexus` via authenticated API; a visible private package bypasses bootstrap and a public package blocks it. A direct named-package `404` is ambiguous (missing or hidden), so it is treated only as a harmless bootstrap candidate — never as proof of absence, private visibility, or authorization; no organization-wide package listing is required. On that candidate, a dedicated cloud-runner bootstrap job with job-scoped `packages: write` authenticates with the existing `GITHUB_TOKEN` (no new PAT, owner-local build, or manual package creation). It rechecks the named package immediately before push, checks the registry tag before pushing so an existing `bootstrap` tag is never overwritten, and pushes only a harmless non-proprietary `FROM scratch` placeholder tagged `bootstrap` — no Nexus source/binary, no labels linking the public repository, no secrets/private content, and never `vX.Y.Z` or `latest`; existing known bootstrap/release tags are not overwritten. Post-push direct named-package API must confirm **Private** visibility plus accessible versions/tag metadata, with no conflicting tags (only `bootstrap`), before any actual Nexus image is built/pushed; if metadata is inaccessible or the package is not private, the workflow stops.
   - **Auth and genuine owner-only blockers**: inspection uses job-scoped `packages: read`; `packages: write` is granted only to bootstrap, stage, publish, and cleanup jobs. Existing optional `GHCR_TOKEN` override remains supported. Direct lookup `401`/`403`/network/malformed errors fail closed with safe fixed/numeric diagnostics; raw response bodies, credentials, URLs, and Docker/OCI output are never emitted. If registry push is denied or post-push visibility/metadata verification fails, the workflow fails closed without changing visibility or publishing proprietary content.
   - Release must be run with explicit owner approval via `confirm_release=true`. No release before independent review and owner authorization.

### Owner-only checks to verify outside the repository

- Protected environments `nexus-ci` and `nexus-release` exist with deployment branch policy `main`; `nexus-release` has a required reviewer; secret `NEXUS_SUBMODULE_SSH_KEY` is a read-only deploy key for Nexus only.
- Repository Actions permissions/default token minimal; no debug logging (`ACTIONS_STEP_DEBUG`/`ACTIONS_RUNNER_DEBUG`) enabled; no public fork writes; branch protection on `main`.
- GHCR package is private, accessible to this repository's `GITHUB_TOKEN`/optional `GHCR_TOKEN` with intended write permissions, and no concurrent external writer modifies Nexus tags during a release.
- Verify current running workflow state/owner-approved dispatch sequencing separately; workflow configuration changes require a fresh owner-authorized CI run before release evidence reuse.

## Version Derivation & Recovery

- Completed Nexus release records are public Hub releases tagged `nexus-vMAJOR.MINOR.PATCH` with non-sensitive version/digest/status metadata. Drafts, prereleases, and unrelated Hub project tags/releases are ignored; malformed `nexus-v...` tags fail closed.
- `scripts/release_version.py` derives the next patch numerically (`0.1.9` -> `0.1.10`, not lexicographic) and rejects tag collisions. Local checks: `python3 scripts/test_release_version.py`.
- **Recovery after promotion:** if immutable version/SHA tags were created and then `latest` or Hub release recording failed, capture the exact `digest`, `amd64_digest`, and `arm64_digest` from the failed run's sanitized public log fields (`version_manifest_published` or `version_and_latest_published`), and rerun the same manual release with `confirm_release=true`, `resume_digest`, `resume_amd64_digest`, and `resume_arm64_digest` set to that evidence. Preflight validates both immutable tags match the evidence index digest and exact child digests/labels/platforms, sets `resume=true` only on complete matching evidence; native `stage-amd64`/`stage-arm64` resume paths re-pull each exact digest, validate labels/architecture, and rerun Trivy scan + runtime/migration/backup smoke; publish then re-verifies tags/index/evidence, updates `latest` by digest, and records the release. Missing/mismatched evidence, only one tag, divergent tags, label/platform mismatch, or resume re-verification failure fail closed and require documented owner cleanup/retry before promotion. Single-tag partial states remain fail-closed and are documented; they are never auto-cleaned during publish.

## Public Log Hygiene, Caching & Supply-Chain Notes

- Sanitized profiles allowlist exact safe summaries: architecture guard (fixed pass markers/counts only), clippy/rustc codes/levels, aggregate test/audit counts, Docker build phases, structured `key=value` status tokens with per-key value validation, and Trivy aggregate counts/fixed categories. Audit counts fail closed even if a tool exits zero with nonzero findings.
- Local ephemeral Docker/BuildKit layer cache is allowed on an isolated GitHub-hosted runner; workflows do not export or import persistent cache, do not use `type=gha`, and do not publish build records/SBOM/provenance. Private Dockerfile multi-stage layer reuse is local-runner-only and never a public cache.
- **SBOM/provenance/signing:** no private attestation storage/signing key/access-control scheme is currently configured or verified, and public attestations are prohibited for private inputs. `--provenance=false --sbom=false` is retained; private SBOM/provenance/signing options remain deferred pending an owner-approved private destination and access-control design.
- **Dependency coverage:** a `FROM scratch` image contains only the static binary and CA bundle, so Trivy alone cannot enumerate static Rust/web dependencies. Locked `cargo audit` and `npm audit` gates remain mandatory and report aggregate counts only; Trivy covers image artifacts/base content and policy. Trivy findings are not equivalent to `cargo audit` for Rust crates.
- **Scratch scan semantics:** pinned Trivy `0.77.0` legitimately omits `Results` when a scratch image has no detectable package/database inventory (verified on a harmless synthetic scratch fixture and privately on the exact candidate image). `scripts/trivy_scan.py` accepts absent/null/empty `Results` only for the independently verified expected minimal Nexus scratch rootfs contract: `linux/<args.arch>` matching report/local metadata, exactly the expected static `usr/local/bin/nexus` ELF (matching ELF machine, no `PT_INTERP`, no `DT_NEEDED`) plus `etc/ssl/certs/ca-certificates.crt` PEM, with no unexpected filesystem entries beyond allowed Docker export runtime entries. Non-scratch images with empty inventory, wrong arch, unexpected/missing files, bad ELF/CA, wrong-type `Results`, malformed/truncated metadata, wrong target/image, nonzero scanner exit, DB/scanner failure, and policy violations all fail closed; the scan is never disabled. No-inventory output is explicitly labeled `inventory=none coverage=lockfile_audits_required assessment=not_measured` and is **not** treated as proof of zero vulnerabilities; locked `cargo audit`/`npm audit` remain required.
- **Manual gates retained:** OWASP Top 10 review of changed private source and documentation/configuration consistency reviews remain manual/human-review responsibilities; automated CI covers all executable repository gates (including the architecture guard) and release evidence requires their successful named steps.

### Measured existing timing (public sanitized GitHub Actions metadata)

Measured from completed successful public runs on 2026-12-27 (`52188923042` CI, `52191544259` release; old workflow before these edits; totals include queue/start overhead, not a promise of future duration):

| Run / job | Queue from run start | Execution duration | Notable steps |
| --- | ---: | ---: | --- |
| CI total (`52188923042`) | — | `12m58s` total wall | quality gates then concurrent native runtime jobs |
| CI quality-gates | `5s` | `9m25s` | Rust tests `173s`, `cargo install cargo-audit` `175s`, release build `117s`, clippy `49s`; web steps mostly `1–8s` |
| CI native amd64 | queued `9m34s` while quality ran | `3m24s` | image build `124s`, Trivy `19s`, runtime/DB/migration smoke `53s` |
| CI native arm64 | queued `9m36s` while quality ran | `3m01s` | image build `108s`, Trivy `12s`, runtime/DB/migration smoke `53s` |
| Release total (`52191544259`) | — | `4m01s` total wall | preflight `10s`, stages concurrent `3m17s`/`3m00s`, publish `21s` |

Efficiency decisions: retain full native per-arch image builds/scans/runtime checks and exact release promotion; retain locked `cargo install cargo-audit` (`0.23.0`, ~175s measured) because the official rustsec release assets have no publisher-published checksum manifest and no verified precomputed checksum/trusted artifact was adopted in this change; retain full Git fetch for release ancestry correctness (CI private checkout measured `2–3s`); web build is intentionally repeated in quality and each native Docker image build to preserve exact release image verification. No speculative speedup is claimed for these edits.

Optional local-registry integration fixture (skipped by default; harmless synthetic `FROM scratch` images only; no production workflow uses it): `RUN_LOCAL_REGISTRY_INTEGRATION=1 python3 scripts/test_release_registry_integration.py` starts a disposable local registry container and exercises real tag/push/digest/metadata/index/latest/resume publication commands.
