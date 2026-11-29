# GitHub Actions audit — PiuTerm `.github/`

Audit date: **2026-11-30**. Repo: `/home/piu-term` (branch `main`, base HEAD `fee6b16`).
Scope: `.github/**` only. No local Gradle builds, no commit, no push.
Original XYZTerm at `/home/xyzterm` was read-only reference.

## 1. Inventory (complete `.github/` surface)

17 files inspected:

| File | Role | `uses:` / `runs-on:` |
|---|---|---|
| `workflows/android.yml` | Tagged release build + GitHub Release | checkout, setup-java, cache, download-artifact; 1 runner |
| `workflows/baseline-profile.yml` | Regenerate baseline profile on emulator | checkout, setup-java, setup-gradle, emulator-runner, upload-artifact; 1 runner |
| `workflows/build-pixeldrain.yml` | Per-push dev/main APK → PixelDrain | checkout, setup-java, cache, download-artifact; 1 runner |
| `workflows/deleteoldrus.yml` | Scheduled deletion of old runs | Mattraks/delete-workflow-runs; 1 runner |
| `workflows/duplicate-issue.yml` | Close duplicate crash issues | checkout, setup-node; 1 runner |
| `workflows/ktfmt-check.yml` | Auto-format Kotlin, push commit | checkout, setup-java; 1 runner |
| `workflows/macrobenchmark.yml` | Cold-startup benchmark | checkout, setup-java, setup-gradle, emulator-runner, upload-artifact; 1 runner |
| `workflows/pr-check.yml` | PR compile + unit tests | local rust-migration, checkout, setup-java, download-artifact; 1 runner |
| `workflows/reproducible.yml` | Reproducible-build verification | checkout, setup-android, upload-artifact; 1 runner |
| `workflows/rust-migration.yml` | **Reusable** Rust checks + JNI artifact staging + emulator smoke | checkout, rust-toolchain, upload-artifact ×2, download-artifact ×2, setup-java, emulator-runner; 3 runners |
| `dependabot.yml` | gradle / github-actions / docker weekly updates | n/a |
| `actionlint.yaml` | **Added** — teaches actionlint the `ubuntu-26.04` label | n/a |
| `FUNDING.yml`, `ISSUE_TEMPLATE/{bug_report,config,feature_request}.yml`, `scripts/close-duplicates.mjs` | Metadata / templates / issue-dedup script | n/a |

**`uses:` after change (41 total):** checkout ×10, setup-java ×7, upload-artifact ×5, download-artifact ×5, local `./.github/workflows/rust-migration.yml` ×3, android-emulator-runner ×3, cache ×2, setup-gradle ×2, rust-toolchain ×1, setup-android ×1, setup-node ×1, delete-workflow-runs ×1.

**`runs-on:` after change (12 total):** `ubuntu-26.04` ×12; no deprecated images remain.

## 2. What changed and why

### Runner modernization
All 12 `runs-on: ubuntu-latest` → `runs-on: ubuntu-26.04`.
Official GitHub docs list `ubuntu-26.04` as a supported GitHub-hosted label for public and private repos
(<https://docs.github.com/en/actions/reference/runners/github-hosted-runners>). actionlint v1.7.12's
built-in label list predates it, so `.github/actionlint.yaml` registers the label; there is **no** ignore
of any other lint rule. This makes the runner explicit and reproducible instead of floating.

### Action versions
Only one genuine version lag existed: `actions/download-artifact@v7` → `@v8` (5 call sites).
`gh api repos/<repo>/releases/latest` confirmed every other floating major tag already resolves to the
latest stable patch (e.g. `checkout v7` == `v7.0.1`), so no needless churn. See
`GITHUB_ACTIONS_VERSION_MATRIX.md` for the full table, SHAs and sources.

`download-artifact@v8` breaking changes were reviewed from the official v8.0.0 release notes: ESM
migration (transparent), `digest-mismatch` now errors by default (security improvement), and
content-type-aware decompression. All 5 call sites download same-run zip artifacts produced by
`upload-artifact@v7` into a named path — compatible. No `run-id`/`github-token` needed.

### Third-party SHA pinning
Every non-GitHub-owned action is pinned to a verified 40-char commit SHA resolved from its release tag
via `gh api repos/<repo>/commits/<tag> --jq .sha`, with a `# version` comment. No SHA was invented.

### Least privilege
Added/reduced explicit `permissions:` so each workflow declares the narrowest token:
- `android.yml`: workflow `contents: read`; release job keeps `contents: write` (pushes tag, creates release).
- `build-pixeldrain.yml`: workflow `contents: read`; build job **downgraded** `write` → `read` (no git writes).
- `baseline-profile.yml`: workflow `contents: read`, `generate` job `contents: write` (commits profile).
- `deleteoldrus.yml`: `actions: write` (was implicit repo default).
- `duplicate-issue.yml`: added `contents: read` (checkout needs it; `issues: write` alone zeroes contents).
- `pr-check.yml`, `reproducible.yml`, `ktfmt-check.yml`: workflow `contents: read` (ktfmt job retains `write`).

zizmor's `excessive-permissions` findings went **9 → 0**.

### Artifact handling
Reviewed artifact roots in the reusable `rust-migration.yml` (`jni-libs` root is `app/src`, matching every
caller's `path: app/src`), the `libpiuterm` intermediate, baseline-profile, macrobenchmark and
diffoscope-report uploads. No path/scope defect found. Kept `continue-on-error: true` on the three
native-library downloads — that is the deliberate "build without Rust libs" fallback, not a bug.

### Invariants deliberately preserved
- Reusable `rust-migration.yml` structure and its three jobs (host checks, JNI staging, emulator smoke).
- Emulator smoke test (`reactivecircus/android-emulator-runner`, API 26, x86_64, `continue-on-error`).
- **Dex guard** in `android.yml` (R8 must not strip reflectively-called JNI methods) and the just-added
  **SIGPIPE fix**: `dexdump` output is redirected to a temp file before `grep`/`awk`, so a closed pipe
  cannot kill the step. That block was not touched by this audit.
- Pre-existing uncommitted changes outside `.github/` (gradle/rust files) were not touched.

## 3. Validation — exactly what ran

| Check | Command | Result |
|---|---|---|
| YAML parse | `ruby -ryaml` + `YAML.safe_load(..., aliases: true)` over all `.github/**/*.yml` | **15/15 OK, 0 failures** (`on:` appears as key `true` — Psych YAML 1.1 reading, expected) |
| actionlint | `actionlint v1.7.12` (built from source with Go 1.27.4 for linux/arm64; the prebuilt amd64 binary crashed with `Illegal instruction`) `actionlint .github/workflows/*.yml` | **pass, rc=0**. `shellcheck` is not installed, so shell integration was skipped. |
| zizmor | `zizmor 1.33.1 --format json .github/workflows` before vs after | rc=14 (findings present). Findings **81 → 64**; High **46 → 38**; Medium **9 → 0**; Low 26 → 26. |

zizmor breakdown before → after: `excessive-permissions 9→0`, `unpinned-uses 38→30`,
`template-injection 18→18`, `artipacked 10→10`, `cache-poisoning 2→2`, `self-repository 3→3`,
`adhoc-packages 1→1`. **No new finding category was introduced.**

## 4. Residual findings (honest, not fixed — out of the requested scope)

- **`unpinned-uses` ×30 (High)** — all are GitHub-owned `actions/*` (checkout ×10, setup-java ×7,
  upload-artifact ×5, download-artifact ×5, cache ×2, setup-node ×1). The task scoped SHA pinning to
  third-party actions; GitHub-owned floating major tags are trusted and auto-receive patches. Their exact
  release SHAs are recorded in the version matrix. Pin these too if your policy requires blanket SHA pinning.
- **`template-injection` ×18 (7 High)** — all in `reproducible.yml`: `workflow_dispatch` inputs
  (`git_ref`, `reference_apk_url`, `build_type`) interpolated directly into `run:` scripts. Only triggerable
  by an actor who can dispatch workflows, but a complete hardening pass should move them to step `env:`.
- **`cache-poisoning` ×2 (High)** — `build-pixeldrain.yml` `setup-java` and `actions/cache` with the
  `use_cache` dispatch input; pre-existing design, requires a caching-policy decision rather than a safe one-line change.
- **`artipacked` ×10 (Low)** — checkout without `persist-credentials: false`. Not blanket-applied:
  `android.yml`, `baseline-profile.yml` and `ktfmt-check.yml` deliberately push tags/commits and need the
  persisted credential. Uploads are already path-scoped, so `.git/config` is not in any artifact.
- **`self-repository` ×3, `adhoc-packages` ×1 (Low)** — `gh release --repo "${{ github.repository }}"` /
  `git push origin` style references and `pip install git+https://...` in `reproducible.yml`; informational.

No local Gradle build was run, nothing was committed, and nothing was pushed.
