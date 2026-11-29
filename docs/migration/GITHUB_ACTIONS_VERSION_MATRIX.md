# Action / runner version matrix — PiuTerm `.github/`

Survey date: **2026-11-30**. All versions and SHAs were obtained live with `gh api` against the
authenticated `github.com` account; runner label was confirmed against official GitHub docs.

## How the data was verified

- Latest release: `gh api repos/<owner>/<repo>/releases/latest --jq '.tag_name'`
- Commit SHA of a tag: `gh api repos/<owner>/<repo>/commits/<tag> --jq '.sha'`
- Floating-major equivalence: compared `commits/<major-tag>.sha` with `commits/<latest-release>.sha`.
  Every GitHub-owned major tag already matched its latest patch.
- `dtolnay/rust-toolchain` publishes no versioned releases (only tag `v1`); its supported `stable` ref is a
  branch, so the SHA was taken from `gh api repos/dtolnay/rust-toolchain/commits/stable`.
- Runner label: <https://docs.github.com/en/actions/reference/runners/github-hosted-runners>
- `download-artifact` v8 breaking changes: `gh api repos/actions/download-artifact/releases/tags/v8.0.0`

## Actions

| Action | Old ref | New ref (in workflows) | Latest stable 2026-11-30 | Verified 40-char SHA of that ref | Official source | Verification result |
|---|---|---|---|---|---|---|
| `actions/checkout` | `@v7` | `@v7` (unchanged) | v7.0.1 | `3d3c42e5aac5ba805825da76410c181273ba90b1` | releases/latest `v7.0.1`; `commits/v7` == `commits/v7.0.1` | major tag resolves to latest patch; no change needed |
| `actions/setup-java` | `@v6` | `@v6` (unchanged) | v6.3.0 | `d1374f8ac74474200d16ef8ecee22c7ae7a51880` | releases/latest `v6.3.0`; `commits/v6` == `commits/v6.3.0` | no change needed |
| `actions/cache` | `@v6` | `@v6` (unchanged) | v6.1.0 | `55cc8345863c7cc4c66a329aec7e433d2d1c52a9` | releases/latest `v6.1.0`; `commits/v6` == `commits/v6.1.0` | no change needed |
| `actions/upload-artifact` | `@v7` | `@v7` (unchanged) | v7.0.2 | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` | releases/latest `v7.0.2`; `commits/v7` == `commits/v7.0.2` | no change needed |
| **`actions/download-artifact`** | **`@v7`** | **`@v8`** (5 call sites) | **v8.0.2** | `9000827ccba6bdab643e8b6fd33ac0654aef8333` | releases/latest `v8.0.2`; v8.0.0 release notes reviewed | **UPGRADED**; same-run zipped artifacts remain compatible; actionlint + YAML pass |
| `actions/setup-node` | `@v7` | `@v7` (unchanged) | v7.1.0 | `949feb2413d6458794dcd2491c4babbbce0c15c1` | releases/latest `v7.1.0`; `commits/v7` == `commits/v7.1.0` | no change needed |
| **`gradle/actions/setup-gradle`** | `@v6` | **SHA + `# v6.4.1`** (2 sites) | v6.4.1 | `8da46b539cd8fe6ab27ca75128919a18d757604c` | releases/latest `v6.4.1`; `commits/v6` == `commits/v6.4.1` | pinned from release tag; verified via `commits/v6.4.1` |
| **`reactivecircus/android-emulator-runner`** | `@v2` | **SHA + `# v2.38.0`** (3 sites) | v2.38.0 | `a421e43855164a8197daf9d8d40fe71c6996bb0d` | releases/latest `v2.38.0`; `commits/v2` == `commits/v2.38.0` | pinned; emulator smoke + benchmark + baseline-profile unchanged in behavior |
| **`Mattraks/delete-workflow-runs`** | `@v2.1.0` | **SHA + `# v2.1.0`** | v2.1.0 (latest) | `b3018382ca039b53d238908238bd35d1fb14f8ee` | releases/latest `v2.1.0`; `commits/v2.1.0` | pinned; token least-privilege set to `actions: write` |
| **`android-actions/setup-android`** | `@v4` | **SHA + `# v4.0.4`** | v4.0.4 | `be39fa834029ff78f1a44aa3bb0819b8fc2bd8fd` | releases/latest `v4.0.4`; `commits/v4` == `commits/v4.0.4` | pinned from release tag |
| **`dtolnay/rust-toolchain`** | `@stable` | **SHA + `# stable`** | `stable` branch (no versioned releases; only tag `v1`) | `39008827e6b4319a349e9a42dfc90579dd25f1ca` | `commits/stable` on 2026-11-30; releases list = `v1` only | pinned from the branch tip; Rust toolchain itself still resolves to stable via rustup |
| `./.github/workflows/rust-migration.yml` | local reusable | unchanged | n/a | n/a | in-repo | reusable workflow kept intact; still called by android / build-pixeldrain / pr-check |

## Runners

| Old | New | Occurrences | Source | Verification |
|---|---|---|---|---|
| `ubuntu-latest` | `ubuntu-26.04` | 12 (across all 9 workflow files) | Official GitHub-hosted runners docs list `ubuntu-26.04` for public and private repos | actionlint v1.7.12 initially flagged the label as unknown; `.github/actionlint.yaml` registers it (label is genuinely supported), after which actionlint passes rc=0. Ruby YAML: 15/15 parse. |

## Security / permissions delta (zizmor 1.33.1, before → after)

| Finding | Before (HEAD) | After | Note |
|---|---|---|---|
| `excessive-permissions` (Medium) | 9 | **0** | fixed by explicit least-privilege `permissions:` blocks |
| `unpinned-uses` (High) | 38 | 30 | 8 third-party refs pinned; 30 remaining are trusted GitHub-owned `actions/*` (see audit doc) |
| `template-injection` | 18 | 18 | pre-existing, out of scope (see audit doc) |
| `artipacked` (Low) | 10 | 10 | pre-existing; not blanket-fixed because 3 workflows need credentials to push |
| `cache-poisoning` (High) | 2 | 2 | pre-existing caching policy |
| `self-repository` / `adhoc-packages` (Low) | 3 / 1 | 3 / 1 | pre-existing, informational |
| **Total findings** | **81** (46 High / 9 Med / 26 Low) | **64** (38 High / 0 Med / 26 Low) | no new categories introduced |

No SHA in the table was guessed: each was read from `gh api repos/<repo>/commits/<ref>` on 2026-11-30.
