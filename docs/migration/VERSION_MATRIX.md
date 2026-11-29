# Version matrix — verified 2026-11-30

Scope: only `gradle/libs.versions.toml`, `gradle/wrapper/gradle-wrapper.properties`, Rust
manifests and `Cargo.lock` were edited. No Gradle build was run (per instruction); no CI
workflow, Kotlin/Rust source, README or other docs were touched. Other version-catalog
entries (individual AndroidX/Kotlinx/test libraries) were left at their current exact pins:
upgrading them cannot be verified locally without a Gradle build, so doing so blind would
be a CI risk.

## Toolchain and Android stack

| Component | Previous | Selected | Latest stable verified | Official source | Compatibility / decision | Verification | Date (source) |
|---|---|---|---|---|---|---|---|
| Rust toolchain | 1.100.0 | unchanged (local 1.100.0) | 1.100.1 | https://blog.rust-lang.org/2026/11/27/Rust-1.100.1/ ; https://static.rust-lang.org/dist/channel-rust-stable.toml | No `rust-toolchain*` file exists in the repo; CI uses `dtolnay/rust-toolchain@stable`, which picks up 1.100.1 automatically. Nothing in the allowed write surface pins Rust. Verified on local 1.100.0. | `rustc --version` = 1.100.0; all Rust checks pass on clean sources | 2026-11-27 |
| Gradle | 9.9.1 | **9.9.3** | 9.9.3 | https://services.gradle.org/versions/current ; https://services.gradle.org/distributions/gradle-9.9.3-bin.zip.sha256 | AGP 9.5 requires Gradle >= 9.6.0; Gradle 9.9.x satisfies it. Gradle 9.9.3 embeds Kotlin 2.4.21 and supports JVM 17–27 and AGP 9.x (https://docs.gradle.org/current/userguide/compatibility.html). `distributionSha256Sum` updated to the official checksum. | Official `.sha256` matched; **no Gradle build run** (instructed not to) | 2026-11-27 (buildTime 2026-11-27T14:04:14Z) |
| Android Gradle Plugin | 9.5.2 | **9.5.3** | 9.5.3 | https://dl.google.com/dl/android/maven2/com/android/tools/build/gradle/maven-metadata.xml ; POM Last-Modified 2026-11-25 | Patch release in same 9.5 line; Gradle >= 9.6.0, JDK >= 17, API <= 37 (https://developer.android.com/build/releases/gradle-plugin). 9.6.0-alpha* is not stable and was rejected. | No Gradle build run; CI is the gate | 2026-11-25 |
| Kotlin / KGP / kotlin-reflect | 2.4.21 | unchanged | 2.4.21 | https://api.github.com/repos/JetBrains/kotlin/releases/latest (v2.4.21, published 2026-10-08) | Already latest stable and aligned with the Kotlin embedded in Gradle 9.9.3. **Caveat:** KGP 2.4.20–2.4.21 is "fully supported" only on Gradle 7.6.3–9.7.0 and AGP 8.5.2–9.3.1 (https://kotlinlang.org/docs/gradle-configure-project.html). Gradle 9.9.3 / AGP 9.5.3 are above those ranges; the same doc explicitly allows newer versions with possible deprecation warnings. Not a hard blocker; CI must confirm. | Not built locally | 2026-10-08 |
| Compose BOM | 2026.09.00 | **2026.11.01** | 2026.11.01 | https://dl.google.com/dl/android/maven2/androidx/compose/compose-bom/maven-metadata.xml ; https://developer.android.com/jetpack/compose/bom/bom-mapping | Latest stable BOM. It pins `runtime` 1.13.0 and `material-icons-core` 1.7.8; the catalog's explicit runtime override was aligned to 1.13.0 so it cannot hold the BOM back. Compose compiler ships with Kotlin 2.4.21, so no separate compiler version applies. | No Gradle build run; CI is the gate | 2026-11-19 |
| Compose runtime (explicit catalog override) | 1.12.1 | **1.13.0** | 1.13.0 | BOM 2026.11.01 POM (`<artifactId>runtime</artifactId><version>1.13.0</version>`) ; https://dl.google.com/dl/android/maven2/androidx/compose/runtime/runtime/maven-metadata.xml | 1.13.0 is stable; 1.14.0-alpha01 rejected. Matches the selected BOM. | No Gradle build run | 2026-11-19 (BOM) |
| JDK | 21 | unchanged | 27 GA / 25 LTS | https://api.adoptium.net/v3/info/available_releases ; https://docs.gradle.org/current/userguide/compatibility.html | JDK 21 is supported by Gradle 9.9.3 (8.5+) and AGP 9.5 (min 17). CI pins 21 (`.github/workflows/android.yml`, outside write surface); no reason to change it. | Not built locally | 2026-11-30 (API query) |
| NDK | 30.0.16248370 | unchanged | 30.0.16248370 (LTS r30) | https://developer.android.com/ndk/downloads | Official page lists "Latest LTS Version (r30)" at exactly this revision; AGP 9.5 default NDK is 28.2.13676358 but the app pins r30 explicitly and no newer stable LTS is offered. Pinned in `app/build.gradle.kts`, outside write surface. | Not built locally | 2026-11-30 (page query) |

## Rust crates.io dependencies

Latest stable values from `https://crates.io/api/v1/crates/<name>` (`max_stable_version`).
All manifest constraints are now exact (`=x.y.z`); no dynamic/caret requirements remain in
the manifests I own.

| Crate | Previous manifest / locked | Selected exact pin | Latest stable | Source (`updated_at`) | Decision | Verification |
|---|---|---|---|---|---|---|
| flate2 | `1` / 1.1.11 | `=1.1.11` | 1.1.11 | 2026-11-06 | Already latest; pinned exactly | clean-source fmt/test/clippy PASS |
| tar | `0.4` / 0.4.46 | `=0.4.46` | 0.4.46 | 2026-05-18 | Already latest; pinned exactly | same |
| serde | `1` / 1.0.229 | `=1.0.229` | 1.0.229 | 2026-07-18 | Already latest; pinned exactly | same |
| serde_json | `1` / 1.0.154 | `=1.0.154` | 1.0.154 | 2026-10-11 | Already latest; pinned exactly | same |
| unicode-width | `0.2` / 0.2.3 | `=0.2.3` | 0.2.3 | 2026-10-28 | Already latest; pinned exactly | same |
| libc | `0.2` / 0.2.191 | `=0.2.191` | 0.2.191 | 2026-10-16 | Already latest; pinned exactly | same |
| jni | `0.21` / 0.21.1 | `=0.21.1` | 0.22.4 | 2026-03-16 | **Rejected** — see blocker 1 | same |
| sha2 | `0.10` / 0.10.9 | `=0.10.9` | 0.11.2 | 2026-11-25 | **Rejected** — see blocker 2 | same |
| aes-gcm | `0.10` / 0.10.3 | `=0.10.3` | 0.11.1 | 2026-08-21 | **Rejected** — see blocker 3 | same |
| pbkdf2 | `0.12` / 0.12.2 | `=0.12.2` | 0.13.0 | 2026-04-21 | **Rejected** — see blocker 4 | same |

`Cargo.lock` is unchanged: every retained exact pin was already the locked version. During
the rejected-attempt probes, Cargo correctly re-resolved `hmac`/`pbkdf2` back to 0.12.x;
the final lockfile is byte-identical to HEAD.

## Rejected upgrades and exact blockers

1. **jni 0.22.4** — `cargo check --workspace --all-targets` fails with 19 compile errors in
   `crates/terminal-engine/src/lib.rs`: 0.22 replaces `JNIEnv<'local>` with `EnvUnowned<'_>`;
   methods `new_string`, `set_object_array_element`, `throw_new`, `get_raw`,
   `new_object_unchecked`, `exception_clear`, `throw` and associated types no longer exist
   (E0107, E0599). Fixing this needs a source rewrite, which is outside my write surface.
2. **sha2 0.11.2** — `app/src/lib.rs:83` does `format!("{:x}", digest.finalize())`; 0.11
   returns a hybrid `Array<u8, _>` that does not implement `LowerHex` (E0277), so the crate
   cannot compile without a source change.
3. **aes-gcm 0.11.1** — compiles but every `Nonce::from_slice` call in
   `crates/backup-engine/src/lib.rs` becomes a deprecation warning ("use `TryFrom`
   instead"), which fails CI's `clippy -- -D warnings`. Reverted rather than editing source.
4. **pbkdf2 0.13.0** — depends on `digest` 0.11 while the source-required `sha2` 0.10 uses
   `digest` 0.10; `pbkdf2_hmac::<Sha256>` fails trait-bound checks (`HashMarker` / `Digest`
   from two different `digest` crate versions, 4 errors). Compatible only as a joint
   sha2 0.11 migration, which blocker 2 prevents.

## Verification commands and results

Baseline before any change (shared workspace): `cargo fmt --check` = 0,
`cargo clippy --workspace --all-targets -- -D warnings` = 0.

Final verification of my changes used pristine `HEAD` sources overlaid with **only** my
manifest files in `/data/user/0/com.xyzterm.app/tmp/opencode/piuterm-manifest-verify`
(because other agents are concurrently editing Rust sources in the shared workspace):

| Command | Exit | Result |
|---|---|---|
| `cargo fmt --check` | 0 | PASS |
| `cargo test --workspace -- --test-threads=1` | 0 | PASS — 248 test results, 0 failed |
| `cargo clippy --workspace --all-targets -- -D warnings` | 0 | PASS |

Current shared workspace at time of writing: `cargo fmt --check`, `cargo test` and
`cargo clippy` all fail (E0615, E0631, E0599, E0308, E0061) in
`rust/app/src/lib.rs` and `rust/app/src/session_manager.rs` — concurrent source edits by
other agents, outside my write surface. The identical checks pass on pristine sources
with my manifests, so these failures are not caused by the version changes above.

No Gradle command was run, as instructed. The only Gradle-side local check was the
wrapper SHA-256 comparison against the official `services.gradle.org` checksum endpoint.
The KGP/AGP "beyond fully-supported range" caveat above is the main CI risk to watch.
