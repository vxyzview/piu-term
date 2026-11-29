# Dependency graph — PiuTerm native and Kotlin layers

Derived from tracked `Cargo.toml`, `build.gradle.kts` and `settings.gradle.kts` at `fee6b16`. Arrows mean "depends on".

## Rust workspace

```
app (piuterm-app / cdylib "piuterm" -> libpiuterm.so)
├── jni 0.21.1, sha2 0.10, serde_json 1, libc 0.2
├── piuterm-path
├── terminal-engine ── serde, serde_json, jni, unicode-width
├── terminal-pty ──── libc
├── rootfs-manager ── flate2
├── backup-engine ─── flate2, tar, sha2, aes-gcm, pbkdf2{hmac}
├── proot-ptrace ──── libc, proot-syscall
└── proot-runtime ─── libc, proot-elf, proot-loader, proot-ptrace,
                     proot-syscall, piuterm-path, link2symlink-compat,
                     proot-fake-id0, proot-sysvipc, proot-extensions,
                     proot-extensions-extra
    proot-loader ──── proot-elf
    link2symlink-compat ── piuterm-path, proot-syscall
```

Leaf crates with no internal dependencies: `piuterm-path`, `proot-elf`, `proot-syscall`, `proot-extensions`, `proot-extensions-extra`, `proot-fake-id0`, `proot-sysvipc`, `terminal-pty`, `rootfs-manager`, `backup-engine`. There is no cycle; `proot-runtime` is the single aggregation point for PRoot ports, and `app` is the single JNI front door.

Not in the graph: four untracked crates present in the working tree (`terminal-renderer`, `terminal-font`, `terminal-render-data`, `terminal-gpu`). They are absent from `rust/Cargo.toml` members, so they are not built, tested, or shipped.

## Kotlin / Gradle modules

```
:app ── :core:main, :core:resources, :features:terminal,
        androidx.profileinstaller, appcompat, Compose UI/Foundation/Material3, coroutines
:core:main ── :core:resources? (no explicit project dep in HEAD),
              appcompat, material, constraintlayout, lifecycle, browser,
              navigation (fragment/ui/compose), activity-compose,
              Compose UI/Material3/icons/tooling.preview, coil, gson,
              commons-net, okhttp, anrwatchdog
:core:components ── :core:resources, Compose BOM/Material3/UI/activity-compose, material, appcompat
:core:resources ── androidx.core, appcompat, material
:features:terminal ── :core:main, :core:components, :core:resources,
                      appcompat, material, browser, documentfile, gson,
                      Compose BOM/UI/Material3/activity-compose/navigation/icons
:baselineprofile, :macrobenchmark ── benchmark.macro.junit4, test deps
```

Gradle has **no** `externalNativeBuild`, no CMake configuration and no link2symlink/proot subprojects. `app/build.gradle.kts` sets `packaging.jniLibs.useLegacyPackaging = true`; ABI flavors are `arm` (`armeabi-v7a`), `arm64` (`arm64-v8a`) and an opt-in `x86_64` test flavor.

## The bridge between the two graphs

```
Kotlin :app com.piuterm.bridge.PiuTermNative   --System.loadLibrary("piuterm")--> libpiuterm.so
Kotlin :features:terminal com.termux.terminal.NativeBridge
        --Class.forName("com.piuterm.bridge.PiuTermNative") + reflection--> same object
```

`NativeBridge` exists because `:features:terminal` cannot depend on `:app` while the exported JNI symbol names are fixed to the `:app` class. Every method is a straight pass-through; no logic lives in the shim.

Symbol names in Rust use the `Java_com_piuterm_bridge_PiuTermNative_*` prefix, so renaming the Kotlin object would require regenerating the Rust exports.

Live call paths at HEAD:

| Kotlin caller | Native methods | Path |
|---|---|---|
| `:features:terminal` `TerminalSession`, `TerminalEmulator` (legacy UI) | `createSessionWithCommand` (via `NativeBridge.createSession` 5-arg wrapper), `writeInput`, `readOutput`, `resizeTerminal`, `getSessionState`, `sessionSnapshot`, `closeSession`, `keyCode` | reflection via `NativeBridge` — **active** |
| `:app` `RustTerminalView` | `createSession` (3-arg Kotlin overload → `createSessionWithCommand`), `closeSession`, `resizeTerminal`, `readOutput`, `sessionSnapshot`, `writeInput`, `keyCode` | direct — **inactive** (`USE_RUST_TERMINAL = false`) |
| `:app` smoke test | all JNI methods incl. grid, rootfs, backup, session export/import | instrumentation only |
| App feature code | `startProot`, `stopProot`, `pumpProot`, `installRootfs`, `createBackup`, `restoreBackup` | **no call sites** in shipped Kotlin |

## Build/CI flow of the native artifact

```
rust-migration.yml  (reused by android.yml, pr-check.yml, build-pixeldrain.yml)
  cargo fmt --check -> cargo clippy -D warnings -> cargo test --workspace
  cross-compile release cdylib for aarch64 / armv7 / x86_64-linux-android
  verify ELF ABI + 16 KB alignment
  upload artifact
        |
  Stage JNI libraries: copy into app/src/{arm64,arm,x86_64}/jniLibs/<abi>/libpiuterm.so
        |
  Emulator JNI smoke (x86_64)  -- instrumented test against the real .so
        |
  Build Release -> unit tests -> Gradle assemble -> dex JNI-bridge check (currently exits 141)
```

`reproducible.yml` still contains a stale reference to the deleted `features/terminal/link2symlink/build.gradle.kts` for NDK-version detection; that workflow's correctness was not verified here.

## External dependencies of note (Rust)

Only crate registry dependencies declared in HEAD are `jni`, `sha2`, `serde`, `serde_json`, `unicode-width`, `flate2`, `tar`, `aes-gcm`, `pbkdf2` and `libc`. At audit time the working tree had pinned exact versions after an initial local `cargo test` resolved an incompatible `pbkdf2 0.13` against `sha2 0.10` (`digest 0.10` vs `0.11` trait mismatch); the second local run after pinning passed 248/248. See `TEST_RESULTS.md`.

## Architectural consequences

- One native library means one ABI contract and one keep rule; the R8 keep rule added in `fee6b16` protects the whole `PiuTermNative` class, which is required because reflection is used by the features module.
- `proot-runtime` aggregates every ported PRoot unit, so any extension change must be re-validated through that crate's tests; the leaf crates are independently testable and are the only ones with rust-anything characterization corpora.
- Backup and rootfs currently have two engines (Kotlin and Rust) with **different on-disk formats** (`PIUTERM_ENC2` vs `XYZBAK1`), so the dependency graph shows parallel paths rather than a single migrated path.
