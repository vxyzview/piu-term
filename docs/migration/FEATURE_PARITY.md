# Feature parity — original XYZTerm vs PiuTerm

Status values: **Complete / Implemented / Partial / Incomplete / Missing / Broken / Blocked** (definitions in `INITIAL_AUDIT.md`).

"Original" = `/home/xyzterm@469fdffe3`; "PiuTerm" = `/home/piu-term@fee6b16`. Paths are repo-relative.

---

## 1. Terminal engine (VT parser, grid, colors, keys)

- **Original:** `features/terminal/src/main/java/com/xyzterm/terminal/` — Termux-derived `TerminalEmulator` (VT parser, grid, scrollback), `TerminalColors`, `TextStyle`; rendered by `com/xyzterm/view/TerminalView.kt`.
- **PiuTerm:** `rust/crates/terminal-engine/src/grid.rs` owns the VT parse (`Grid::append(&[u8])`), grid, styles, scrollback and snapshots; `port.rs`/`wire.rs` are a rust-anything JSON/Java dispatch layer (323 characterization cases in `terminal-engine/cases.jsonl`). Kotlin `TerminalEmulator.kt` is now a 116-line snapshot reader with no parser; `TerminalScreen.getActiveTranscriptRows()` returns `0` because the snapshot exposes only the visible grid.
- **Integration:** session output flows Rust → `NativeBridge.sessionSnapshot` → Kotlin UI. The **Rust renderer UI is not active**: `features/terminal/src/main/java/com/piuterm/terminal/RustTerminalRenderer.kt:15` declares `const val USE_RUST_TERMINAL = false`, and `PiuTermApplication.kt` registers `RustTerminalView` only inside `if (USE_RUST_TERMINAL)`. Shipping UI still uses the Kotlin `TerminalView`.
- **Tests:** 13 Rust unit tests in `terminal-engine` + 5 in `terminal-engine/src/port.rs`; emulator smoke `terminalGridSnapshotRoundTrip` passed in CI.
- **Status:** **Implemented** for engine/parser; **Partial** for the shipped UI path.
- **Remaining:** flip `USE_RUST_TERMINAL` only after on-device verification; restore transcript/scrollback parity in the snapshot API; cover wide/combining glyphs and escape edge cases on device.

## 2. PTY and process sessions

- **Original:** Termux `TerminalSession` over Kotlin/Java process + PTY code; `com/xyzterm/exec/` holds shell utilities.
- **PiuTerm:** `rust/crates/terminal-pty/src/lib.rs` implements `posix_openpt`/`grantpt`/`unlockpt`/`ptsname`, window size, signals and reaping ("Kotlin owns no part of this logic"); `rust/app/src/session_manager.rs` owns the session registry. JNI: `createSessionWithCommand(shell, command, cwd, columns, rows)` plus two Kotlin `createSession` overloads, `writeInput`, `readOutput`, `resizeTerminal`, `getSessionState`, `sessionSnapshot`, `getTerminalSnapshot`, `closeSession`.
- **Integration:** live in the shipped app — Kotlin `TerminalSession.kt` converts Termux `-c` args into a command string and calls `NativeBridge.createSession(shell, command, workingDir, columns, rows)` by reflection into `com.piuterm.bridge.PiuTermNative`. Known shortcut in HEAD: `env` from the Termux constructor and the requested transcript size are still ignored; the native session inherits the app environment and keeps its own scrollback budget.
- **Tests:** 4 Rust unit tests in `terminal-pty`, 8 in `rust/app/src/session_manager.rs`; emulator smoke `jniSessionRoundTrip` and `sessionPersistenceRoundTrip` passed (run 46306355448).
- **Status:** **Implemented** for host-shell sessions; **Partial** versus guest-rootfs sessions.
- **Remaining:** carry cwd/argv/env across JNI; verify PTY behavior (`EIO` as EOF, resize, signal forwarding) on a physical device.

## 3. Proot: ptrace, syscalls, loader, ELF, extensions

- **Original:** full PRoot C tree — `ptrace/{ptrace,user,wait}.c`, `tracee/{abi,event,mem,reg,seccomp,statx,tracee}.c`, `syscall/*` (chain, enter, exit, heap, seccomp, socket, sysnum, six `sysnums-*.h` tables), `execve/*` (aoxp, auxv, elf, enter, exit, ldso, shebang), `loader/loader.c` + four `assembly-*.h` + `assembly.S`, `path/*`, `cli/*`, `talloc/*`, and 9 extension directories.
- **PiuTerm:** `proot-ptrace` (1,046 lines), `proot-syscall` (807), `proot-elf` (981), `proot-loader` (1,670), `proot-runtime` (5,347), plus ports `proot-extensions`, `proot-extensions-extra`, `proot-fake-id0`, `proot-sysvipc`. Syscall tables for ARM (358 entries) and ARM64 (280) exactly match the original `sysnums-arm.h`/`sysnums-arm64.h` counts; i386, x32, sh4 and x86_64 tables were not ported. Characterization corpora: 3,225 fake-id0 cases, 1,096 extensions-extra, 492 extensions, 171 sysvipc.
- **Runtime scope (from `proot-runtime/src/lib.rs` module docs):** a host `/bin/sh -c 'sleep 3600; :'` tracee receives injected guest `PT_LOAD` segments and stack and has PC/SP redirected to the guest entry. Limitations are explicit: 32-bit ARM returns `unsupported on 32-bit ARM`; same-architecture ELF64 only; guests with `PT_INTERP` are rejected; DT_NEEDED dependencies are resolved statically only when search dirs are supplied; `Interceptor` translates paths and consults extension decisions but does not execute chained syscalls or fake syscall results; `apply_effects`/`run_effects_cycle` patch caller-supplied stat-field layouts; guest metadata, uid/gid rewrite, IPC namespace state, chained syscalls and `/proc` emulation are out of scope; under an outer ptrace sandbox the guest dies with SIGILL after its exit syscall and `execute` reports the failure rather than fabricating an exit code. `proot-loader` rejects lazy PLT binding, unsupported relocations and unresolved symbols explicitly.
- **Integration:** JNI `startProot/stopProot/pumpProot` are declared and implemented in `rust/app/src/lib.rs` + `proot_registry.rs`, but **no Kotlin call site uses them** (verified by grep over all tracked `.kt`). `searchDirsJoined` is accepted and ignored; columns/rows are only validated.
- **Tests:** 30 `proot-runtime` unit tests, 32 loader, 12 ptrace/elf each, 12 sysvipc, 8 syscall — all passed locally and in CI host checks.
- **Status:** **Partial** (large host-verifiable port, incomplete runtime semantics and no app wiring).
- **Remaining:** real guest rootfs execution on device; dynamic PLT/lazy-binding and symbol edge cases; chained syscalls and guest metadata/uid/gid rewrites; full file/`proc` emulation; x86_64 syscall table; wire `startProot` to a real session path.

## 4. link2symlink

- **Original:** two implementations — C++ `features/terminal/link2symlink/src/main/cpp/link2symlink.cpp` (Kotlin/JNI shim) and C `proot/.../extension/link2symlink/link2symlink.c` (`.l2s.` counter chain + faked `st_nlink`).
- **PiuTerm:** `rust/crates/link2symlink-compat` keeps the two semantics separate (`src/shim.rs`, `src/extension.rs`), preserving even the bare `-1` errno bugs per ADR-006. Explicitly not ported: tracee register/memory access, `read_string`/`read_path`, `poke_reg`, chained syscalls, `notify_extensions`, `/proc/<pid>/fd` stat-path recovery and writing the returned stat/statx buffer.
- **Integration:** JNI `l2sFinalName` exists; no Kotlin call sites beyond the bridge declaration. The runtime supplies the operations; the crate computes decisions only.
- **Tests:** 30 Rust unit tests (19 extension + 9 shim + 2 lib), passed.
- **Status:** **Partial** (decision-level port; runtime mechanism out of scope).
- **Remaining:** connect decisions to the traced child's memory/registers; device verification of the extension chain.

## 5. Rootfs (download, verify, install)

- **Original:** `buildSrc/src/main/kotlin/DownloadRootfsTask.kt` downloads and SHA-256-verifies the archm tarball; `features/terminal/.../RootfsInstaller.kt`, `MkRootfs.kt`, `RootfsManifestTest.kt` handle the packaged zip + TSV manifest on device.
- **PiuTerm:** download/verify remains Kotlin/`buildSrc`; new `rust/crates/rootfs-manager/src/lib.rs` parses and validates the manifest, rejects absolute paths/parent traversal/NULs, and installs `D/L/F` entries with modes and symlinks. JNI `verifyRootfs`, `installRootfs`, `isRootfsInstalled` are implemented and exercised by the emulator smoke test with a synthetic zip. The shipping feature code still calls the Kotlin `RootfsInstaller`, not the Rust JNI methods.
- **Tests:** 3 Rust unit tests + emulator `verifyRootfsRejectsCorruptArchive` and `installRootfsFromSyntheticPackage` (passed in CI). Kotlin `RootfsManifestTest`, `MkRootfsTest`, `InstallCompleteTest`, `InstallFailureTest`, `InstallStateTest` exist but were **not run locally** (no Gradle per instructions).
- **Status:** **Partial** (dual implementation; Rust path tested but not wired to the app).
- **Remaining:** choose one installer path and wire it; run guest binaries out of an installed rootfs on a physical device.

## 6. Sessions and persistence

- **Original:** session state managed in Kotlin/Termux classes.
- **PiuTerm:** `rust/app/src/session_manager.rs` and `rust/app/src/grid_registry.rs` hold handles; JNI `exportSessions`/`importSessions` serialize JSON. `importSessions` does not return allocated handles, so the smoke test probes handles 1..512 to close them.
- **Tests:** 8 + 2 Rust unit tests; emulator `sessionPersistenceRoundTrip` passed.
- **Status:** **Implemented**.
- **Remaining:** return allocated handles from `importSessions`; persistence across real process death on device.

## 7. Backup

- **Original:** Kotlin `BackupCrypto` (JCE AES-256-GCM, `PIUTERM_ENC1` magic, 120k PBKDF2 iterations) plus `TerminalBackup`, `AutoBackupJobService`, settings screens.
- **PiuTerm:** Kotlin side still owns the live app path (`BackupCrypto` now supports `PIUTERM_ENC2`, 600k iterations) and all backup UI/tests. New `rust/crates/backup-engine/src/lib.rs` implements gzip tar + AES-256-GCM with `XYZBAK1` magic, 100k PBKDF2 rounds; JNI `createBackup`/`restoreBackup` exposed and smoke-tested. The two formats are **not interchangeable**, and the Kotlin feature code calls `BackupCrypto.encrypt` directly, not JNI.
- **Tests:** 3 Rust unit tests; emulator `backupRoundTripAndWrongPassphrase` passed; Kotlin backup tests exist but were not run locally.
- **Status:** **Partial** (parallel implementation, distinct format, not integrated).
- **Remaining:** unify the format and route the app through one engine; verify wrong-passphrase and rollback behavior on device.

## 8. UI, theme and settings

- **Original:** `com.xyzterm.*` Kotlin Compose UI: `Settings*`, `theme/`, `commands/`, `virtualkeys/`, `components/`, `icons/`, plus `core/main` settings registry.
- **PiuTerm:** same files renamed to `com.piuterm.*`; settings, theme, crash handler, document provider, keybindings, virtual keys and Compose components remain Kotlin-only. No Rust port was attempted or claimed.
- **Tests:** Kotlin unit tests exist (`SettingsSearchTest`, `UpdateManagerTest`, `UserBindingsTest`, `GamepadInputTest`, etc.) but were not run locally.
- **Status:** **Complete** as a code migration (rename only); no native parity question.
- **Remaining:** physical-device UI verification; `USE_RUST_TERMINAL` remains `false`.

## 9. JNI boundary

- **Original:** multiple C/JNI libraries built by CMake/`externalNativeBuild` (PRoot and link2symlink modules).
- **PiuTerm:** one `libpiuterm.so` from `rust/app`; `PiuTermNative.kt` declares 33 `@JvmStatic external` methods (plus two Kotlin `createSession` overloads) and loads it with `System.loadLibrary("piuterm")`. `:features:terminal` reaches it through `NativeBridge` reflection because it cannot depend on `:app`. CI stages the `.so` per ABI flavor and checks ELF/16 KB alignment.
- **Known defect:** commit `fee6b16` added a keep rule (`-keep class com.piuterm.bridge.PiuTermNative { *; }`) for an R8-stripped-method crash found in v0.0.1, plus a dex verification step. That step exits **141** in CI (`grep -q` SIGPIPE under `pipefail`), so the latest Android CI is red and no v0.0.2 release was produced. This makes the *check* **Broken**; the presence of the methods was not independently verified here.
- **Tests:** emulator JNI smoke (6 tests) passed in `Rust native core` run 46306355448; unit tests passed locally.
- **Status:** **Partial**; verification step **Broken**.
- **Remaining:** fix the dex check (avoid `grep -q` early pipe close, e.g. `grep -Fq` on a materialized file or drop `pipefail` for that pipeline); publish a release built from a green Android CI.

## Explicitly open items (do not claim as done)

1. Real guest rootfs execution on a device — no evidence exists; `startProot` is uncalled and its KDoc says it is a traced host process.
2. Dynamic PLT/symbol edge cases — lazy PLT binding is rejected; unresolved/unsupported symbols return errors.
3. Full file and `/proc` emulation — `readlink_proc2` stubbed, per-process proc entries rejected, no `/proc/<pid>/fd` recovery; guest metadata and uid/gid rewrites out of scope.
4. `USE_RUST_TERMINAL = false` — the Rust renderer composable is compiled but not registered at runtime.
5. Physical-device verification — all native evidence is host unit tests or an x86_64 emulator smoke; no physical-device run is recorded.
