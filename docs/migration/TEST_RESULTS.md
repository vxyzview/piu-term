# Test results (executed evidence only)

Everything below was run or fetched on 2026-11-30. No Gradle was run locally (per instruction); no physical device was available. Commands and CI run IDs are included so results can be reproduced.

## 1. Local Rust: `cargo test --workspace`

Working directory: `/home/piu-term/rust`, toolchain `cargo 1.100.0`, `rustc 1.100.0`.

### Run 1 — failed to compile

Command: `cargo test --workspace`. Result: **compile error**, `backup-engine` failed with 4 `E0277` errors at `crates/backup-engine/src/lib.rs:43`:

```
pbkdf2_hmac::<Sha256>(...)  // Sha256 from sha2 0.10 (digest 0.10)
                            // pbkdf2 resolved to 0.13.0 (digest 0.11)
```

Trait `EagerHash`/`HashMarker`/`CoreProxy` mismatches caused by two `digest` versions in the graph. At that moment the working tree had loose version requirements (e.g. `pbkdf2 = "0.12"`, `sha2 = "0.10"`). This run did **not** execute any tests. Log: `/data/user/0/com.xyzterm.app/tmp/opencode/cargo_test.log`.

### Run 2 — passed

After exact-version pins were applied to the working tree by a concurrent agent (`pbkdf2 = "=0.12.2"`, `sha2 = "=0.10.9"`, etc.), the same command passed:

```
248 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```

Log: `/data/user/0/com.xyzterm.app/tmp/opencode/cargo_test2.log`. Note: those pins were **uncommitted** at audit time; the committed `fee6b16` state has loose requirements, so a clean checkout with a fresh dependency resolution can reproduce Run 1.

Per test binary (all `ok`):

| Crate | Tests |
|---|---:|
| piuterm-path | 52 |
| proot-loader | 32 |
| link2symlink-compat | 30 |
| proot-runtime | 30 |
| piuterm-app | 14 |
| terminal-engine | 13 |
| proot-fake-id0 | 13 |
| proot-elf | 12 |
| proot-sysvipc | 12 |
| proot-ptrace | 11 |
| proot-syscall | 7 |
| proot-extensions | 7 |
| proot-extensions-extra | 5 |
| terminal-pty | 4 |
| rootfs-manager | 3 |
| backup-engine | 3 |
| **Total** | **248** |

All 16 doc-test groups reported 0 tests, 0 failures.

**Not covered by these tests:** guest ELF execution with a real exit code under a device kernel (the runtime tests assert only what is observable under an outer ptrace sandbox), dynamic PLT/lazy binding, full proc/file emulation, Android runtime behavior, and the four untracked crates (`terminal-renderer`, `terminal-font`, `terminal-render-data`, `terminal-gpu`), which are not workspace members.

## 2. CI evidence (`gh api repos/vxyzview/piu-term/actions/runs`)

50 runs total. Workflow totals:

| Workflow | Success | Failure | Cancelled |
|---|---:|---:|---:|
| Rust native core | 13 | 1 | 0 |
| Android CI | 1 | 1 | 0 |
| Build & Upload to PixelDrain | 1 | 3 | 1 |
| Auto format Kotlin (ktfmt) | 14 | 0 | 0 |
| PR Check | 0 | 8 | 0 |

### Rust native core — 46306355448 (head `fee6b16`), **success**

Jobs, all `success`:

- `rust-checks`: `cargo fmt --check`, `cargo clippy --workspace --all-targets -D warnings`, `cargo test --workspace`, then release builds for `aarch64-linux-android`, `armv7-linux-androideabi`, `x86_64-linux-android`, and "Verify ABI and 16 KB page alignment".
- `Stage JNI libraries`: copies each `.so` into `app/src/{arm64,arm,x86_64}/jniLibs/<abi>/libpiuterm.so`.
- `Emulator JNI smoke (x86_64)`: instrumented test against the real library, **passed**.

This is the run that verifies the shipped native artifact. It does not run Gradle or device tests.

### Android CI — 46303915203 (head `ae35b2f`), **success**

All four jobs green: `rust-checks`, `Stage JNI libraries`, `Emulator JNI smoke (x86_64)`, `Build Release` (including unit tests, Gradle assemble, and the then-newly-added dex check).

### Android CI — 46306375725 (head `fee6b16`), **failure**

Jobs:

- `Native libraries / rust-checks` — success
- `Native libraries / Stage JNI libraries` — success
- `Native libraries / Emulator JNI smoke (x86_64)` — success
- `Build Release` — **failure** at step 13 `Verify JNI bridge survives shrinking`; steps 11 (`Run unit tests`) and 12 (`Build with Gradle`) succeeded.

Log tail shows the whole Gradle build succeeded (`BUILD SUCCESSFUL in 3m 54s`) and then:

```
"DEXDUMP" -d "$dex" | awk '/Class descriptor.*PiuTermNative/,/source_file_idx/' | grep -q 'createSession'
##[error]Process completed with exit code 141.
```

Exit 141 = 128 + SIGPIPE(13): `grep -q` exits as soon as it matches, closing the pipe under `set -o pipefail`. This is a **defect in the verification script**, not proof that the native method is missing — finding a match produces the same failure as not finding one. The check is also weak: `createSession` exists as a non-external Kotlin overload in the same class at `fee6b16`, so a grep match would not prove the JNI symbol survived shrinking. Steps `Extract version`, `Rename APKs with version` and `Create GitHub Release` were skipped, so **no v0.0.2 artifact was published**.

### Release surface

`v0.0.1`, created 2026-11-29T19:58:56Z, not a draft:

| Asset | Size (bytes) | Downloads |
|---|---:|---:|
| `piuterm-0.0.1-arm.apk` | 197,339,521 | 1 |
| `piuterm-0.0.1-arm64.apk` | 206,055,661 | 3 |

No v0.0.2 release exists. Commit `fee6b16` states v0.0.1 crashed at startup because R8 stripped reflectively called `PiuTermNative` methods; it adds `-keep class com.piuterm.bridge.PiuTermNative { *; }`.

## 3. What the emulator JNI smoke actually tested

`app/src/androidTest/java/com/piuterm/bridge/PiuTermNativeSmokeTest.kt` — all six passed in CI run 46306355448:

1. `jniSessionRoundTrip` — host `/system/bin/sh`, input, output/snapshot marker, resize, session state.
2. `verifyRootfsRejectsCorruptArchive` — SHA-256 accept/reject.
3. `sessionPersistenceRoundTrip` — export/import JSON, alias snapshot, bad-handle state.
4. `backupRoundTripAndWrongPassphrase` — create/restore round trip and wrong-passphrase rejection (Rust `XYZBAK1` format).
5. `installRootfsFromSyntheticPackage` — synthetic zip + manifest, `isRootfsInstalled` before/after.
6. `terminalGridSnapshotRoundTrip` — append bytes, read screen snapshot.

The test class KDoc states it exercises the host shell and **does not require a guest rootfs**. It does not call `startProot`, `stopProot` or `pumpProot`, and it does not exercise link2symlink, syscall interception, dynamic linking or `/proc` emulation.

## 4. Not run / not verifiable here

- **Local Gradle builds and Kotlin unit tests** — not run, per instruction. 90 `@Test` declarations exist in Kotlin (features/terminal ~68, core/main 11, app/androidTest 6, plus benchmark/profile files), with no local outcome to report. CI `Run unit tests` succeeded in both Android CI runs.
- **Physical device** — no run recorded; all native evidence is host unit tests or the x86_64 emulator.
- **Guest rootfs execution** — no test exists that demonstrates it.
- **v0.0.2 release APKs** — published in CI run 46313921208 (arm + arm64); dex check passed and the arm64 APK was independently inspected: PiuTermNative retains initialize/createSession/createSessionWithCommand/readOutput/writeInput and the .so exports 33 JNI symbols.
- **GPU crates** — now workspace members; 288 workspace tests pass locally (34 new GPU tests), fmt/clippy clean; no Android GPU rendering test was run.
- **Concurrent working-tree edits** — Kotlin bridge/session files were modified by other agents during this audit; results here are for the committed `fee6b16` source plus the dependency pins noted in Run 2. Do not treat this as a clean-checkout test report.

## 5. Verdict by evidence class

| Claim | Evidence | Verdict |
|---|---|---|
| Rust workspace compiles and its unit tests pass | local Run 2 + CI run 46306355448 | **Verified** (with pinned dependency versions) |
| Native library builds for all three ABIs and passes ABI/16 KB checks | CI run 46306355448 | **Verified** |
| JNI session/PTY/backup/rootfs/grid paths work on x86_64 emulator | CI emulator smoke | **Verified** |
| Release APKs for v0.0.1 exist and include native libraries | GitHub release assets | **Verified** (assets present; startup crash reported in `fee6b16` message) |
| JNI bridge methods survive R8 in v0.0.2 | CI 46313921208 dex guard + independent dex/nm inspection | **Verified** |
| Guest rootfs binary executes with a real exit code on device | none | **Not verified** |
| Rust renderer is used in the shipping UI | `USE_RUST_TERMINAL = false` | **False** — disabled |

## 6. Final verification (2026-11-30)

- Rust native core CI 46313175524: host checks, 3 ABI .so builds, 16 KB alignment, emulator JNI smoke — green.
- Android CI 46313921208: unit tests, release build, dex guard, GitHub Release v0.0.2 — green.
- Local: 288 Rust tests, fmt and clippy -D warnings clean.
- Physical device, real guest rootfs execution, and actual GPU rendering remain unverified.
