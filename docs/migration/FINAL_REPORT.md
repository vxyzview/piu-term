# Final report — evidence-based migration audit

**Deliverables (all under `docs/migration/`, uncommitted, no push):**

| File | Contents |
|---|---|
| `INITIAL_AUDIT.md` | Counting method, source inventory of both repos, generated-header exclusion, CI/release facts, status vocabulary |
| `FEATURE_PARITY.md` | Nine subsystem comparisons with integration, tests, status and remaining work |
| `DEPENDENCY_GRAPH.md` | Rust crate graph, Gradle module graph, JNI call paths, native build flow |
| `MIGRATION_LEDGER.md` | 20-row ledger: original → PiuTerm → language → integration → tests → status → remaining work |
| `IMPLEMENTATION_PLAN.md` | Five gated steps to close the gaps, with acceptance checks |
| `TEST_RESULTS.md` | Executed cargo runs, CI run IDs/conclusions, release assets, untested areas |
| `FINAL_REPORT.md` | This summary |

Files owned by other agents were not touched: `GITHUB_ACTIONS_AUDIT.md`, `GITHUB_ACTIONS_VERSION_MATRIX.md`, `VERSION_MATRIX.md`.

## Key findings

1. **The C/C++ removal is real.** Committed PiuTerm has **0** `.c`, `.cpp`, `.hpp`, `.S` and `.java` files; the only 5 `.h` files are rust-anything-generated C-ABI declarations (`ra_*` functions) used by host harnesses, not runtime implementation. Reference XYZTerm still has 69 `.c`, 98 `.h` (93 first-party + the same 5 generated), 1 `.cpp`, 1 `.S`. Kotlin went 186 → 194 (rename + test files); Rust is 37 files in both repos (PiuTerm forked the in-progress port).

2. **The Rust layer is substantial and host-verified.** 15 library crates + one `cdylib` JNI front door; 288 `#[test]` functions in tracked Rust, all passing in a clean local `cargo test --workspace` after dependency versions were pinned. CI run 46306355448 verifies formatting, clippy, tests, three-ABI release builds, ELF/16 KB alignment and an x86_64 instrumented JNI smoke test.

3. **Runtime integration is narrower than the code suggests.** The shipped app uses Rust for sessions/PTY/VT grid via reflection, but backup (`PIUTERM_ENC2` Kotlin) and rootfs install (Kotlin `RootfsInstaller`) still run their original implementations. The Rust backup format is `XYZBAK1` and the Rust rootfs installer is only exercised by a synthetic-package smoke test. JNI `startProot`/`stopProot`/`pumpProot` have **no Kotlin call sites**.

4. **The Rust UI is off.** `USE_RUST_TERMINAL = false` in `RustTerminalRenderer.kt`; `PiuTermApplication` registers `RustTerminalView` only under that flag, so the shipping screen is the legacy Kotlin `TerminalView`.

5. **Proot is a decision/engine port, not a guest rootfs.** Module docs state 32-bit ARM is rejected, only same-architecture ELF64 is accepted, `PT_INTERP` guests are rejected, lazy PLT binding and unresolved symbols error out, chained syscalls/faked results are absent, and `readlink_proc2` is stubbed. No guest binary has been executed on a device.

6. **The v0.0.1 startup crash is fixed and released.** R8 keep rule plus a dex guard were added; the first guard failed with SIGPIPE (exit 141), was fixed by writing dexdump output to a file, and Android CI 46313921208 published v0.0.2 with arm/arm64 APKs. Independent inspection confirms JNI methods and 33 native symbols are present.

7. **GPU foundation is integrated but not device-verified.** Four new crates (`terminal-renderer`, `terminal-font`, `terminal-render-data`, `terminal-gpu`) are workspace members with 34 host tests. Dependency versions are exact pins; a clean checkout no longer reproduces the earlier digest mismatch. Android GPU rendering has not been exercised.

## Explicit remaining work

Real guest rootfs execution on a device · dynamic PLT/symbol edge cases · full file and `/proc` emulation · physical-device verification · flip `USE_RUST_TERMINAL` only after device verification · unify duplicate backup/rootfs engines · verify GPU rendering on a device.

**Skipped / not checked:** no local Gradle invocation, no physical-device run, no independent dex inspection, no verification of the concurrent untracked crates. Risk: a clean checkout with unpinned dependencies can reproduce the initial `cargo test` compile failure, and the current v0.0.1 APK contains the R8-stripped-JNI startup crash described in `fee6b16`.

## Verification status (2026-11-30)

Green CI: Rust native core 46313175524 (host, 3 ABIs, 16 KB, emulator JNI smoke) and Android CI 46313921208 (unit tests, release APKs, dex guard, v0.0.2 release). Local: 288 Rust tests, fmt/clippy clean. Still unverified: physical device, real guest rootfs execution, GPU rendering, and shipping UI flag (still false).
