# Implementation plan — closing the remaining gaps

Ordered by dependency and risk. Each step has a concrete acceptance check. Nothing here is claimed as done.

## Gate 0 — restore a green release (do this first)

1. Fix `.github/workflows/android.yml` step `Verify JNI bridge survives shrinking`: the current pipeline `dexdump | awk | grep -q` exits 141 under `set -o pipefail` because `grep -q` closes the pipe. Materialize the `dexdump` output to a temp file before grepping, or use a non-short-circuiting check. Also grep a symbol that only exists as a native method (e.g. `createSessionWithCommand` in the class-data section), not `createSession`, which also exists as a Kotlin overload.
2. Re-run Android CI on `main`; require all four jobs green, including the dex check and the release/artifact steps.
3. Publish a v0.0.2 release from that green run with arm + arm64 APKs. Current release surface is v0.0.1 only, which contains the R8-stripped-JNI crash that `fee6b16` was meant to fix.

**Acceptance:** Android CI conclusion `success` on a commit containing the fix; release v0.0.2 exists with both APK assets; the dex step logs "JNI bridge methods present in all release dex files" without SIGPIPE.

## Gate 1 — unify the duplicate engines (smallest complete change)

4. Pick one backup format. The app currently writes `PIUTERM_ENC2` (Kotlin, 600k PBKDF2) while `backup-engine` writes `XYZBAK1` (Rust, 100k). Keep the Kotlin format for backward compatibility and make Rust read/write it, or stop exposing the Rust JNI backup methods. Do not ship two formats.
5. Same decision for rootfs install: Kotlin `RootfsInstaller` is live, Rust `rootfs-manager` is only smoke-tested. Either route `RootfsInstaller` through `PiuTermNative.installRootfs` or remove the unused JNI methods.
6. Remove the unused proot JNI surface (`startProot`/`stopProot`/`pumpProot`) from the bridge until a real caller exists, or add the caller in step 7. Dead JNI entry points widen the ABI surface and need keep rules for no benefit.

**Acceptance:** one implementation per behavior; grep shows no duplicate format magic in shipped code; JNI methods have either a Kotlin call site or are deleted.

## Gate 2 — guest execution (the actual migration gap)

7. Wire a proot handle into `SessionService`: create a traced host process with `startProot`, pump it with `pumpProot` on a background dispatcher, and map its output into the existing Rust PTY/session path. The current JNI doc explicitly says the handle is a traced host process and `searchDirsJoined` is ignored — that is fine for a first end-to-end run, but it must be documented as such in the UI.
8. Run a real guest binary out of an installed rootfs on a physical arm64 device. Record the command, exit code and `pumpProot` JSON as evidence. No such run exists today.

**Acceptance:** a recorded device run showing a guest binary executing with a real exit code, not a host `/bin/sh` smoke test.

## Gate 3 — known semantic gaps (only after Gate 2)

9. Dynamic guests: `proot-loader` rejects `PT_INTERP`, lazy PLT binding, unsupported relocations and unresolved symbols. Add one targeted case at a time, with a rust-anything characterization case before changing the port.
10. File/proc emulation: `piuterm-path` has `readlink_proc2` stubbed, rejects per-process proc entries, and link2symlink-compat does not recover `/proc/<pid>/fd` stat paths or write stat buffers. Port the smallest set needed by the guest binaries from step 8, not the whole PRoot tree.
11. Syscall tables: add x86_64 (336 entries in the original) if the x86_64 flavor is ever to run proot; ARM/ARM64 already match the original exactly (358/280).

**Acceptance:** each added capability has a host unit test plus a device demonstration; no capability is marked complete on host tests alone.

## Gate 4 — UI flag and physical-device verification

12. Keep `USE_RUST_TERMINAL = false` until steps 7–8 pass on device. Then flip it in `RustTerminalRenderer.kt` and verify the Compose Rust view against the legacy `TerminalView` (input, selection, colors, scrollback, IME).
13. Run the existing instrumented tests (`app/src/androidTest`, `features/terminal/src/androidTest`) on a physical arm64 device, not just the x86_64 emulator. Record run IDs/conclusions.

**Acceptance:** flag flipped only with a passing device run; no regression in terminal input/rendering; tests recorded in `TEST_RESULTS.md` with real outcomes.

## Out of scope (explicitly not planned)

- Porting i386/sh4/x32 syscalls: no shipping ABI uses them.
- Porting the `talloc` allocator: Rust's ownership model replaces it; no callers remain once C is deleted.
- Restoring CMake/`externalNativeBuild`: the single Rust cdylib is the chosen build path.

## Interaction with concurrent work

Four untracked Rust crates (`terminal-renderer`, `terminal-font`, `terminal-render-data`, `terminal-gpu`) are being added to the working tree by another agent. They are not workspace members, so they are currently unbuilt and untested. Before any release, either add them to `rust/Cargo.toml` with tests and CI coverage, or exclude them from the deliverable. Do not flip the UI flag to depend on them without a green `cargo test --workspace` and a device run.
