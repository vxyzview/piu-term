<p align="center">
  <img src="art/piuterm-wordmark.svg" alt="PiuTerm" width="720">
</p>

<p align="center">
  <strong>Rust engine. Kotlin experience. Zero native C/C++ or Java in the app.</strong>
</p>

<p align="center">
  <a href="https://github.com/vxyzview/piu-term/releases"><img src="https://img.shields.io/github/v/release/vxyzview/piu-term?style=for-the-badge&color=7dd3fc" alt="release"></a>
  <a href="https://github.com/vxyzview/piu-term/actions"><img src="https://img.shields.io/github/actions/workflow/status/vxyzview/piu-term/rust-migration.yml?branch=main&style=for-the-badge&label=rust%20ci&color=a78bfa" alt="rust ci"></a>
  <a href="https://github.com/vxyzview/piu-term/actions"><img src="https://img.shields.io/github/actions/workflow/status/vxyzview/piu-term/android.yml?branch=main&style=for-the-badge&label=android%20ci&color=34d399" alt="android ci"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-f59e0b?style=for-the-badge" alt="license"></a>
</p>

---

## What is PiuTerm?

PiuTerm is a small, privacy-first Android terminal that runs a real Linux userspace without root.
The native engine is written entirely in **Rust**; the Android UI, theming and platform adapters are
written entirely in **Kotlin** with Jetpack Compose and Material 3.

There is no first-party `.c`, `.h`, `.cpp`, `.hpp`, `.S` or `.java` implementation in this repository.
Build scripts, Android resources and JSON configuration are the only non-Rust/Kotlin files.

## Highlights

- **Rust-native core** — terminal engine, VT parser, PTY, sessions, path translation, backup/crypto,
  rootfs packaging and ptrace-based syscall interception.
- **Kotlin/Compose UI** — Material 3, dynamic colors, AMOLED theme, drawer sessions, extra keys,
  gamepad input, selection and clipboard.
- **Real PTY sessions** — shell spawning, resize propagation, signal forwarding and restoration.
- **Encrypted backups** — AES-256-GCM with PBKDF2 key derivation.
- **Verified in CI** — host tests, gated behavior recordings, both Android ABIs, 16 KB page alignment,
  and an Android emulator smoke test that exercises the real JNI bridge.
- **From version 0.0.1** — released through GitHub Releases on tag `v0.0.1`.

## Architecture

```
             ANDROID APPLICATION
                     │
                     ▼
        KOTLIN + JETPACK COMPOSE (UI/UX)
                     │
              ANDROID JNI BRIDGE
                     │
                     ▼
               RUST NATIVE CORE
          ┌──────────┼──────────┐
          ▼          ▼          ▼
       TERMINAL    PROOT       PTY
        ENGINE    RUNTIME     ENGINE
          └──────────┼──────────┘
                     ▼
              LINUX ROOTFS
```

Rust owns terminal state and interpretation. Kotlin only renders snapshots and forwards input.

## Repository layout

| Path | Purpose |
| --- | --- |
| `rust/crates/` | Rust engine crates (terminal, PTY, Proot, path, backup, rootfs, JNI bridge) |
| `rust/app/` | `libpiuterm.so` JNI front door (32 exported entry points) |
| `app/`, `core/`, `features/terminal/` | Kotlin UI, resources, themes and settings |
| `.github/workflows/` | Rust checks, Android release CI and emulator smoke test |
| `tools/` | Device smoke test and guarded cutover helper |

## Build

Releases are built by GitHub Actions; local Gradle builds are intentionally not part of the workflow.

```bash
# Rust workspace checks (host)
cargo test --manifest-path rust/Cargo.toml --workspace -- --test-threads=1

# Android release APKs are produced by:
#   gh workflow run android.yml --ref main
```

The CI produces `arm` and `arm64` release APKs plus a test-only `x86_64` variant used by the
emulator smoke test.

## Install

Download the APK for your device ABI from the [latest release](https://github.com/vxyzview/piu-term/releases).
First launch extracts the bundled Arch Linux ARM rootfs; no network download is required at runtime.

## Device verification

With a physical ARM/ARM64 device connected:

```bash
tools/device-smoke.sh path/to/piuterm-release.apk
```

## Copyright

Copyright © 2026 **vxyzview**. Released under the GNU GPL v3.0 — see [COPYRIGHT](COPYRIGHT)
and [LICENSE](LICENSE).
