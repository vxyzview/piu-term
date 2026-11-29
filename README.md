<p align="center">
  <img src="art/piuterm-wordmark-dark.svg#gh-dark-mode-only" alt="PiuTerm" width="660">
  <img src="art/piuterm-wordmark-light.svg#gh-light-mode-only" alt="PiuTerm" width="660">
</p>

<p align="center">A tiny terminal with a real Linux userspace in your pocket.</p>

<p align="center">
  <a href="https://github.com/vxyzview/piu-term/releases"><img src="https://img.shields.io/github/v/release/vxyzview/piu-term?style=flat-square&label=release&color=0f172a" alt="release"></a>
  <a href="https://github.com/vxyzview/piu-term/actions"><img src="https://img.shields.io/github/actions/workflow/status/vxyzview/piu-term/rust-migration.yml?branch=main&style=flat-square&label=rust%20ci&color=0f172a" alt="rust ci"></a>
  <a href="https://github.com/vxyzview/piu-term/actions"><img src="https://img.shields.io/github/actions/workflow/status/vxyzview/piu-term/android.yml?branch=main&style=flat-square&label=android%20ci&color=0f172a" alt="android ci"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-0f172a?style=flat-square" alt="license"></a>
</p>

---

## Why PiuTerm?

PiuTerm is an Android terminal built around a simple idea: **Rust owns the engine, Kotlin owns the experience**.

- Rust implements the terminal parser, PTY, session and process handling, path translation, backup/crypto and the Proot-style runtime.
- Kotlin implements the UI with Jetpack Compose and Material 3 — rendering, themes, gestures, settings and platform adapters.
- No first-party C, C++, assembly or Java implementation ships in the app.

The result is a small, focused terminal that runs a Linux userspace without root.

## At a glance

| | |
|---|---|
| **Engine** | Rust — terminal state, VT parsing, PTY, syscall interception |
| **Interface** | Kotlin + Compose — Material 3, dynamic color, AMOLED, extra keys, gamepad |
| **Sessions** | Named sessions, persistence, background survival, restore |
| **Filesystem** | Guest/host binding translation, rootfs packaging, SAF integration |
| **Backup** | AES-256-GCM encrypted archives with passphrase support |
| **Verification** | Host gates, 248 tests, two Android ABIs, emulator JNI smoke test |

## Layout

```
android app
   └── kotlin + jetpack compose
          └── JNI bridge
                 └── rust native core
                       ├── terminal engine
                       ├── proot runtime
                       └── pty engine
```

| Path | Contents |
| --- | --- |
| `rust/crates/` | Engine crates: terminal, PTY, Proot, path, backup, rootfs |
| `rust/app/` | `libpiuterm.so` JNI front door |
| `app/`, `core/`, `features/terminal/` | Kotlin UI, resources, themes, settings |
| `.github/workflows/` | Rust CI, Android release CI, emulator smoke test |
| `tools/` | Device smoke test and guarded cutover helper |

## Get started

1. Download the APK for your device ABI from [Releases](https://github.com/vxyzview/piu-term/releases).
2. Install it and open PiuTerm. First launch extracts the bundled rootfs locally.
3. No runtime download is required — the environment is packaged with the build.

## Build and verify

Local Gradle builds are intentionally disabled; GitHub Actions is the source of truth.

```bash
# host-side Rust checks
cargo test --manifest-path rust/Cargo.toml --workspace -- --test-threads=1

# Android release APKs + emulator smoke test
gh workflow run rust-migration.yml --ref main
gh workflow run android.yml --ref main
```

CI produces `arm` and `arm64` release APKs, verifies 16 KB page alignment on 64-bit native
libraries, and runs an Android 26 emulator smoke test against the real JNI bridge.

## Device check

For a physical ARM/ARM64 device:

```bash
tools/device-smoke.sh path/to/piuterm-release.apk
```

## Credits

Created and maintained by **vxyzview**. Copyright © 2026 vxyzview.
Licensed under GPL-3.0 — see [COPYRIGHT](COPYRIGHT) and [LICENSE](LICENSE).
