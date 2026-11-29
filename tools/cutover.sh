#!/usr/bin/env bash
# Final XYZTerm cutover: Rust-native runtime becomes the shipped implementation.
# This is an operator script, not application runtime code.
#
# Dry run by default. Pass --apply only AFTER a physical ARM/ARM64 device has
# passed tools/device-smoke.sh with the release APK built from this branch.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

APPLY=false
if [[ "${1:-}" == "--apply" ]]; then
  APPLY=true
fi

FLAG_FILE="features/terminal/src/main/java/com/xyzterm/terminal/RustTerminalRenderer.kt"
LEGACY=(
  "features/terminal/proot/src/main/cpp"
  "features/terminal/link2symlink/src/main/cpp"
)
TERMUX_DEPS=(
  'implementation("com.github.termux.termux-app:terminal-view:v0.118.3")'
  'implementation("com.github.termux.termux-app:terminal-emulator:v0.118.3")'
)

echo "== Cutover preconditions =="
[[ -f tools/device-smoke.sh ]] || { echo "missing device smoke harness" >&2; exit 2; }
if ! adb devices | awk 'NR > 1 && $2 == "device" {found=1} END {exit !found}'; then
  echo "NO DEVICE: run tools/device-smoke.sh with a release APK first" >&2
  exit 3
fi
grep -q 'const val USE_RUST_TERMINAL = false' "$FLAG_FILE" || {
  echo "unexpected flag state in $FLAG_FILE" >&2; exit 4;
}

echo "== Planned changes =="
echo "1. flip USE_RUST_TERMINAL to true in $FLAG_FILE"
echo "2. delete legacy native trees:"
printf '   - %s\n' "${LEGACY[@]}"
echo "3. remove Termux terminal dependencies from features/terminal/build.gradle.kts"
echo "4. run cargo test workspace + both Android CI workflows via gh"
echo "5. commit and push"

if [[ "$APPLY" != true ]]; then
  echo "DRY RUN ONLY. Pass --apply to perform the cutover."
  exit 0
fi

echo "== Applying =="
sed -i 's/const val USE_RUST_TERMINAL = false/const val USE_RUST_TERMINAL = true/' "$FLAG_FILE"
for dir in "${LEGACY[@]}"; do
  [[ -d "$dir" ]] && rm -rf "$dir"
done
for dep in "${TERMUX_DEPS[@]}"; do
  grep -rlF "$dep" --include='*.kts' . | while read -r file; do
    sed -i "\#${dep}#d" "$file"
  done
done

cargo test --manifest-path rust/Cargo.toml --workspace -- --test-threads=1
echo "Cutover applied locally. Verify with GitHub Actions before publishing."
echo "Next: gh workflow run rust-migration.yml --ref rust && gh workflow run android.yml --ref rust"
