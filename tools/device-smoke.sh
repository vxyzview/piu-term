#!/usr/bin/env bash
# Device smoke check for the Rust-native XYZTerm build.
# This is a verification tool, not application runtime code. It needs a real
# ARM/ARM64 device connected via adb; it cannot run in a CI runner without one.
set -euo pipefail

APK="${1:-}"
if [[ -z "$APK" ]]; then
  echo "usage: $0 <path-to-release-apk>" >&2
  exit 2
fi
[[ -f "$APK" ]] || { echo "missing APK: $APK" >&2; exit 2; }

ADB="${ADB:-adb}"
"$ADB" start-server >/dev/null
mapfile -t devices < <("$ADB" devices | awk 'NR > 1 && $2 == "device" {print $1}')
if [[ ${#devices[@]} -eq 0 ]]; then
  echo "no authorized device attached; cannot run device smoke test" >&2
  exit 3
fi
DEVICE="${ANDROID_SERIAL:-${devices[0]}}"
echo "using device: $DEVICE"
"$ADB" -s "$DEVICE" getprop ro.product.cpu.abi

echo "installing $APK"
"$ADB" -s "$DEVICE" install -r "$APK"

PKG="com.xyzterm.app"
"$ADB" -s "$DEVICE" shell pm path "$PKG" >/dev/null

echo "launching app and watching for crashes"
"$ADB" -s "$DEVICE" logcat -c
ACTIVITY="$($ADB -s "$DEVICE" shell cmd package resolve-activity --brief "$PKG" | tail -1)"
[[ -n "$ACTIVITY" ]] || { echo "no launchable activity" >&2; exit 4; }
"$ADB" -s "$DEVICE" shell am start -n "$ACTIVITY" >/dev/null
sleep 5

if "$ADB" -s "$DEVICE" logcat -d | grep -E 'FATAL EXCEPTION|AndroidRuntime.*Process.*has died' >/dev/null; then
  echo "app crashed during startup" >&2
  "$ADB" -s "$DEVICE" logcat -d | tail -80 >&2
  exit 5
fi

echo "device smoke check passed (startup, no fatal crash)"
echo "NOTE: this does not verify guest shell execution or terminal rendering content."
