#!/usr/bin/env bash
# Only an isolated synthetic probe APK, already running emulator/device.
set -euo pipefail
apk=${1:?Probe APK required}; library=${2:?Android library required}; windows_packet=${3:?Windows packet required}; output=${4:?Output file required}
package=com.hillariot.vaultpass.hpkeinterop1205
root=$(cd "$(dirname "$0")/../.." && pwd)
abi=$(adb shell getprop ro.product.cpu.abi | tr -d '\r')
[[ "$abi" == x86_64 || "$abi" == arm64-v8a ]] || exit 1
aapt=$(find "${ANDROID_HOME:?}/build-tools" -type f -name aapt | sort -V | tail -n1)
actual=$("$aapt" dump badging "$apk" | sed -n "s/^package: name='\([^']*\)'.*/\1/p")
[[ "$actual" == "$package" ]] || { echo "Refusing unexpected application ID"; exit 1; }
unzip -p "$apk" "lib/$abi/libsecurepassword_hpke.so" | cmp - "$library"
if adb shell pm path "$package" | grep -q '^package:'; then
  echo 'Use a fresh device profile without the instrumented package.' >&2
  exit 1
fi
adb install -t "$apk"
adb shell am start -W -a android.intent.action.MAIN -c android.intent.category.LAUNCHER -p "$package" | grep -F 'Status: ok'
sleep 3
adb shell pidof "$package"
adb shell am force-stop "$package"
adb shell run-as "$package" mkdir -p files
sha256sum "$library" | cut -d' ' -f1 > "$output.sha256"
for spec in "$root/experiments/NativeHpkeInterop/Vectors/auth-x25519-aes256.json:interop-vector.json" "$windows_packet:interop-windows.bin"; do
  source=${spec%:*}; name=${spec##*:}
  adb shell -T "run-as $package sh -c 'cat > files/$name'" < "$source"
  adb exec-out run-as "$package" cat "files/$name" | cmp - "$source"
done
adb shell am instrument -w "$package/$package.Runner" | tee "$output.log"
grep -q 'PASS Android HPKE vector' "$output.log"
adb exec-out run-as "$package" cat files/interop-android.bin > "$output"
test -s "$output"
