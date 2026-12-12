#!/usr/bin/env bash
# Only an isolated synthetic probe APK, already running emulator/device.
set -euo pipefail
apk=${1:?Probe APK required}; library=${2:?Android library required}; windows_packet=${3:?Windows packet required}; output=${4:?Output file required}
package=com.hillariot.vaultpass.hpkeinterop1205
root=$(cd "$(dirname "$0")/../.." && pwd)
adb install -r -t "$apk"
adb shell run-as "$package" mkdir -p files
sha256sum "$library" | cut -d' ' -f1 > "$output.sha256"
for spec in "$root/experiments/NativeHpkeInterop/Vectors/auth-x25519-aes256.json:interop-vector.json" "$windows_packet:interop-windows.bin" "$output.sha256:interop-sha256.txt"; do
  source=${spec%:*}; name=${spec##*:}
  adb push "$source" "/data/local/tmp/sp056-$name"
  adb shell run-as "$package" cp "/data/local/tmp/sp056-$name" "files/$name"
done
adb shell am instrument -w "$package/$package.Runner" | tee "$output.log"
grep -q 'PASS Android HPKE vector' "$output.log"
adb exec-out run-as "$package" cat files/interop-android.bin > "$output"
test -s "$output"
