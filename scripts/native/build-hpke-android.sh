#!/usr/bin/env bash
# Run on Linux x86_64 with make, perl, curl, tar and the official Android NDK r27c.
set -euo pipefail
archive=${1:?OpenSSL archive required}
ndk=${2:?Android NDK directory required}
output=${3:?Fresh output directory required}
source_sha=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
script_root=$(cd -- "$(dirname -- "$0")" && pwd)
[[ $(uname -s) == Linux && $(uname -m) == x86_64 ]] || { echo 'Linux x86_64 required' >&2; exit 1; }
[[ ! -e "$output" ]] || { echo 'Use a fresh output directory' >&2; exit 1; }
grep -Eq '^Pkg.Revision = 27\.2\.12479018\s*$' "$ndk/source.properties"
printf '%s  %s\n' "$source_sha" "$archive" | sha256sum --check --status
archive=$(realpath "$archive"); ndk=$(realpath "$ndk")
mkdir -p "$output"; output=$(realpath "$output")
export ANDROID_NDK_ROOT="$ndk"
export PATH="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin:$PATH"
export SOURCE_DATE_EPOCH=1784246400
for spec in android-arm64:arm64-v8a android-x86_64:x86_64; do
  target=${spec%:*}; abi=${spec#*:}
  mkdir "$output/$abi"
  tar -xf "$archive" -C "$output/$abi"
  (
    cd "$output/$abi/openssl-3.5.10"
    # API 24 matches the MAUI project's SupportedOSPlatformVersion.
    # Static PIC objects linked into an isolated DSO; no source modifications.
    # OpenSSL 3.5.10 refuses a bare -D combined with CFLAGS= or LDFLAGS=.
    # 15-android.conf reads the API selector from CPPFLAGS as well.
    perl Configure "$target" --release no-shared no-module no-engine no-autoload-config no-apps no-tests no-docs no-filenames \
      'CPPFLAGS=-D__ANDROID_API__=24' \
      'CFLAGS=-O2 -fPIC -fstack-protector-strong -D_FORTIFY_SOURCE=2' \
      'LDFLAGS=-Wl,-z,relro,-z,now,-z,noexecstack,-z,max-page-size=16384'
    make -j"${JOBS:-2}" build_generated
    make -j"${JOBS:-2}" libcrypto.a
    cc=aarch64-linux-android24-clang
    [[ $abi == x86_64 ]] && cc=x86_64-linux-android24-clang
    "$cc" -shared -o ../libsecurepassword_hpke.so -Wl,--whole-archive libcrypto.a -Wl,--no-whole-archive \
      -Wl,--version-script="$script_root/../../experiments/NativeHpkeInterop/exports.map" \
      -Wl,-soname,libsecurepassword_hpke.so,-z,defs,-z,relro,-z,now,-z,noexecstack,-z,max-page-size=16384 -ldl -llog
    cp LICENSE.txt ../LICENSE-OpenSSL.txt
    perl configdata.pm --dump > ../configuration.txt
    llvm-strip --strip-unneeded ../libsecurepassword_hpke.so
    cd ..
    # OpenSSL embeds its CFLAGS verbatim, even with no-filenames.
    if LC_ALL=C grep -aFq -e "$output" -e "$ndk" -e '/home/runner/' libsecurepassword_hpke.so; then
      echo 'Unexpected build path in Android runtime' >&2
      exit 1
    fi
    llvm-readelf -h -d -l -W libsecurepassword_hpke.so > elf.txt
    llvm-nm --dynamic --defined-only --format=posix libsecurepassword_hpke.so | awk '{print $1}' | LC_ALL=C sort > exports.txt
    sha256sum libsecurepassword_hpke.so > SHA256SUMS
  )
done
