# HPKE native inventory

Stage 4 replaces the historical Windows DLL with the same verified source
and ASM recipe plus OpenSSL `no-filenames`. The catalog hash is
`b133d3380942aadaa80ef3453c7eb883a63fb5d246660e10dbf13fbfc264fc85`.
Local build paths are excluded from the binary and the reported configuration.
Only the reviewed runtime library, license and supporting evidence belong in
this directory. Do not include toolchains, private keys or app packages.

The catalog pins Windows x64, Android arm64 and Android x64 files to the
[inventory](../../documents/sync/native-hpke-manifest.json). OpenSSL 3.5.10, official archive SHA-256
`809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03`.
Apache-2.0 text accompanies the binary. MSVC 19.51.36260, NASM 3.01,
Strawberry Perl 5.42.3.1, VC-WIN64A **ASM enabled**, Release `/O2 /MD /GS /sdl
/guard:cf`, linker `/DYNAMICBASE /NXCOMPAT /guard:cf /CETCOMPAT /Brepro`.
PE inspections confirm ASLR, DEP, high entropy VA, CFG flag and CFG instrumentation;
`/CETCOMPAT` was passed, no separate CET runtime acceptance is claimed.

Allowed dependencies observed: Windows system DLLs, UCRT API sets and
VCRUNTIME140.dll. Runtime loading uses an absolute app directory and
UseDllDirectoryForDependencies + System32, never PATH/current directory. No
OpenSSL modules/configuration or provider directories are loaded from the host;
the common adapter creates an isolated libctx and built-in default provider.
Native source inventory, output hash and license are checked by
`scripts/verify-supply-chain.py`. MAUI verifies the Windows output hash before
building and copies the DLL and license to output/publish.

The recipe is `scripts/native/build-hpke-windows.ps1` with an EMPTY output directory.
Supply the verified source archive, portable Perl bin, NASM bin, VS vcvars64.bat.
The script records configdata/PE dependencies/hardening and SHA-256. It does not
automatically approve a new binary or promise byte-identical output across
compiler versions/build paths. The original diagnostic no-asm DLL is not shipped.
The committed provenance is supplemented by local evidence under
`SecurePassword.Tests/TestResults/SP056-stage4/win`.

Android needs Linux x86_64, NDK **27.2.12479018** (r27c), Perl/make and this SAME
verified archive. Run:

```bash
bash scripts/native/build-hpke-android.sh /abs/openssl.tar.gz /abs/android-ndk-r27c /abs/fresh-output
python3 scripts/native/check-android-elf.py /abs/fresh-output/arm64-v8a /abs/fresh-output/x86_64
```

API 24 matches the MAUI minSdk. Both PIC archives link to
`libsecurepassword_hpke.so` with a restricted export map, RELRO/NOW/noexecstack,
16 KiB LOAD alignment. Sources are not patched. ELF checks reject unexpected
dependencies, RPATH/RUNPATH/TEXTREL and executable stack. Target ABI testing is
still mandatory; a successful linker is not approval.

The acceptance-only `.github/workflows/hpke-native.yml` prepares Windows native
vectors, Linux builds of both Android ABIs, isolated x64 AVD instrumentation,
Windows→Android and Android→Windows packets. A push requires the exact acceptance
branch and the explicit `[sp056-ci]` commit marker for jobs to run. The additional
`[packaged-only]` marker skips both native rebuilds for an installed retest.
Arm64 execution and physical-device acceptance remain separate.
Use the isolated package `com.hillariot.vaultpass.hpkeinterop1205`; production
data and application IDs are not used by the probe. `hpke-device.sh` checks
the APK bytes, supplies the public vector and peer packet, runs instrumentation,
and exports the Android packet for Windows verification.

The Android provenance identifies the Linux build, exact commit and archive.
Both ELF files passed API 24, ABI, export and hardening checks. MAUI verifies
both hashes before packaging. Run `python3 scripts/native/check-hpke-apk.py APK`
to verify the two library entries and license. The instrumented package uses
the same catalog loader and requires byte equality with its input library.
The build inventory does not certify target execution. In particular arm64
execution remains open. See the [technical report](../../SP-056-final-technical-report.md).
SP-012 independent review remains required for overall security acceptance.
