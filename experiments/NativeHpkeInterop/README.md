# OpenSSL HPKE interoperability probe

This diagnostic calls the published OpenSSL 3.5 C API from .NET. It exercises RFC 9180 Auth mode with X25519, HKDF-SHA256 and AES-256-GCM. It uses public test keys and is isolated from release builds, vault storage, device pairing and the Sync API. The probe packet concatenates the encapsulated public key and ciphertext for a single message.

Extract the entry with `mode=2`, `kem_id=32`, `kdf_id=1` and `aead_id=2` from the IRTF vectors into `vector.json`. Use an explicit absolute path to the test library so the probe can select the intended OpenSSL binary. [IRTF test vectors](https://github.com/cfrg/draft-irtf-cfrg-hpke/blob/master/test-vectors.json) · [OpenSSL HPKE API](https://docs.openssl.org/3.5/man3/OSSL_HPKE_CTX_new/)

```text
dotnet run --project experiments/NativeHpkeInterop -c Release -- <absolute-libcrypto-path> vector.json windows.bin -
```

Build OpenSSL with the Android NDK for API 24 or later. Link its static `libcrypto.a` into `libsecurepassword_hpke_probe.so` using `--whole-archive` around the archive, `--version-script` with `exports.map` and `-z max-page-size=16384`. Select `android-x64` for an `x86_64` library or `android-arm64` for an `arm64-v8a` library. Build the app in `Debug` for `net10.0-android` with one of those runtime identifiers and the following additional MSBuild properties. [OpenSSL Android build notes](https://github.com/openssl/openssl/blob/openssl-3.5.10/NOTES-ANDROID.md)

| Property | Value |
| --- | --- |
| `ApplicationId` | `com.hillariot.vaultpass.hpkeinterop1205` |
| `CustomAfterMicrosoftCommonTargets` | Absolute path to `Android/InjectHpke.targets` in this experiment |
| `HpkeProbeLibrary` | Absolute path to `libsecurepassword_hpke_probe.so` |
| `EmbedAssembliesIntoApk` | `true` |

On a Windows x64 build host, configure the same OpenSSL source with `perl Configure VC-WIN64A no-asm no-makedepend no-autoload-config no-module no-engine no-apps no-tests no-docs`. Run `nmake build_generated` and `nmake libcrypto-3-x64.dll`, then pass the built DLL by absolute path. This diagnostic uses the built-in provider with a project-local DLL. [OpenSSL Windows build notes](https://github.com/openssl/openssl/blob/openssl-3.5.10/NOTES-WINDOWS.md)

Install the debug-signed APK on the dedicated AVD. Use ADB `exec-in` with `run-as com.hillariot.vaultpass.hpkeinterop1205` to put the public vector and `windows.bin` in the package's private `files` directory under the names `interop-vector.json` and `interop-windows.bin`. Run the following instrumentation and expect `PASS Android HPKE` and `INSTRUMENTATION_CODE: -1`.

```text
adb shell am instrument -w -r com.hillariot.vaultpass.hpkeinterop1205/.Runner
```

Read `files/interop-android.bin` back through ADB `exec-out` with `run-as` and use the exact bytes as `android.bin`. Open it with the Windows probe.

```text
dotnet run --project experiments/NativeHpkeInterop -c Release -- <absolute-libcrypto-path> vector.json windows-confirm.bin android.bin
```

Each runtime opens the published ciphertext and the peer's packet, opens a freshly sealed packet, and rejects a substituted sender public key, changed HPKE `info` or corrupted tag.

## Epoch offer diagnostic

`PairingEpochBox` exercises the same HPKE provider with an independent, randomly generated, 32-byte synthetic epoch key. The diagnostic uses a single uniform-visibility vault. The receiving runtime supplies the sender's X25519 public key from a separately trusted source. The transport cannot choose the trusted key or the expected pairing scope. [RFC 9180, Auth mode](https://www.rfc-editor.org/rfc/rfc9180.html#section-5.1.3)

The ordered `info` fields are ASCII lines with one `LF` between fields and no final `LF`.

1. `SecurePassword pairing epoch offer`
2. Envelope format version `1`
3. Pairing version `2`
4. `uniform-vault`
5. Canonical HTTPS origin
6. Vault UUID
7. Pairing request UUID
8. Pairing challenge in canonical base64url
9. Pairing expiration as Unix milliseconds in decimal
10. Owner device UUID
11. Epoch number in decimal
12. The reviewed v2 fingerprint of both recipient keys

UUIDs use lower-case `D` format. AAD is `SecurePassword epoch key` as ASCII. The 80-byte packet concatenates a 32-byte encapsulated key and 48 bytes of authenticated ciphertext. The check derives the sender public key through OpenSSL, opens the packet, and rejects changes to the expected epoch or reviewed fingerprint. The diagnostic transfers no grant or vault data and makes no activation decision.

## Receipt and read grant diagnostic

Envelope format `2` keeps the same ordered scope fields with version `2` and sets AAD to `SecurePassword epoch key and receipt`. Its 112-byte packet carries the encapsulated key and a ciphertext over two 32-byte values in order. The first is a synthetic epoch key. The second is an independent random receipt secret. The owner submits SHA-256 of the receipt secret with the opaque packet on an already approved v2 request. The epoch key stays inside HPKE and the receiving device.

The receiver signs the ASCII lines `SecurePassword pairing receipt`, `1`, canonical origin, vault UUID, request UUID, decimal epoch and the receipt secret in canonical base64url. The fixture verifies the commitment and the P-256 signature bound to the approved request before creating a read-only scope. The scope, credential hash and consumed receipt are written in one SQLite transaction. The token is derived through Node's HMAC-SHA256 with a fixture-only random server key and the immutable grant scope. Only its hash is stored in SQLite. An exact proved retry can recover the same credential and fixed expiry after a lost response. [Node.js HMAC API](https://nodejs.org/docs/latest-v24.x/api/crypto.html#cryptocreatehmacalgorithm-key-options)

`server/sync/test-fixtures/verified-enrollment.mjs` supports only the disposable uniform-visibility fixture. Its credential is a short-lived bearer and can be used by a party that obtains it. The experiment leaves production enrollment, sender-constrained credentials, protected key lifecycle and activation of sync in ordinary clients to separate work. [Bearer token properties](https://www.rfc-editor.org/rfc/rfc6750.html#section-5)
