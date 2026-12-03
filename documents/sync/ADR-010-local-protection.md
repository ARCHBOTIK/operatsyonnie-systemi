# SP-010: Local keys and session security

**Status:** source audit and portable checks, not platform acceptance. Reviewed pilot
`cc17ca03511aba65536337550d3240732437f633`; this documentation branch does not
merge the pilot changes into main.

| Area | Verified in pilot source | Outstanding |
| --- | --- | --- |
| Local unlock | 32-byte random vault DEK, wrapped with AES-GCM; Argon2id defaults: Android 64 MiB/3 passes/2 lanes, Windows 256 MiB/3/3. SPK1 metadata must fit its exact 100-byte encoding (legacy: 76 bytes), salt 16 and wrapper 60 bytes. Parser bounds KiB to 8 per lane through 262,144, passes 1–6, lanes 1–8 before derivation. Legacy 2 MiB/2/1 is accepted and upgraded after a successful unlock. | Profile maximum supported work and failed unlock latency on low-memory Android. A bounded profile is not proof against resource exhaustion there. Do not silently downgrade an existing wrapper. |
| Key storage | Device vault has a password-wrapped DEK in app-private storage, not a DPAPI/Keystore-backed wrapper. Lock invalidates the session generation; delayed buffer cleanup runs behind the vault-work gate and will not clear a newer session's keys. Temporary UTF-8 KDF buffers and owned key arrays are zeroized. | No claim that immutable managed strings, native UI buffers or process dumps are scrubbed. Check lock while a write is pending, crash behavior and OS backup exclusions independently. |
| Idle lock | Five-minute monotonic deadline by default, fresh editor input extends it only in the current generation. Input after expiry cannot revive the session. Background/window destruction have separate user policies; navigation and activation are also recorded by the current application. | Validate actual IME, focus, Window lifecycle, suspend/resume and screen lock on Android and Windows. Source-linked idle checks are not UI tests. |
| Clipboard and telemetry | Clipboard use reviewed in client copy actions is user initiated, with a timed cleanup attempt and Android sensitive clipboard hint. Most vault errors report their type; some UI close paths still pass exception objects to a logger. | Verify clipboard history and cleanup when app is no longer foregrounded, plus release logs and crash reports with synthetic marker data. Do not send raw exception details or secret fields. Clear only app-owned clipboard content. |
| Locked sync | Existing manual transfers are not the proposed incremental background implementation. No background unlock or plaintext is approved by this ADR. | Enforce the locked contract below before enabling background jobs. |

## Locked-state contract

- Do not persist the master password, KEK or clear DEK for a background job.
  While locked, do not encrypt new records, decrypt, resolve conflicts, apply
  records, export secrets or update a visible list. Work that began while unlocked
  must not publish after a generation change.
- A future opt-in background worker may upload pre-encrypted pending envelopes
  and stage incoming opaque ciphertext in an isolated bounded queue, with a
  credential scoped to that sync operation and device. Missing credentials,
  expired leases or revocation stop the worker. Server logs omit tokens and
  payload bodies. A network receipt is not a local applied cursor; authenticate,
  check epoch/scope and apply transactionally only after unlock.
- Future Keystore/DPAPI integration is an additive local protection layer for
  scoped device credentials. Android should use an app-scoped non-exportable
  Keystore key where available; Windows should use DPAPI CurrentUser, not
  LocalMachine. CurrentUser is not a protection boundary against code already
  running as that user. No substitute saving credentials unprotected. Invalidation
  disables automatic sync until re-enrollment; password access and portable
  backups remain independent of that device-specific protection. Test Android
  key invalidation and Windows different-user rejection natively.

## Reproduce the portable evidence

Verify the source checkout is clean and matches the exact pilot commit above.
Run from this branch:

```sh
dotnet run --project experiments/SessionPolicySmoke -c Release \
  -p:PilotSourceRoot=/absolute/path/to/pilot/SecurePassword/SecurePassword
```

The smoke takes the pilot's actual session class with a preference stub and
deterministic monotonic clock. It calls the same lock decision as the timer but
does not exercise OS scheduling. From the pilot checkout, also run
`dotnet run --project VaultSafety.Smoke -c Release` and
`dotnet run --project Unlock.FlowSmoke -c Release`. All inputs are synthetic.
