# SP-031: Explicit LAN identity and manual pairing

The first production path should not depend on mDNS. The reference
accepts manual HTTPS to a canonical RFC1918 IPv4 literal and an explicitly
approved SHA-256 public-key fingerprint. Keep address and approved pin
together; a changed address, key, or trust root needs user verification.
On Wi‑Fi discovery (future optional integration), treat every advertised
name and address only as a candidate. Do not query or connect automatically,
install a key from a network announcement, or fail over to the internet.
Across a VLAN, manual access still needs an intentionally configured route.

An out-of-band trusted local CA provides the trust chain. A QR invitation
can carry the reviewed address and fingerprint, but neither a fetched
certificate nor an unverified QR creates trust. The fixture checks chain,
expiry, hostname and approved key together; it never suppresses a validation
error. Certificate auto-download is disabled and the isolated trust policy
does not check online revocation. A deployment needs an offline rotation
and revocation workflow, no implicit reset of remembered pins, and leave
unsupported trust cases blocked. Do not bypass identity verification with
an HTTP fallback, custom CA imported from the network, or auto redirects.

`dotnet run --project experiments/LanPairingPrototype -c Release` runs the
portable fixture: manual addresses, unapproved and malformed invites, real
loopback TLS with a synthetic root, wrong key signed by the same root,
wrong hostname, and untrusted chain. It does not need external DNS or WAN.
This is not a WAN-disconnection/packet-capture test on real hardware. No
discovery broadcast, QR camera UI, live server enrollment, TLS HTTP client,
or Android/Windows integration is included. IPv6 and strict LAN-only
binding are addressed separately in SP-032.
