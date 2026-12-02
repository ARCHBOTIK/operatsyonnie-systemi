# Secure Password Internet relay

This is a store-and-forward relay for a short-lived, end-to-end encrypted handoff. React builds the administrative UI; the HTTP API is a separate native Node.js 24 process with SQLite. The relay never decrypts an envelope. It is not a continuous-sync server, an account system, a vault backup, or the party authenticating a recipient. Clients must use end-to-end authenticated encryption and an authenticated out-of-band channel for the invitation. Do not send invitation links or transfer tokens to the relay as URLs.

## Start locally

In `server/`, using Node.js 24:

```sh
npm ci
npm test
npm run build
RELAY_ADMIN_TOKEN="$(openssl rand -hex 32)" npm start
```

Generate your token separately if you need to open the admin page; provide it via the process environment or a protected deployment secret, not source control. The local process binds to loopback by default. Local health is at `http://127.0.0.1:8080/health`; admin UI is at `http://127.0.0.1:8080/admin/` when a token is configured. The form does not save it in browser storage, cookies, or the URL. The same token grants read/write access to the operations API; this pilot does not provide per-user accounts, OIDC, role separation or individual audit attribution. Rotating the token requires a process restart.

## HTTP contract

All remote routes must be reached via verified HTTPS. No cross-origin browser API is enabled. Responses are marked `Cache-Control: no-store`.

| Request | Contract |
|---|---|
| `POST /api/v1/transfers` | `Content-Type: application/json`; exact fields `id` (16 random bytes as 32 lowercase hex characters), `claimHash` (SHA-256 of the **decoded** 32 capability bytes, as 64 lowercase hex characters) and `envelope` (canonical standard Base64 incl. padding when necessary). Returns **201** with `{ "expiresAt": <epoch milliseconds> }`. |
| `POST /api/v1/transfers/{id}/claim` | No body. `Authorization: Bearer <64 lowercase hex characters>`. Returns **200** with `{ "envelope": "<Base64>" }` and consumes the transfer atomically. Wrong, missing, expired, claimed and revoked credentials/resources return **404**. |
| `GET /api/v1/admin/status` | Admin bearer token. Lists only counts, limits, random transfer IDs, encrypted sizes and timestamps. |
| `DELETE /api/v1/admin/transfers/{id}` | Admin bearer token. Returns **204** and discards a pending envelope; transfer unavailable returns **404**. |
| `GET /health` | Generic liveness response, no stored data. |

The binary encrypted envelope must be 1–16,777,216 bytes, including encryption overhead. It is available for at most 10 minutes from upload. Claim consumes *before* responding, preventing competing claims. A lost response requires a fresh upload and invite; there is no replay window. Revocation affects only the pending server copy, not bytes already delivered. Duplicate IDs within the lifetime return **409**. Bad input returns **400**, unsupported create content type **415**, oversized data **413**, and rate/capacity limits **429** with a retry hint.

## Dedicated pilot deployment

Set a dedicated DNS name pointing at the server, generate a fresh 32-byte admin token, and populate `RELAY_DOMAIN` and `RELAY_ADMIN_TOKEN` in a local `server/.env` file with mode 0600. The sample Compose setup uses ports 80/443 for Caddy-managed TLS and does not publish Node's port; it requires working public DNS and the ability to obtain a certificate. Run `docker compose up --build -d` only in an authorized environment. Check TLS, `/health`, and the authenticated admin page before using the relay. Restrict admin access further at the ingress or via an internal/VPN network before a public rollout. Avoid recording Authorization, paths, request/response data or invites in reverse-proxy/CDN/access logs. Do not place an open proxy in front of this service. Do not enable `RELAY_TRUST_PROXY` on a directly reachable Node service: behind the included single Caddy ingress it trusts the rightmost validated address that Caddy sets. A multi-hop proxy deployment requires its own trusted-ingress validation. Keep volume ownership restricted to the service account and exclude the transient relay database from routine backups.

The API limits uploads/downloads in flight and uses SQLite transactions for state changes. One instance caps outstanding envelopes at 128 and 96 MiB of current ciphertext, with up to 4 active transfers per source per process lifetime, rate limits per source and globally, and a bounded tombstone set to prevent ID replay until original expiry. Source accounting uses process-local keyed hashes; source counters reset on restart. SQLite clears the active ciphertext on claim/revoke and purges expired data periodically (up to 30 seconds lag physically); expired data is unavailable via HTTP immediately. Neither SQLite secure deletion nor TTL guarantees erasure from filesystem snapshots or host backups. Monitor available disk and memory. Tests use an opaque randomized sample envelope and do not imply real vault encryption interoperability or production security approval. Anonymous access is appropriate only for a controlled pilot subject to the above controls; public service needs external abuse controls, operational monitoring and security review. Do not horizontally scale this pilot without replacing its per-process limiter and single-node storage model.
