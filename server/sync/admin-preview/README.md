# SP-027: Sync operator dashboard prototype

Standalone React UI styled to match the local pilot. It consumes only
service health, protocol version, quotas, job status, backup status and a
paged list of short synthetic device labels. No actions for viewing or
exporting data, envelope content or keys exist. The demo has no production
API adapter and is not mounted in the relay or Compose.

The loopback-only browser fixture separates reader and manager permissions
on the fixture server, not just by hiding buttons. Manager revocation needs
confirmation; reader revocation receives 403. The browser keeps an entered
token in memory only, cancels and clears it on page hide/logout, and rejects
redirected requests. This says nothing about a live admin identity provider,
token expiry/rotation, multi-user access, audit durability or production RBAC.

With Node 24, run `npm ci`, `npm run build`, then set PLAYWRIGHT_MODULE to the
absolute path of the Playwright module and CHROMIUM_BIN to a working
Chromium executable before running `node test/browser.mjs`.
Alternatively use CHROMIUM_BUNDLE_MODULE for a compatible bundled executable.
Set SCREEN_DIR to save synthetic desktop/phone PNGs. The browser flow verifies
an invalid login, both roles, keyboard pagination and confirm/cancel,
revocation, graceful error, logout, no persistent token, and 390px mobile
layout. It uses no real account, device list, or external server.
