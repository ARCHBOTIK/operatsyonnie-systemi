# Self-hosted rehearsal: relay only (SP-026)

This is a local rehearsal package, not the continuous sync service.
It builds the exact reviewed pilot's Node relay independently and never
loads the developing `server/sync/` module. It deliberately omits admin
assets, credentials and a database service for unintegrated sync.
SQLite relay state persists on its named volume; don't delete the volume
when restarting, and don't back up this deliberately temporary relay DB.

1. In a separate reviewed environment, select supported Node 24 Debian-based
   and Caddy images by reviewed content hash and architecture. Use a copy of
   `.env.example` with file mode 0600; set absolute paths to the clean pilot
   server checkout at cc17ca0 and to this deployment directory. Set matching
   exported values for `preflight.py`. Use a trusted Docker daemon and
   review image provenance; a syntactically valid digest is not that review.
2. First run `python3 preflight.py base`, then validate rendered
   `docker compose --env-file PATH -f compose.yaml config` before an
   explicitly authorized rehearsal. Base has no host ports and no
   administrator credential. Verify liveness from inside the container.
3. LAN option only: run `preflight.py lan`, add `-f compose.lan.yaml --profile lan`,
   choose a dedicated RFC1918 host interface and local home.arpa DNS name,
   distribute the local CA through a trusted channel, and keep certificate
   verification on. Validate the scope of any host firewall policy too.
4. Internet option only: run `preflight.py internet`, add
   `-f compose.internet.yaml --profile internet`. The bridge binds only
   127.0.0.1. It is not internet-ready by itself: an independently reviewed,
   already authorized host TLS ingress and abuse controls are required.
   Never add a wildcard host bind or forward admin or sync paths. Do not
   activate both profiles together for acceptance.
5. Check published bindings, liveness, rejection of admin paths at the
   ingress, and test-only transfer persistence after recreation. Confirm
   expected non-root user and named-volume ownership in the chosen images.

Proxy paths are an explicit allowlist. Since the pilot relay is not told
to trust forwarders, its process-side per-source limits are shared behind
the proxy; review overall capacity before any controlled rollout. The
new sync PostgreSQL migration, real token issuance, and React administrator
deployment are not included. Do not hook these up until independently
verified and specifically authorized.

Four Python configuration checks pass:
`PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v` from this folder
(PyYAML required). They do not prove Caddy adaptation, image build, engine
networking, TLS or host recreation. Docker, Caddy and PostgreSQL runtime
were not available in the Dot workspace. No deployment took place.

References: [Compose profiles](https://docs.docker.com/compose/how-tos/profiles/),
[Compose networks](https://docs.docker.com/reference/compose-file/networks/),
and [Caddy HTTP route groups](https://caddyserver.com/docs/caddyfile/directives/handle).
