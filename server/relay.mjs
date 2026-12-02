import http from 'node:http';
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { isIP } from 'node:net';
import { resolve, extname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';

const here = fileURLToPath(new URL('.', import.meta.url));
export const DEFAULT_MAX_BYTES = 16 * 1024 * 1024;
const TTL_MS = 600_000;
const HEX_16 = /^[a-f0-9]{32}$/;
const HEX_32 = /^[a-f0-9]{64}$/;
const FAVICON = '/favicon.ico';
const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'";

class HttpError extends Error {
  constructor(status, code) { super(code); this.status = status; }
}

function openStore(filename) {
  const db = new DatabaseSync(filename);
  db.exec(`
    PRAGMA secure_delete = ON;
    PRAGMA journal_mode = DELETE;
    PRAGMA temp_store = MEMORY;
    PRAGMA busy_timeout = 1000;
    CREATE TABLE IF NOT EXISTS transfers (
      id TEXT PRIMARY KEY,
      claim_hash TEXT,
      owner TEXT NOT NULL,
      envelope BLOB,
      bytes INTEGER NOT NULL,
      created INTEGER NOT NULL,
      expires INTEGER NOT NULL,
      state INTEGER NOT NULL CHECK(state IN (0, 1, 2))
    ) STRICT;
    CREATE INDEX IF NOT EXISTS transfer_expiry ON transfers(expires);
    CREATE INDEX IF NOT EXISTS transfer_owner ON transfers(owner, state);
  `);
  const purge = db.prepare('DELETE FROM transfers WHERE expires <= ?');
  const tally = db.prepare('SELECT coalesce(sum(bytes), 0) as bytes, sum(state = 0) as active, count(*) as rows FROM transfers');
  const ownerTally = db.prepare('SELECT count(*) as items FROM transfers WHERE owner = ? AND state = 0');
  const find = db.prepare('SELECT state, claim_hash FROM transfers WHERE id = ? AND expires > ?');
  const payload = db.prepare('SELECT envelope FROM transfers WHERE id = ?');
  const insert = db.prepare('INSERT OR IGNORE INTO transfers VALUES (?, ?, ?, ?, ?, ?, ?, 0)');
  const clear = db.prepare("UPDATE transfers SET state = ?, bytes = 0, envelope = NULL, claim_hash = NULL, owner = '' WHERE id = ? AND state = 0 AND expires > ?");
  const list = db.prepare('SELECT id, created AS createdAt, expires AS expiresAt, bytes FROM transfers WHERE state = 0 ORDER BY created DESC, id LIMIT 250');
  const tx = fn => {
    db.exec('BEGIN IMMEDIATE');
    try {
      const result = fn();
      db.exec('COMMIT');
      return result;
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
  };
  return {
    close: () => db.close(),
    purge: now => purge.run(now),
    create: (record, now, maxTotalBytes) => tx(() => {
      purge.run(now);
      const total = tally.get();
      const ownerCount = ownerTally.get(record.owner).items;
      if (total.rows >= 2048 || total.active >= 128 || ownerCount >= 4 || total.bytes + record.envelope.length > maxTotalBytes) {
        throw new HttpError(429, 'capacity_reached');
      }
      const result = insert.run(record.id, record.claimHash, record.owner, record.envelope, record.envelope.length, now, now + TTL_MS);
      if (result.changes !== 1) throw new HttpError(409, 'id_unavailable');
    }),
    claim: (id, claimHash, now) => tx(() => {
      const row = find.get(id, now);
      const target = row?.state === 0 ? row.claim_hash : '0'.repeat(64);
      const authorized = timingSafeEqual(Buffer.from(target, 'hex'), Buffer.from(claimHash, 'hex'));
      if (!authorized || row?.state !== 0) return null;
      const envelope = payload.get(id).envelope;
      if (clear.run(1, id, now).changes !== 1) return null;
      return Buffer.from(envelope);
    }),
    list: now => {
      purge.run(now);
      const total = tally.get();
      return { active: total.active ?? 0, encryptedBytes: total.bytes, transfers: list.all() };
    },
    revoke: (id, now) => clear.run(2, id, now).changes === 1,
  };
}

function send(res, status, value) {
  const payload = JSON.stringify(value);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': Buffer.byteLength(payload) });
  res.end(payload);
}

function fail(res, status, code) {
  if (status === 429) res.setHeader('Retry-After', '60');
  send(res, status, { error: code });
}

function bearer(req) {
  const auth = req.headers.authorization;
  return typeof auth === 'string' && auth.startsWith('Bearer ') && HEX_32.test(auth.slice(7)) ? auth.slice(7) : null;
}

function source(req, trustedProxy) {
  if (!trustedProxy) return req.socket.remoteAddress ?? 'unknown';
  const forwarded = req.headers['x-forwarded-for'];
  const last = typeof forwarded === 'string' ? forwarded.split(',').at(-1).trim() : '';
  return isIP(last) ? last : req.socket.remoteAddress ?? 'unknown';
}

function limiter({ maxEntries = 4096 } = {}) {
  const buckets = new Map();
  return (key, max, now) => {
    const current = buckets.get(key);
    if (current?.until > now) {
      if (current.count >= max) return false;
      current.count++;
      return true;
    }
    if (!current && buckets.size >= maxEntries) {
      for (const [k, item] of buckets) if (item.until <= now) buckets.delete(k);
      if (buckets.size >= maxEntries) return false;
    }
    buckets.set(key, { count: 1, until: now + 60_000 });
    return true;
  };
}

async function body(req, max) {
  const type = req.headers['content-type']?.split(';', 1)[0].trim();
  if (type !== 'application/json') throw new HttpError(415, 'json_required');
  const declared = req.headers['content-length'];
  if (declared !== undefined && Number(declared) > max) throw new HttpError(413, 'body_too_large');
  const chunks = [];
  let length = 0;
  // Do not destroy the request on break; let the handler return 413 first.
  for await (const chunk of req.iterator({ destroyOnReturn: false })) {
    length += chunk.length;
    if (length > max) throw new HttpError(413, 'body_too_large');
    chunks.push(chunk);
  }
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8')); }
  catch { throw new HttpError(400, 'invalid_json'); }
}

function parseEnvelope(input, maxBytes) {
  if (!input || typeof input !== 'object' || Array.isArray(input) ||
      Object.keys(input).length !== 3 ||
      typeof input.id !== 'string' || !HEX_16.test(input.id) ||
      typeof input.claimHash !== 'string' || !HEX_32.test(input.claimHash) ||
      typeof input.envelope !== 'string' || input.envelope.length === 0) throw new HttpError(400, 'invalid_transfer');
  if (input.envelope.length > Math.ceil(maxBytes / 3) * 4) throw new HttpError(413, 'envelope_too_large');
  const envelope = Buffer.from(input.envelope, 'base64');
  if (envelope.length > maxBytes) throw new HttpError(413, 'envelope_too_large');
  if (!envelope.length || envelope.toString('base64') !== input.envelope) throw new HttpError(400, 'invalid_envelope');
  return { id: input.id, claimHash: input.claimHash, envelope };
}

export function createRelay({
  database = ':memory:',
  adminToken,
  trustProxy = false,
  maxBytes = DEFAULT_MAX_BYTES,
  maxTotalBytes = 96 * 1024 * 1024,
  now = Date.now,
  assets = resolve(here, 'admin/dist'),
} = {}) {
  if (adminToken !== undefined && (typeof adminToken !== 'string' || !HEX_32.test(adminToken))) {
    throw new Error('RELAY_ADMIN_TOKEN must be 64 lowercase hex characters');
  }
  const store = openStore(database);
  const adminSecret = adminToken ? Buffer.from(adminToken, 'hex') : undefined;
  const ipKey = randomBytes(32);
  const global = limiter();
  const bySource = limiter();
  let activeUploads = 0;
  const uploadsBySource = new Map();
  let activeDownloads = 0;
  const maxBody = Math.ceil(maxBytes / 3) * 4 + 512;

  const server = http.createServer({ requestTimeout: 45_000, headersTimeout: 15_000, keepAliveTimeout: 5000,
    connectionsCheckingInterval: 1000, maxHeaderSize: 8192 }, async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Content-Security-Policy', CSP);
    const path = req.url ?? '';
    const method = req.method;
    const ip = source(req, trustProxy);
    const instant = now();
    const rate = (route, globalLimit, perSource) => {
      if (!global(route, globalLimit, instant) || !bySource(`${route}:${ip}`, perSource, instant)) {
        throw new HttpError(429, 'rate_limited');
      }
    };
    try {
      if (path === '/health' && method === 'GET') return send(res, 200, { ok: true });
      if (path === '/api/v1/transfers' && method === 'POST') {
        rate('create', 60, 8);
        const activeForSource = uploadsBySource.get(ip) ?? 0;
        if (activeUploads >= 4 || activeForSource >= 2) throw new HttpError(429, 'upload_slots_busy');
        uploadsBySource.set(ip, activeForSource + 1);
        activeUploads++;
        try {
          const record = parseEnvelope(await body(req, maxBody), maxBytes);
          record.owner = createHmac('sha256', ipKey).update(ip).digest('hex');
          const acceptedAt = now();
          store.create(record, acceptedAt, maxTotalBytes);
          return send(res, 201, { expiresAt: acceptedAt + TTL_MS });
        } finally {
          activeUploads--;
          const remaining = uploadsBySource.get(ip) - 1;
          if (remaining === 0) uploadsBySource.delete(ip); else uploadsBySource.set(ip, remaining);
        }
      }
      const claim = /^\/api\/v1\/transfers\/([a-f0-9]{32})\/claim$/.exec(path);
      if (claim && method === 'POST') {
        rate('claim', 480, 40);
        if (req.headers['transfer-encoding'] !== undefined ||
            (req.headers['content-length'] !== undefined && req.headers['content-length'] !== '0')) {
          throw new HttpError(400, 'unexpected_body');
        }
        const token = bearer(req);
        if (!token) throw new HttpError(404, 'not_found');
        const hash = createHash('sha256').update(Buffer.from(token, 'hex')).digest('hex');
        if (activeDownloads >= 4) throw new HttpError(429, 'download_slots_busy');
        const envelope = store.claim(claim[1], hash, now());
        if (!envelope) throw new HttpError(404, 'not_found');
        activeDownloads++;
        res.once('close', () => { activeDownloads--; });
        res.setTimeout(30_000, () => res.destroy());
        return send(res, 200, { envelope: envelope.toString('base64') });
      }
      if (path.startsWith('/api/v1/admin/')) {
        if (!adminSecret) throw new HttpError(404, 'not_found');
        const token = bearer(req);
        if (!token || !timingSafeEqual(Buffer.from(token, 'hex'), adminSecret)) throw new HttpError(401, 'unauthorized');
        rate('admin', 240, 40);
        if (path === '/api/v1/admin/status' && method === 'GET') {
          return send(res, 200, { ...store.list(instant), maxEnvelopeBytes: maxBytes, maxTotalBytes, ttlSeconds: TTL_MS / 1000 });
        }
        const del = /^\/api\/v1\/admin\/transfers\/([a-f0-9]{32})$/.exec(path);
        if (del && method === 'DELETE') {
          if (!store.revoke(del[1], now())) throw new HttpError(404, 'not_found');
          res.writeHead(204); return res.end();
        }
      }
      if (adminSecret && method === 'GET') {
        const isIndex = path === '/admin' || path === '/admin/';
        const match = /^\/admin\/assets\/([\w-]+\.(?:js|css))$/.exec(path);
        if (isIndex || match) {
          const filename = isIndex ? resolve(assets, 'index.html') : resolve(assets, 'assets', match[1]);
          const data = await readFile(filename).catch(error => {
            if (error.code === 'ENOENT') return null;
            throw error;
          });
          if (data) {
            const type = ({ '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css' })[extname(filename)];
            res.writeHead(200, { 'Content-Type': type + '; charset=utf-8', 'Content-Length': data.length });
            return res.end(data);
          }
        }
      }
      if (path === FAVICON && method === 'GET') { res.writeHead(204); return res.end(); }
      throw new HttpError(404, 'not_found');
    } catch (error) {
      if (res.destroyed || res.headersSent) { res.destroy(); return; }
      // Never log request bodies, URLs, credentials, IDs or library exceptions.
      if (!(error instanceof HttpError)) process.stderr.write('relay request failed\n');
      if (!req.complete) res.setHeader('Connection', 'close');
      fail(res, error instanceof HttpError ? error.status : 500, error instanceof HttpError ? error.message : 'internal_error');
    }
  });
  server.maxConnections = 96;
  const cleanup = setInterval(() => {
    try { store.purge(now()); } catch { process.stderr.write('relay cleanup failed\n'); }
  }, 30_000);
  cleanup.unref();
  server.once('close', () => { clearInterval(cleanup); store.close(); });
  return server;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const port = Number(process.env.RELAY_PORT ?? '8080');
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Invalid RELAY_PORT');
  process.umask(0o077);
  const server = createRelay({
    database: process.env.RELAY_DATABASE ?? resolve(here, 'relay.sqlite'),
    adminToken: process.env.RELAY_ADMIN_TOKEN || undefined,
    trustProxy: process.env.RELAY_TRUST_PROXY === '1',
  });
  server.listen(port, process.env.RELAY_LISTEN ?? '127.0.0.1', () => process.stdout.write('relay listening\n'));
  const close = () => server.close();
  process.on('SIGINT', close);
  process.on('SIGTERM', close);
}
