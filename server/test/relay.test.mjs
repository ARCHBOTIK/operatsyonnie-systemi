import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createRelay, DEFAULT_MAX_BYTES } from '../relay.mjs';

const adminToken = randomBytes(32).toString('hex');
const authorized = token => ({ Authorization: 'Bearer ' + token });
const json = { 'Content-Type': 'application/json' };

function fixture(envelope = randomBytes(96)) {
  const token = randomBytes(32).toString('hex');
  return {
    token,
    record: { id: randomBytes(16).toString('hex'),
      claimHash: createHash('sha256').update(Buffer.from(token, 'hex')).digest('hex'),
      envelope: envelope.toString('base64') },
  };
}

async function setup(t, options = {}) {
  const server = createRelay(options);
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const stop = async () => {
    if (!server.listening) return;
    const closed = once(server, 'close'); server.close(); await closed;
  };
  t.after(stop);
  const base = `http://127.0.0.1:${server.address().port}`;
  return {
    base,
    stop,
    create: record => fetch(base + '/api/v1/transfers', { method: 'POST', headers: json, body: JSON.stringify(record) }),
    claim: (id, token) => fetch(base + '/api/v1/transfers/' + id + '/claim', { method: 'POST', headers: authorized(token) }),
    admin: () => fetch(base + '/api/v1/admin/status', { headers: authorized(adminToken) }),
    revoke: id => fetch(base + '/api/v1/admin/transfers/' + id, { method: 'DELETE', headers: authorized(adminToken) }),
  };
}

test('wrong/missing capability does not consume, competing correct claims succeed once, ID cannot be replayed', async t => {
  const api = await setup(t);
  const { token, record } = fixture();
  const created = await api.create(record);
  assert.equal(created.status, 201);
  assert.equal(typeof (await created.json()).expiresAt, 'number');
  assert.equal((await api.claim(record.id, randomBytes(32).toString('hex'))).status, 404);
  assert.equal((await api.claim(record.id, 'malformed')).status, 404);
  const pair = await Promise.all([api.claim(record.id, token), api.claim(record.id, token)]);
  assert.deepEqual(pair.map(response => response.status).sort(), [200, 404]);
  const result = pair.find(response => response.ok);
  assert.equal(result.headers.get('cache-control'), 'no-store');
  assert.deepEqual(await result.json(), { envelope: record.envelope });
  assert.equal((await api.create(record)).status, 409);
});

test('16 MiB opaque envelope round-trips exactly', async t => {
  const api = await setup(t);
  const input = randomBytes(DEFAULT_MAX_BYTES);
  const { token, record } = fixture(input);
  assert.equal((await api.create(record)).status, 201);
  const output = await api.claim(record.id, token);
  assert.equal(output.status, 200);
  assert.deepEqual(Buffer.from((await output.json()).envelope, 'base64'), input);
});

test('expired data disappears from listing and claim at TTL boundary', async t => {
  let now = 98_000;
  const api = await setup(t, { now: () => now, adminToken });
  const { token, record } = fixture();
  assert.equal((await api.create(record)).status, 201);
  now += 600_000;
  assert.equal((await api.claim(record.id, token)).status, 404);
  assert.equal((await (await api.admin()).json()).active, 0);
});

test('only admin can list metadata and revoke, neither hash nor envelope is listed', async t => {
  const disabled = await setup(t);
  assert.equal((await disabled.admin()).status, 404);
  const api = await setup(t, { adminToken });
  const { token, record } = fixture();
  assert.equal((await api.create(record)).status, 201);
  assert.equal((await fetch(api.base + '/api/v1/admin/status')).status, 401);
  assert.equal((await fetch(api.base + '/api/v1/admin/transfers/' + record.id, {
    method: 'DELETE', headers: authorized(token),
  })).status, 401);
  const health = await api.admin();
  assert.equal(health.status, 200);
  assert.deepEqual(Object.keys((await health.json()).transfers[0]).sort(), ['bytes', 'createdAt', 'expiresAt', 'id']);
  assert.equal((await api.revoke(record.id)).status, 204);
  assert.equal((await api.claim(record.id, token)).status, 404);
  assert.equal((await api.revoke(record.id)).status, 404);
});

test('strict encoding, request body limits, and aggregate quota', async t => {
  const api = await setup(t, { maxBytes: 96, maxTotalBytes: 120 });
  const { token, record } = fixture();
  assert.equal((await api.create({ ...record, envelope: '--_W' })).status, 400);
  const wrongBody = await fetch(api.base + '/api/v1/transfers', { method: 'POST', body: 'x'.repeat(900) });
  assert.equal(wrongBody.status, 415);
  assert.equal((await api.create(fixture(randomBytes(97)).record)).status, 413);
  assert.equal((await api.create({ ...record, envelope: 'A'.repeat(10_000) })).status, 413);
  assert.equal((await api.create(record)).status, 201);
  const other = fixture();
  assert.equal((await api.create(other.record)).status, 429);
  assert.equal((await api.claim(record.id, token)).status, 200);
  assert.equal((await api.create(other.record)).status, 201);
});

test('per-source create rate limit ignores a spoofed forwarded IP by default', async t => {
  const api = await setup(t);
  for (let i = 0; i < 8; i++) {
    await fetch(api.base + '/api/v1/transfers', { method: 'POST',
      headers: { ...json, 'X-Forwarded-For': '10.121.0.' + i }, body: '{}' });
  }
  assert.equal((await api.create(fixture().record)).status, 429);
});

test('durable store preserves pending and consumed status across restarts', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'relay-test-'));
  const opts = { database: join(directory, 'store.sqlite') };
  let api = await setup(t, opts);
  try {
    const { token, record } = fixture();
    assert.equal((await api.create(record)).status, 201);
    await api.stop();
    api = await setup(t, opts);
    assert.equal((await api.claim(record.id, token)).status, 200);
    await api.stop();
    api = await setup(t, opts);
    assert.equal((await api.claim(record.id, token)).status, 404);
    assert.equal((await api.create(record)).status, 409);
  } finally { await api.stop(); await rm(directory, { force: true, recursive: true }); }
});
