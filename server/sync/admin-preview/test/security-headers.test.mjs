import assert from 'node:assert/strict';
import test from 'node:test';
import { makeFixture } from './fixture.mjs';

test('admin fixture sends restrictive headers on a normal operator read', async t => {
  const app = await makeFixture(new URL('../dist/', import.meta.url));
  t.after(() => app.close());
  const r = await fetch(app.origin + '/ops-preview/dashboard?page=1', {
    headers: { Authorization: 'Bearer ' + app.reader }
  });
  assert.equal(r.status, 200);
  assert.equal(r.headers.get('cache-control'), 'no-store');
  assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(r.headers.get('referrer-policy'), 'no-referrer');
  assert.equal(r.headers.get('cross-origin-resource-policy'), 'same-origin');
  assert.equal(r.headers.get('access-control-allow-origin'), null);
  const csp = r.headers.get('content-security-policy');
  for (const rule of ["default-src 'none'", "frame-ancestors 'none'", "connect-src 'self'"])
    assert.ok(csp.split(';').map(x => x.trim()).includes(rule));
  assert.equal((await r.json()).role, 'reader');
});
