import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {randomUUID} from 'node:crypto';
import {once} from 'node:events';
import {mkdtemp, rm} from 'node:fs/promises';
import {createServer} from 'node:http';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createInterface} from 'node:readline';
import {DatabaseSync} from 'node:sqlite';
import {openDeviceAuthority} from '../device-access.mjs';
import {createSyncHandler} from '../handler.mjs';

const clientDll = process.argv[2];
if (!clientDll) throw new Error('Provide the compiled IntegratedSyncSmoke.dll path.');
const fixtureDir = await mkdtemp(join(tmpdir(), 'sp-integration-'));
const database = join(fixtureDir,'sync.sqlite');
const rights = ['read','write','ack'];
const vault = randomUUID(), a = randomUUID(), b = randomUUID();
const authority = openDeviceAuthority({database:join(fixtureDir,'test-authority.sqlite')});
let sync, server, child, watchdog;
try {
  for (const device of [a,b]) authority.registerVerifiedDevice(vault,device,{rights,keyEpoch:1});
  const tokenA = authority.mintForVerifiedDevice(vault,a,{rights});
  const tokenB = authority.mintForVerifiedDevice(vault,b,{rights});
  sync = createSyncHandler({enabled:true, database, verifyDevice:authority.verifyDevice});
  server = createServer(async (req,res) => {
    if (!await sync.handle(req,res)) { res.writeHead(404); res.end(); }
  });
  server.listen(0,'127.0.0.1');
  await once(server,'listening');
  child = spawn('dotnet',[clientDll],{stdio:['pipe','pipe','inherit']});
  const close = once(child,'close');
  watchdog = setTimeout(()=>child.kill(),45_000);
  child.stdin.on('error',()=>{});
  child.stdin.write(JSON.stringify({
    origin:`http://127.0.0.1:${server.address().port}`, vault, tokenA, tokenB
  })+'\n');
  let revoked = false, checks = false;
  const lines = createInterface({input:child.stdout});
  for await (const line of lines) {
    if (line === 'CONTROL revoke-b') {
      assert.equal(revoked,false);
      assert.equal(authority.revokeDevice(vault,b),true);
      revoked = true;
      child.stdin.end('revoked\n');
    } else if (line === 'PASS 8 fixture checks: two clients, rotation not tested') {
      checks = true;
    } else {
      throw new Error('Unexpected output from test client');
    }
  }
  assert.deepEqual(await close,[0,null]);
  assert.ok(revoked && checks);
  const db = new DatabaseSync(database,{readOnly:true});
  try {
    const rows = db.prepare('select body from events where vault=?').all(vault);
    assert.equal(rows.length,6,'replays did not insert more ciphertext rows');
    const nonces = new Set();
    for (const {body} of rows) {
      assert.doesNotMatch(body,/synthetic-|master.password/i);
      const event = JSON.parse(body);
      const frame = Buffer.from(event.envelope,'base64url');
      assert.equal(frame[0],1);
      const nonce = frame.subarray(1,13).toString('hex');
      assert.ok(!nonces.has(nonce),'fixture reused a nonce');
      nonces.add(nonce);
    }
    console.log('PASS: encrypted create/edit, queued conflicts, resolution, tombstone, replay and auth revocation; six ciphertext events in persistent server storage');
  } finally { db.close(); }
} finally {
  clearTimeout(watchdog);
  if (child && child.exitCode === null && child.signalCode === null) child.kill();
  if (server?.listening) await new Promise(resolve=>server.close(resolve));
  sync?.close();
  authority.close();
  await rm(fixtureDir,{recursive:true,force:true});
}
