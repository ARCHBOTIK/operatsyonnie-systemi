import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {randomUUID, randomBytes} from 'node:crypto';
import {once} from 'node:events';
import {access, mkdtemp, readFile, rm} from 'node:fs/promises';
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

    // Fresh vault for the recovery scenario, so the first process has its own
    // independent epoch key and an empty write history.
    const crashVault = randomUUID(), crashDevice = randomUUID(), reader = randomUUID();
    authority.registerVerifiedDevice(crashVault,crashDevice,{rights,keyEpoch:1});
    const crashToken = authority.mintForVerifiedDevice(crashVault,crashDevice,{rights});
    authority.registerVerifiedDevice(crashVault,reader,{rights,keyEpoch:1});
    const readerToken = authority.mintForVerifiedDevice(crashVault,reader,{rights});
    const fixtureKey = randomBytes(32);
    const context = {
      origin:`http://127.0.0.1:${server.address().port}`, vault:crashVault, tokenA:crashToken, tokenB:readerToken
    };
    const spool = join(fixtureDir,'pending.json');
    await recoveryChild('stage-recovery',41,'',spool,fixtureKey);
    assert.doesNotMatch(await readFile(spool,'utf8'),/synthetic-crash-recovery|master.password/i);
    const events = db.prepare('select body from events where vault=?');
    const before = events.all(crashVault);
    assert.equal(before.length,1);
    await recoveryChild('resume-recovery',0,'PASS recovery ciphertext replay',spool);
    assert.deepEqual(events.all(crashVault),before);
    await assert.rejects(access(spool), { code:'ENOENT' });
    console.log('PASS: client restart retried one durable ciphertext batch without re-encryption or duplicate events');

    const received = join(fixtureDir,'received.json');
    const readProgress = db.prepare('select seq from applied where vault=? and device=?');
    await recoveryChild('stage-receive',42,'',received,fixtureKey);
    assert.equal(readProgress.get(crashVault,reader),undefined);
    const contents = await readFile(received,'utf8');
    assert.doesNotMatch(contents,/synthetic-crash-recovery|master.password/i);
    assert.deepEqual(JSON.parse(contents).changes,[JSON.parse(before[0].body)]);
    await recoveryChild('resume-receive',0,'PASS durable page restored before acknowledgement',received,fixtureKey);
    fixtureKey.fill(0);
    assert.ok(readProgress.get(crashVault,reader)?.seq > 0);
    assert.equal(await readFile(received,'utf8'),contents);
    console.log('PASS: no ACK before durable receive; restart verified ciphertext before advancing cursor');

    async function recoveryChild(mode, exit, expectedOutput, file, key) {
      const job = spawn('dotnet',[clientDll,mode,file],{stdio:['pipe','pipe','inherit']});
      const completion = once(job,'close');
      const kill = setTimeout(()=>job.kill(),15000);
      try {
        job.stdin.on('error',()=>{});
        job.stdin.end(JSON.stringify({...context,fixtureEpochKey:key?.toString('base64')})+'\n');
        let output = '';
        for await (const chunk of job.stdout) output += chunk;
        assert.deepEqual(await completion,[exit,null]);
        assert.equal(output.trim(),expectedOutput);
      } finally {
        clearTimeout(kill);
        if (job.exitCode === null && job.signalCode === null) job.kill();
      }
    }
  } finally { db.close(); }
} finally {
  clearTimeout(watchdog);
  if (child && child.exitCode === null && child.signalCode === null) child.kill();
  if (server?.listening) await new Promise(resolve=>server.close(resolve));
  sync?.close();
  authority.close();
  await rm(fixtureDir,{recursive:true,force:true});
}
