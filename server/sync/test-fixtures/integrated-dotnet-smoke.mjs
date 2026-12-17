import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {randomUUID, randomBytes} from 'node:crypto';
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
let fault,tokenForOtherVault;
if (!clientDll) throw new Error('Provide the compiled IntegratedSyncSmoke.dll path.');
const fixtureDir = await mkdtemp(join(tmpdir(), 'sp-integration-'));
const database = join(fixtureDir,'sync.sqlite');
const rights = ['read','write','ack'];
const vault = randomUUID(), a = randomUUID(), b = randomUUID();
const authority = openDeviceAuthority({database:join(fixtureDir,'test-authority.sqlite')});
let sync, server, child, watchdog, clockOffset = -901_000; // advance the API clock to real time without extending fixture credentials
try {
  for (const device of [a,b]) authority.registerVerifiedDevice(vault,device,{rights,keyEpoch:1});
  const tokenA = authority.mintForVerifiedDevice(vault,a,{rights});
  tokenForOtherVault=tokenA;
  const tokenB = authority.mintForVerifiedDevice(vault,b,{rights});
  await startServer(0);
  child = spawn('dotnet',[clientDll],{stdio:['pipe','pipe','inherit']});
  const close = once(child,'close');
  watchdog = setTimeout(()=>child.kill(),45_000);
  child.stdin.on('error',()=>{});
  child.stdin.write(JSON.stringify({
    origin:`http://127.0.0.1:${server.address().port}`, vault, deviceA:a, deviceB:b,
    tokenA, tokenB, clientDirectory:fixtureDir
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
      origin:`http://127.0.0.1:${server.address().port}`, vault:crashVault,
      deviceA:crashDevice, deviceB:reader, tokenA:crashToken, tokenB:readerToken
    };
    const spool = join(fixtureDir,'pending.sqlite');
    await recoveryChild('stage-recovery',41,'',spool,fixtureKey);
    const prepared = readLocal(spool, 'SELECT id,body FROM prepared_push');
    assert.ok(prepared);
    assert.doesNotMatch(Buffer.from(prepared.body).toString('utf8'),/synthetic-crash-recovery|master.password/i);
    const events = db.prepare('select body from events where vault=?');
    const before = events.all(crashVault);
    assert.equal(before.length,1);
    const port = server.address().port;
    await new Promise(resolve => server.close(resolve));
    sync.close();
    await startServer(port);
    await recoveryChild('resume-recovery',0,'PASS recovery ciphertext replay',spool);
    assert.deepEqual(events.all(crashVault),before);
    assert.equal(readLocal(spool,'SELECT id FROM prepared_push'),undefined);
    assert.equal(readLocal(spool,'SELECT COUNT(*) AS n FROM outbox WHERE accepted=0').n,0);
    const pushes = db.prepare("SELECT COUNT(*) AS n FROM receipts WHERE vault=? AND device=? AND route='push' AND batch=?");
    assert.equal(pushes.get(crashVault,crashDevice,prepared.id).n,1);
    console.log('PASS: client and API restart preserved request bytes and idempotency; one stored ciphertext event');

    const received = join(fixtureDir,'received.sqlite');
    context.recoveryRecord = JSON.parse(before[0].body).recordId;
    const readProgress = db.prepare('select seq from applied where vault=? and device=?');
    await recoveryChild('stage-receive',42,'',received,fixtureKey);
    assert.equal(readProgress.get(crashVault,reader),undefined);
    const contents = Buffer.from(readLocal(received,'SELECT body FROM revisions').body).toString('utf8');
    assert.doesNotMatch(contents,/synthetic-crash-recovery|master.password/i);
    assert.deepEqual(JSON.parse(contents),JSON.parse(before[0].body));
    const pending = readLocal(received,'SELECT id,cursor FROM pending_ack');
    assert.ok(pending);
    await recoveryChild('ack-then-exit',43,'',received,fixtureKey);
    const advanced = readProgress.get(crashVault,reader)?.seq;
    assert.ok(advanced > 0);
    assert.deepEqual(readLocal(received,'SELECT id,cursor FROM pending_ack'),pending);
    await recoveryChild('resume-receive',0,'PASS durable page restored before acknowledgement',received,fixtureKey);
    for (const mode of ['ttl', 'restart']) {
      const device = randomUUID();
      authority.registerVerifiedDevice(crashVault,device,{rights,keyEpoch:1});
      context.deviceB = device;
      context.tokenB = authority.mintForVerifiedDevice(crashVault,device,{rights});
      const file = join(fixtureDir,mode+'.sqlite');
      await recoveryChild('stage-receive',42,'',file,fixtureKey);
      if (mode === 'ttl') clockOffset += 901_000;
      else {
        await new Promise(resolve => server.close(resolve));
        sync.close();
        await startServer(port);
      }
      if(mode==='ttl'){
        const saved=readLocal(file,'SELECT id,cursor FROM pending_ack');
        for(fault of ['blocked-403','blocked-503','bad-problem','unknown-code']){
          await recoveryChild(fault,0,'PASS pending preserved',file,fixtureKey);
          assert.deepEqual(readLocal(file,'SELECT id,cursor FROM pending_ack'),saved);
          assert.equal(readProgress.get(crashVault,device),undefined);
        }
        fault=undefined;
        console.log('PASS 403, 503, corrupted and unknown 410 preserved pending ACK');
      }
      await recoveryChild('expired-receive',0,'PASS expired cursor recovered',file,fixtureKey);
      assert.equal(readProgress.get(crashVault,device)?.seq,advanced);
      assert.equal(readLocal(file,'SELECT count(*) AS n FROM revisions').n,1);
      console.log('PASS expired cursor with '+mode+' and cold client restart');
    }
    fixtureKey.fill(0);
    assert.equal(readProgress.get(crashVault,reader)?.seq,advanced);
    assert.equal(readLocal(received,'SELECT id FROM pending_ack'),undefined);
    assert.equal(Buffer.from(readLocal(received,'SELECT body FROM revisions').body).toString('utf8'),contents);
    const acknowledgements = db.prepare("SELECT COUNT(*) AS n FROM receipts WHERE vault=? AND device=? AND route='ack' AND batch=?");
    assert.equal(acknowledgements.get(crashVault,reader,pending.id).n,1);
    console.log('PASS: revision and pending ACK committed together; lost ACK response replayed without advancing twice');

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

async function startServer(port) {
  sync = createSyncHandler({enabled:true, database, verifyDevice:authority.verifyDevice, now:()=>Date.now()+clockOffset,
    getFreeBytes:()=>fault==='blocked-503'?0:Infinity});
  server = createServer(async (req,res) => {
    if(fault==='blocked-403')req.headers.authorization='Bearer '+tokenForOtherVault;
    if(fault==='bad-problem'||fault==='unknown-code'){
      const end=res.end.bind(res);
      res.end=body=>{
        assert.equal(res.statusCode,410);
        const value=body.toString();
        // Same byte count as the real response to preserve Content-Length.
        return end(fault==='bad-problem'?'!'+value.slice(1):value.replaceAll('cursor_expired','cursor_unknown'));
      };
    }
    if (!await sync.handle(req,res)) { res.writeHead(404); res.end(); }
  });
  server.listen(port,'127.0.0.1');
  await once(server,'listening');
}

function readLocal(file, sql) {
  const database = new DatabaseSync(file,{readOnly:true});
  try { return database.prepare(sql).get(); }
  finally { database.close(); }
}
