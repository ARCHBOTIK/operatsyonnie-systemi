import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { openDeviceAuthority } from '../device-access.mjs';
import { createSyncHandler } from '../handler.mjs';

const id = n => '00000000-0000-4000-8000-' + String(n).padStart(12,'0');
const vault = id(1), otherVault = id(2), device = id(3);

test('tokens are TTL-bound and never grant more than registered rights',t=>{
  let instant = 1000;
  const auth = openDeviceAuthority({now:()=>instant});
  t.after(auth.close);
  auth.registerVerifiedDevice(vault,device,{rights:['read'],keyEpoch:4});
  assert.throws(()=>auth.mintForVerifiedDevice(vault,device,{rights:['write']}),/scope/);
  assert.throws(()=>auth.mintForVerifiedDevice(otherVault,device,{rights:['read']}),/scope/);
  assert.throws(()=>auth.mintForVerifiedDevice(vault,device,{rights:['admin']}),/rights/);
  const a = auth.mintForVerifiedDevice(vault,device,{rights:['read'],ttlMs:1000});
  const b = auth.mintForVerifiedDevice(vault,device,{rights:['read']});
  assert.notEqual(a,b);
  assert.deepEqual(auth.verifyDevice(a),{vault,device,rights:['read'],keyEpoch:4,expiresAt:2000});
  instant = 2000;
  assert.equal(auth.verifyDevice(a),null);
  assert.deepEqual(auth.verifyDevice(b).rights,['read']);
});

test('a restarted authority rejects credentials while the clock is behind its last observation',t=>{
  const dir=mkdtempSync(join(tmpdir(),'sp-credential-clock-'));
  const database=join(dir,'authority.sqlite');
  let instant=1000;
  const now=()=>instant;
  let auth=openDeviceAuthority({database,now});
  t.after(()=>{auth.close();rmSync(dir,{recursive:true,force:true});});
  auth.registerVerifiedDevice(vault,device,{rights:['read'],keyEpoch:4});
  const short=auth.mintForVerifiedDevice(vault,device,{rights:['read'],ttlMs:1000});
  const long=auth.mintForVerifiedDevice(vault,device,{rights:['read'],ttlMs:4000});
  instant=2000;
  assert.equal(auth.verifyDevice(short),null);
  auth.close();

  instant=1500;
  auth=openDeviceAuthority({database,now});
  assert.equal(auth.verifyDevice(short),null);
  assert.equal(auth.verifyDevice(long),null);
  assert.throws(()=>auth.mintForVerifiedDevice(vault,device,{rights:['read']}),/clock unavailable/);
  instant=2000;
  assert.equal(auth.verifyDevice(short),null);
  assert.equal(auth.verifyDevice(long)?.keyEpoch,4);
  assert.ok(auth.mintForVerifiedDevice(vault,device,{rights:['read']}));
});

test('revocation invalidates all tokens and cannot reactivate the same identity',t=>{
  const auth = openDeviceAuthority({now:()=>0});
  t.after(auth.close);
  auth.registerVerifiedDevice(vault,device,{rights:['read','write'],keyEpoch:1});
  const read = auth.mintForVerifiedDevice(vault,device,{rights:['read']});
  const write = auth.mintForVerifiedDevice(vault,device,{rights:['write']});
  assert.equal(auth.revokeDevice(vault,device),true);
  assert.equal(auth.revokeDevice(vault,device),false);
  assert.equal(auth.verifyDevice(read),null);
  assert.equal(auth.verifyDevice(write),null);
  assert.throws(()=>auth.registerVerifiedDevice(vault,device,{rights:['read'],keyEpoch:2}),/allocated/);
  assert.throws(()=>auth.mintForVerifiedDevice(vault,device,{rights:['read']}),/scope/);
});

test('HTTP isolates scopes, revokes on next request, and limits unverifiable requests without logging secrets',async t=>{
  const auth = openDeviceAuthority({now:()=>0});
  const reports = [];
  auth.registerVerifiedDevice(vault,device,{rights:['read','ack'],keyEpoch:1});
  const token = auth.mintForVerifiedDevice(vault,device,{rights:['read']});
  const sync = createSyncHandler({enabled:true,verifyDevice:auth.verifyDevice,now:()=>0,preAuthLimit:4,
    reportStatus:item=>reports.push(item)});
  const server = createServer(async(req,res)=>{
    if (!await sync.handle(req,res)) {res.writeHead(404);res.end();}
  });
  await new Promise((resolve,reject)=>{
    server.once('error',reject); server.listen(0,'127.0.0.1',resolve);
  });
  t.after(async()=>{ await new Promise(resolve=>server.close(resolve)); sync.close(); auth.close(); });
  const url = `http://127.0.0.1:${server.address().port}`;
  const request = (target,credential,seq) => fetch(url+`/sync/v1/vaults/${target}/changes`,
    {headers:{Authorization:'Bearer '+credential,'X-SecurePassword-Client-Version':'1.2.0',
      'X-Forwarded-For':`192.0.2.${seq}`}});
  assert.equal((await request(vault,token,1)).status,200);
  assert.equal((await request(otherVault,token,2)).status,403);
  auth.revokeDevice(vault,device);
  assert.equal((await request(vault,token,3)).status,401);
  assert.equal((await request(vault,'synthetic_unknown',4)).status,401);
  assert.equal((await request(vault,'synthetic_other',5)).status,429);
  assert.deepEqual(reports.map(item=>item.status),[403,401,401,429]);
  assert.ok(reports.every(item=>Object.keys(item).sort().join(',')==='code,status'));
  assert.doesNotMatch(JSON.stringify(reports),/synthetic|192\.0\.2/);
});
