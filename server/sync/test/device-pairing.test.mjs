import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { openProviderProfile } from '../provider-profile.mjs';

const origin='https://localhost:38443';
const vault=randomUUID(), ownerDevice=randomUUID(), otherDevice=randomUUID();
const keys=()=>generateKeyPairSync('ec',{namedCurve:'prime256v1'});
const spki=key=>key.export({type:'spki',format:'der'}).toString('base64url');
const fingerprint=key=>createHash('sha256').update(Buffer.from(key,'base64url')).digest('hex');

function signature(key,purpose,request,owner='') {
  const data=['SecurePassword device pairing',purpose,'1',request.origin,request.vault,request.requestId,
    request.publicKey,request.challenge,String(request.expiresAt),owner].join('\n');
  return sign('sha256',Buffer.from(data,'ascii'),{key,dsaEncoding:'ieee-p1363'}).toString('base64url');
}

async function setup(t,enable=true) {
  const directory=mkdtempSync(join(tmpdir(),'sp-device-pairing-'));
  let time=2_000_000;
  const owner=keys(), receiver=keys();
  const pairing=enable?{origin,owners:[{vault,device:ownerDevice,publicKey:spki(owner.publicKey)}]}:undefined;
  const options={root:directory,provider:'self-hosted',tenant:'pairing',pairing,now:()=>time};
  let profile=openProviderProfile(options);
  for (const device of [ownerDevice,otherDevice]) profile.authority.registerVerifiedDevice(vault,device,{rights:['write','read'],keyEpoch:1});
  const ownerToken=profile.authority.mintForVerifiedDevice(vault,ownerDevice,{rights:['write']});
  const otherToken=profile.authority.mintForVerifiedDevice(vault,otherDevice,{rights:['write']});
  const server=createServer((req,res)=>profile.handle(req,res));
  await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
  t.after(async()=>{
    await new Promise(resolve=>server.close(resolve));profile.close();rmSync(directory,{recursive:true,force:true});
  });
  const addr=`http://127.0.0.1:${server.address().port}/sync/v1`;
  const call=(action,body,token,version='1.2.0')=>fetch(`${addr}/pairing/${action}`,{
    method:'POST', headers:{'Content-Type':'application/json','X-SecurePassword-Client-Version':version,
      ...(token?{Authorization:`Bearer ${token}`}:{})},body:JSON.stringify(body),
  });
  return {owner,ownerToken,otherToken,receiver,call,
    read:()=>fetch(`${addr}/vaults/${vault}/changes`,{headers:{'X-SecurePassword-Client-Version':'1.2.0'}}),
    tick:ms=>time+=ms, reopen:()=>{profile.close();profile=openProviderProfile(options);},
    revoke:()=>profile.authority.revokeDevice(vault,ownerDevice),
    start:{version:1,origin,vault,requestId:randomUUID(),publicKey:spki(receiver.publicKey)},
  };
}

test('receiver proof and owner decision persist without issuing sync access',async t=>{
  const f=await setup(t);
  const challenge=await (await f.call('challenge',f.start)).json();
  assert.deepEqual(await (await f.call('challenge',f.start)).json(),challenge);
  const {publicKey,...scope}=f.start;
  const review={...scope,fingerprint:fingerprint(publicKey)};
  assert.equal((await f.call('review',review,f.ownerToken)).status,403);
  const proof={...scope,signature:signature(f.receiver.privateKey,'receiver-proof',challenge)};
  const pending=await (await f.call('proof',proof)).json();
  assert.equal(pending.state,'pending_approval');
  assert.equal((await f.call('review',review,f.otherToken)).status,403);
  const confirmed=await (await f.call('review',review,f.ownerToken)).json();
  assert.equal(confirmed.ownerDevice,ownerDevice);
  const approval={...review,decision:'approve',signature:signature(f.owner.privateKey,'owner-approve',confirmed,ownerDevice)};
  const receipt=await (await f.call('decision',approval,f.ownerToken)).json();
  assert.deepEqual(receipt,{...pending,state:'approval_recorded'});
  f.reopen();
  assert.deepEqual(await (await f.call('proof',proof)).json(),receipt);
  assert.deepEqual(await (await f.call('decision',approval,f.ownerToken)).json(),receipt);
  assert.equal((await f.read()).status,401);
  assert.equal(f.revoke(),true);
  assert.equal((await f.call('decision',approval,f.ownerToken)).status,403);
  assert.equal((await (await f.call('proof',proof)).json()).state,'unavailable');
});

test('pairing validates version, origin, scope, keys and expiry',async t=>{
  const f=await setup(t);
  const off=await setup(t,false);
  assert.equal((await off.call('challenge',off.start)).status,404);
  assert.equal((await f.call('challenge',f.start,null,'1.2')).status,426);
  assert.equal((await f.call('challenge',{...f.start,origin:'https://elsewhere.test'})).status,400);
  const challenge=await (await f.call('challenge',f.start)).json();
  assert.equal((await f.call('challenge',{...f.start,publicKey:spki(f.owner.publicKey)})).status,403);
  const {publicKey,...scope}=f.start;
  const correct=signature(f.receiver.privateKey,'receiver-proof',challenge);
  assert.equal((await f.call('proof',{...scope,vault:randomUUID(),signature:correct})).status,403);
  assert.equal((await f.call('proof',{...scope,signature:signature(f.owner.privateKey,'receiver-proof',challenge)})).status,403);
  assert.equal((await f.call('proof',{...scope,signature:correct})).status,200);
  const review={...scope,fingerprint:fingerprint(publicKey)};
  assert.equal((await f.call('review',{...review,fingerprint:'0'.repeat(64)},f.ownerToken)).status,403);
  const confirmed=await (await f.call('review',review,f.ownerToken)).json();
  const invalidApproval={...review,decision:'approve',signature:signature(f.receiver.privateKey,'owner-approve',confirmed,ownerDevice)};
  assert.equal((await f.call('decision',invalidApproval,f.ownerToken)).status,403);
  const cancel={...review,decision:'cancel',signature:signature(f.owner.privateKey,'owner-cancel',confirmed,ownerDevice)};
  assert.equal((await (await f.call('decision',cancel,f.ownerToken)).json()).state,'unavailable');
  f.tick(300_000);
  assert.equal((await f.call('proof',{...scope,signature:correct})).status,403);
});
