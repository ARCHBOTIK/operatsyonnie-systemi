import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { mkdtempSync, rmSync, symlinkSync, mkdirSync, writeFileSync, linkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { randomBytes } from 'node:crypto';
import { openProviderProfile } from '../provider-profile.mjs';

const id=n=>'00000000-0000-4000-8000-'+n.toString(16).padStart(12,'0');
const vault=id(1), otherVault=id(2), device=id(3);
const path=v=>`/sync/v1/vaults/${v}/changes`;
const row=n=>({operationId:id(100+n),revisionId:id(200+n),recordId:id(300+n),
  parentRevisions:[],keyEpoch:1,envelope:randomBytes(72).toString('base64url')});
const local= t=>{
  const root=mkdtempSync(join(tmpdir(),'sp-provider-'));
  const close=[];
  t.after(async()=>{
    for (const stop of close) await stop();
    rmSync(root,{recursive:true,force:true});
  });
  return {root, start:config=>setup({root,...config},stop=>close.push(stop))};
};
async function setup(config, onClose) {
  const profile=openProviderProfile(config);
  const server=createServer(async (req,res)=>{
    if (!await profile.handle(req,res)) {res.writeHead(404);res.end();}
  });
  onClose(async()=>{
    try {await new Promise(ok=>server.close(ok));}
    finally {profile.close();}
  });
  for (const v of [vault,otherVault])
    profile.authority.registerVerifiedDevice(v,device,{rights:['read','write'],keyEpoch:1});
  const token=profile.authority.mintForVerifiedDevice(vault,device,{rights:['read','write']});
  await new Promise((ok,err)=>{server.once('error',err);server.listen(0,'127.0.0.1',ok);});
  return {token, authority:profile.authority, request:(url, {as=token, mutation, batch=5, headers={}}={})=>fetch(
    `http://127.0.0.1:${server.address().port}`+url,{
      method:mutation?'POST':'GET', redirect:'error',
      headers:{'X-SecurePassword-Client-Version':'1.2.0',Authorization:'Bearer '+as,
        ...(mutation?{'Content-Type':'application/json','Idempotency-Key':id(batch)}:{}),...headers},
      body:mutation?JSON.stringify({schemaVersion:1,changes:[mutation]}):undefined
    })};
}

test('same Sync API transports identical opaque envelopes for both providers',async t=>{
  const fixture=local(t);
  const localProfile=await fixture.start({provider:'self-hosted',tenant:'same-id'});
  const managed=await fixture.start({provider:'managed',tenant:'same-id'});
  const mutation=row(1);
  for (const service of [localProfile,managed]) {
    assert.equal((await service.request(path(vault),{mutation})).status,200);
    assert.deepEqual((await (await service.request(path(vault))).json()).changes,[mutation]);
  }
  assert.equal((await managed.request(path(vault),{as:localProfile.token})).status,401);
  assert.equal((await localProfile.request(path(vault),{as:managed.token})).status,401);
});
test('separate managed tenants refuse other tokens, cursors and vaults despite identical UUIDs',async t=>{
  const fixture=local(t);
  const a=await fixture.start({provider:'managed',tenant:'alice',maxEvents:1});
  const b=await fixture.start({provider:'managed',tenant:'bob',maxEvents:2});
  const mutation=row(1);
  assert.equal((await a.request(path(vault),{mutation})).status,200);
  assert.equal((await a.request(path(vault),{mutation:row(2),batch:6})).status,503);
  assert.equal((await b.request(path(vault),{mutation:row(3)})).status,200);
  assert.equal((await b.request(path(vault),{mutation:row(4),batch:6})).status,200);
  assert.equal((await b.request(path(vault),{as:a.token,headers:{'X-Tenant':'alice'}})).status,401);
  assert.equal((await b.request(path(otherVault))).status,403);
  const page=await (await a.request(path(vault))).json();
  assert.equal((await b.request(path(vault)+'?cursor='+page.cursor)).status,410);
  assert.deepEqual(page.changes,[mutation]);
  assert.equal((await b.request('/api/v1/admin/status')).status,404);
});
test('pull windows include only the device epoch and ignore writes to other epochs',async t=>{
  const service=await local(t).start({provider:'self-hosted',tenant:'epochs'});
  const nextDevice=id(4);
  const rights=['read','write'];
  service.authority.registerVerifiedDevice(vault,nextDevice,{rights,keyEpoch:2});
  const nextToken=service.authority.mintForVerifiedDevice(vault,nextDevice,{rights});
  const changes=path(vault);
  const firstOld=row(1), firstNew={...row(2),keyEpoch:2}, secondOld=row(3), secondNew={...row(4),keyEpoch:2};
  assert.equal((await service.request(changes,{mutation:firstOld,batch:10})).status,200);
  assert.equal((await service.request(changes,{as:nextToken,mutation:firstNew,batch:11})).status,200);
  assert.equal((await service.request(changes,{mutation:secondOld,batch:12})).status,200);
  assert.equal((await service.request(changes,{as:nextToken,mutation:secondNew,batch:13})).status,200);

  const first=await service.request(changes+'?limit=1',{as:nextToken});
  assert.equal(first.status,200);
  const firstPage=await first.json();
  assert.deepEqual(firstPage.changes,[firstNew]);
  assert.equal(firstPage.hasMore,true);
  assert.equal((await service.request(changes,{as:nextToken,mutation:row(5),batch:20})).status,409);
  const thirdOld=row(6);
  assert.equal((await service.request(changes,{mutation:thirdOld,batch:21})).status,200);
  const unchanged=await service.request(changes+'?limit=1',{
    as:nextToken,headers:{'If-None-Match':first.headers.get('etag')},
  });
  assert.equal(unchanged.status,304);
  const continuation=changes+'?limit=1&cursor='+firstPage.cursor;
  const lastPage=await (await service.request(continuation,{as:nextToken})).json();
  assert.deepEqual(lastPage.changes,[secondNew]);
  assert.equal(lastPage.hasMore,false);
  assert.deepEqual((await (await service.request(changes)).json()).changes,[firstOld,secondOld,thirdOld]);

  service.authority.revokeDevice(vault,nextDevice);
  assert.equal((await service.request(continuation,{as:nextToken})).status,401);
});

test('no implicit provider, unsafe name, invalid quota or redirected profile directory',t=>{
  const {root}=local(t);
  assert.throws(()=>openProviderProfile({root,tenant:'a'}),/explicit/);
  assert.throws(()=>openProviderProfile({root,provider:'managed',tenant:'../a'}),/explicit/);
  assert.throws(()=>openProviderProfile({root,provider:'managed',tenant:'a',maxEvents:0}),/explicit/);
  mkdirSync(join(root,'managed'));
  symlinkSync(root,join(root,'managed','redirected'),process.platform==='win32'?'junction':'dir');
  assert.throws(()=>openProviderProfile({root,provider:'managed',tenant:'redirected'}),/redirected/);
  mkdirSync(join(root,'managed','existing'));
  if (process.platform==='win32') {
    // File symlinks require a Windows privilege. A hard-linked database must
    // also be rejected, and can be created by an ordinary test account.
    writeFileSync(join(root,'shared-db'),'synthetic');
    linkSync(join(root,'shared-db'),join(root,'managed','existing','sync.sqlite'));
  } else {
    symlinkSync(join(root,'managed','absent-db'),join(root,'managed','existing','sync.sqlite'));
  }
  assert.throws(()=>openProviderProfile({root,provider:'managed',tenant:'existing'}),/redirected/);
});
