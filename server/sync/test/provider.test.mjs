import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { mkdtempSync, rmSync, symlinkSync, mkdirSync } from 'node:fs';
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
  t.after(()=>rmSync(root,{recursive:true,force:true}));
  return root;
};
async function setup(t, config) {
  const profile=openProviderProfile(config);
  for (const v of [vault,otherVault])
    profile.authority.registerVerifiedDevice(v,device,{rights:['read','write'],keyEpoch:1});
  const token=profile.authority.mintForVerifiedDevice(vault,device,{rights:['read','write']});
  const server=createServer(async (req,res)=>{
    if (!await profile.handle(req,res)) {res.writeHead(404);res.end();}
  });
  await new Promise((ok,err)=>{server.once('error',err);server.listen(0,'127.0.0.1',ok);});
  const close=async ()=>{await new Promise(ok=>server.close(ok));profile.close();};
  t.after(close);
  return {token, request:(url, {as=token, mutation, batch=5, headers={}}={})=>fetch(
    `http://127.0.0.1:${server.address().port}`+url,{
      method:mutation?'POST':'GET', redirect:'error',
      headers:{'X-SecurePassword-Client-Version':'1.2.0',Authorization:'Bearer '+as,
        ...(mutation?{'Content-Type':'application/json','Idempotency-Key':id(batch)}:{}),...headers},
      body:mutation?JSON.stringify({schemaVersion:1,changes:[mutation]}):undefined
    })};
}

test('same Sync API transports identical opaque envelopes for both providers',async t=>{
  const root=local(t);
  const localProfile=await setup(t,{root,provider:'self-hosted',tenant:'same-id'});
  const managed=await setup(t,{root,provider:'managed',tenant:'same-id'});
  const mutation=row(1);
  for (const service of [localProfile,managed]) {
    assert.equal((await service.request(path(vault),{mutation})).status,200);
    assert.deepEqual((await (await service.request(path(vault))).json()).changes,[mutation]);
  }
  assert.equal((await managed.request(path(vault),{as:localProfile.token})).status,401);
  assert.equal((await localProfile.request(path(vault),{as:managed.token})).status,401);
});
test('separate managed tenants refuse other tokens, cursors and vaults despite identical UUIDs',async t=>{
  const root=local(t);
  const a=await setup(t,{root,provider:'managed',tenant:'alice',maxEvents:1});
  const b=await setup(t,{root,provider:'managed',tenant:'bob',maxEvents:2});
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
test('no implicit provider, unsafe name, invalid quota or redirected profile directory',t=>{
  const root=local(t);
  assert.throws(()=>openProviderProfile({root,tenant:'a'}),/explicit/);
  assert.throws(()=>openProviderProfile({root,provider:'managed',tenant:'../a'}),/explicit/);
  assert.throws(()=>openProviderProfile({root,provider:'managed',tenant:'a',maxEvents:0}),/explicit/);
  mkdirSync(join(root,'managed'));
  symlinkSync(root,join(root,'managed','redirected'),'dir');
  assert.throws(()=>openProviderProfile({root,provider:'managed',tenant:'redirected'}),/redirected/);
  mkdirSync(join(root,'managed','existing'));
  symlinkSync(join(root,'managed','absent-db'),join(root,'managed','existing','sync.sqlite'));
  assert.throws(()=>openProviderProfile({root,provider:'managed',tenant:'existing'}),/redirected/);
});
