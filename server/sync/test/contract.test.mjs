import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { test } from 'node:test';
import { createSyncHandler } from '../handler.mjs';

const contract=JSON.parse(await readFile(new URL('../../../documents/sync/openapi.runtime.json',import.meta.url),'utf8'));
const id=n=>'00000000-0000-4000-8000-'+String(n).padStart(12,'0');

test('local HTTP fixture implements each published method, not future enrollment or admin',async t=>{
  const vault=id(1),device=id(2);
  const base=`/sync/v1/vaults/${vault}`;
  const sync=createSyncHandler({enabled:true,now:()=>0,verifyDevice:()=>({vault,device,
    expiresAt:1000,keyEpoch:1,rights:['read','write','ack']})});
  const server=createServer(async (req,res)=>{
    if (!await sync.handle(req,res)) {res.writeHead(404);res.end();}
  });
  server.listen(0,'127.0.0.1');
  await once(server,'listening');
  t.after(async()=>{ await new Promise(resolve=>server.close(resolve)); sync.close();});
  const origin='http://127.0.0.1:'+server.address().port;
  const call=(path,body) => fetch(origin+path,{
    method:body?'POST':'GET',headers:{Authorization:'Bearer synthetic',
      'X-SecurePassword-Client-Version':'1.2.0','Idempotency-Key':id(9),'Content-Type':'application/json'},
    body:body ? JSON.stringify(body):undefined});
  const observed = new Set();
  for (const endpoint of ['capabilities','health','readiness']) {
    assert.equal((await call('/sync/v1/'+endpoint)).status,200);
    observed.add('get /sync/v1/'+endpoint);
  }
  assert.equal((await call(base+'/changes',{schemaVersion:1,changes:[
    {operationId:id(3),recordId:id(4),revisionId:id(5),keyEpoch:1,parentRevisions:[],envelope:'Zml4dHVyZQ'}
  ]})).status,200);
  observed.add('post /sync/v1/vaults/{vaultId}/changes');
  const response=await call(base+'/changes');
  assert.equal(response.status,200);
  const {cursor}=await response.json();
  observed.add('get /sync/v1/vaults/{vaultId}/changes');
  assert.equal((await call(base+'/acknowledgements',{cursor})).status,204);
  observed.add('post /sync/v1/vaults/{vaultId}/acknowledgements');
  const declared=Object.entries(contract.paths).flatMap(([path,value]) =>
    Object.keys(value).filter(key=>['get','post','patch','delete','put'].includes(key)&&!value[key]['x-enrollment-required']&&!value[key]['x-rotation-required']).map(key=>key+' '+path));
  assert.deepEqual([...observed].sort(),declared.sort());
  assert.equal((await call(base+'/devices',{})).status,404);
  assert.equal((await call('/api/v1/admin/status')).status,404);
});
