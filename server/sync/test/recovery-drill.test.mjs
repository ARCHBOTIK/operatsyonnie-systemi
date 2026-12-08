import assert from 'node:assert/strict';
import {test} from 'node:test';
import {fork} from 'node:child_process';
import {once} from 'node:events';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';

const id=n=>'00000000-0000-4000-8000-'+n.toString(16).padStart(12,'0');
const path=`/sync/v1/vaults/${id(1)}/changes`;
const row=n=>({operationId:id(100+n),recordId:id(200+n),revisionId:id(300+n),parentRevisions:[],
  keyEpoch:1,envelope:Buffer.from('synthetic fixed recovery fixture').toString('base64url')});
const fixtures=new WeakMap();
async function start(t,pathToDb,mode) {
  const child=fork(new URL('../test-fixtures/recovery-child.mjs',import.meta.url),[pathToDb,mode],{stdio:['ignore','ignore','pipe','ipc']});
  let stderr='';
  child.stderr.setEncoding('utf8');
  child.stderr.on('data',data=>{stderr=(stderr+data).slice(-2000);});
  const exit=once(child,'exit');
  const stop=async()=>{
    if(child.exitCode!==null||child.signalCode!==null)return;
    const timeout=setTimeout(()=>child.kill('SIGKILL'),1500);
    try { if(child.connected) child.send('stop'); await exit; } finally {clearTimeout(timeout);}
  };
  fixtures.get(t).push(stop);
  let deadline;
  const ready=await Promise.race([
    once(child,'message'),
    exit.then(([code])=>{throw new Error(`fixture exited ${code}: ${stderr}`);}),
    new Promise((_,reject)=>{deadline=setTimeout(()=>reject(new Error('Fixture did not become ready.')),3000);})
  ]).finally(()=>clearTimeout(deadline));
  assert.ok(Number.isInteger(ready[0].port));
  const url=`http://127.0.0.1:${ready[0].port}`;
  return {stop,exit, call:(batch=null,key=1)=>fetch(url+path,{
    method:batch?'POST':'GET',signal:AbortSignal.timeout(3000),
    headers:{Authorization:'Bearer fixture','X-SecurePassword-Client-Version':'1.2.0',
      ...(batch?{'Content-Type':'application/json','Idempotency-Key':id(1000+key)}:{})},
    body:batch?JSON.stringify({schemaVersion:1,changes:batch}):undefined
  })};
}
function database(t) {
  const temp=mkdtempSync(join(tmpdir(),'sp-recovery-'));
  const stops=[];
  fixtures.set(t,stops);
  // after hooks run in registration order. Close every child before removing
  // its SQLite directory; Windows refuses to delete an open database.
  t.after(async()=>{
    try { await Promise.all(stops.map(stop=>stop())); }
    finally { rmSync(temp,{recursive:true,force:true}); }
  });
  return join(temp,'fixture.sqlite');
}

test('actual process exit before commit leaves previously accepted rows unchanged', {timeout:8000},async t=>{
  const db=database(t);
  let service=await start(t,db,'normal');
  assert.equal((await service.call([row(1)])).status,200);
  await service.stop();
  service=await start(t,db,'before-push');
  await assert.rejects(service.call([row(2)],2));
  assert.equal((await service.exit)[0],78);
  service=await start(t,db,'normal');
  assert.deepEqual((await (await service.call()).json()).changes,[row(1)]);
  assert.equal((await service.call([row(2)],2)).status,200);
  assert.deepEqual((await (await service.call()).json()).changes,[row(1),row(2)]);
});
test('process exits after durable commit but before sending receipt; replay is exactly once', {timeout:8000},async t=>{
  const db=database(t);
  let service=await start(t,db,'after-commit');
  await assert.rejects(service.call([row(1)],3));
  assert.equal((await service.exit)[0],79);
  service=await start(t,db,'normal');
  assert.deepEqual((await (await service.call()).json()).changes,[row(1)]);
  const retry=await service.call([row(1)],3);
  assert.equal(retry.status,200);
  assert.deepEqual((await retry.json()).acceptedOperationIds,[row(1).operationId]);
  assert.deepEqual((await (await service.call()).json()).changes,[row(1)]);
});
test('truncated pull does not complete decoding and confirmed data is recoverable after reconnect', {timeout:8000},async t=>{
  const db=database(t);
  let service=await start(t,db,'normal');
  assert.equal((await service.call([row(1),row(2)])).status,200);
  await service.stop();
  service=await start(t,db,'partial-pull');
  const partial=await service.call();
  assert.equal(partial.status,200);
  await assert.rejects(partial.json());
  await service.stop();
  service=await start(t,db,'normal');
  assert.deepEqual((await (await service.call()).json()).changes,[row(1),row(2)]);
});
test('injected low free space cannot accept new writes and existing committed changes survive', {timeout:8000},async t=>{
  const db=database(t);
  let service=await start(t,db,'normal');
  assert.equal((await service.call([row(1)])).status,200);
  await service.stop();
  service=await start(t,db,'low-free');
  const rejected=await service.call([row(2)],2);
  assert.equal(rejected.status,503);
  await service.stop();
  service=await start(t,db,'normal');
  assert.deepEqual((await (await service.call()).json()).changes,[row(1)]);
  assert.equal((await service.call([row(2)],2)).status,200);
});
