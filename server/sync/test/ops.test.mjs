import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {once} from 'node:events';
import {test} from 'node:test';
import {createSyncHandler} from '../handler.mjs';
import {reviewUpgrade} from '../upgrade-policy.mjs';

const uid=n=>'00000000-0000-4000-8000-'+String(n).padStart(12,'0');
const vault=uid(1),device=uid(2), changes=`/sync/v1/vaults/${vault}/changes`;
const auth=()=>({vault,device,expiresAt:600_000,rights:['read','write','ack'],keyEpoch:1});
async function fixture(t,opts={}) {
  const sync=createSyncHandler({enabled:true,verifyDevice:auth,now:()=>0,...opts});
  const srv=createServer(async (req,res)=>{
    if (!await sync.handle(req,res)) {res.writeHead(404);res.end();}
  });
  srv.listen(0,'127.0.0.1'); await once(srv,'listening');
  t.after(async()=>{ await new Promise(resolve=>srv.close(resolve)); sync.close();});
  const request=(path,body) => fetch('http://127.0.0.1:'+srv.address().port+path,{
    method:body?'POST':'GET',headers:{Authorization:'Bearer synthetic_fixture',
      'X-SecurePassword-Client-Version':'1.2.0','Idempotency-Key':uid(10),'Content-Type':'application/json'},
    body:body ? JSON.stringify(body):undefined});
  return {request,closeDb:sync.close};
}
const batch={schemaVersion:1,changes:[{operationId:uid(3),recordId:uid(4),revisionId:uid(5),
  parentRevisions:[],keyEpoch:1,envelope:'Zml4dHVyZQ'}]};

test('liveness does not expose storage state; readiness and writes fail closed on reserve and recover',async t=>{
  let bytes=8;
  const reports=[];
  const {request}=await fixture(t,{minimumFreeBytes:8,getFreeBytes:()=>bytes,reportStatus:item=>reports.push(item)});
  assert.deepEqual(await (await request('/sync/v1/health')).json(),{ok:true});
  assert.equal((await request('/sync/v1/readiness')).status,200);
  bytes=7;
  assert.equal((await request('/sync/v1/readiness')).status,503);
  assert.equal((await request(changes,batch)).status,503);
  assert.deepEqual((await (await request(changes)).json()).changes,[]);
  assert.deepEqual(await (await request('/sync/v1/health')).json(),{ok:true});
  assert.deepEqual(reports,[{status:503,code:'temporarily_unavailable'},{status:503,code:'temporarily_unavailable'}]);
  bytes=8;
  assert.equal((await request(changes,batch)).status,200);
});

test('unavailable database returns a generic 503 without turning off liveness',async t=>{
  const {request,closeDb}=await fixture(t);
  closeDb();
  assert.equal((await request('/sync/v1/readiness')).status,503);
  const failed=await request(changes,batch);
  assert.equal(failed.status,503);
  assert.deepEqual(await failed.json(),{type:'about:blank',status:503,
      code:'temporarily_unavailable',title:'temporarily_unavailable'});
  assert.equal((await request('/sync/v1/health')).status,200);
});

test('event quota rolls back the entire batch',async t=>{
  const {request}=await fixture(t,{maxEvents:1});
  assert.equal((await request(changes,{...batch,changes:[batch.changes[0],{...batch.changes[0],
    operationId:uid(6),revisionId:uid(7)}]})).status,503);
  assert.deepEqual((await (await request(changes)).json()).changes,[]);
  assert.equal((await request(changes,batch)).status,200);
});

test('operator approval and fresh checked backup gate upgrade and safe rollback',()=>{
  const base={mode:'upgrade',approved:true,writesPaused:true,from:'1.2.0',to:'1.3.0',now:1_000_000,
    backup:{verified:true,digest:'a'.repeat(64),createdFrom:'1.2.0',checkedAt:900_000}};
  assert.equal(reviewUpgrade(base),'eligible_for_operator');
  assert.equal(reviewUpgrade({...base,approved:false}),'operator_action_required');
  assert.equal(reviewUpgrade({...base,backup:null}),'verified_backup_required');
  assert.equal(reviewUpgrade({...base,to:'1.2.0'}),'invalid_transition');
  const rollback={...base,mode:'rollback',from:'1.3.0',to:'1.2.0',
    backup:{...base.backup,createdFrom:'1.3.0'}};
  assert.equal(reviewUpgrade(rollback),'eligible_for_operator');
  assert.equal(reviewUpgrade({...rollback,acceptedNewWrites:true}),'reconciliation_required');
});
