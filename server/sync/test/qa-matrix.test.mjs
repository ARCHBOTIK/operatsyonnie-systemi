import assert from 'node:assert/strict';
import {test} from 'node:test';
import {createServer} from 'node:http';
import {openDeviceAuthority} from '../device-access.mjs';
import {createSyncHandler} from '../handler.mjs';

const id=n=>'00000000-0000-4000-8000-'+n.toString(16).padStart(12,'0');
const vault=id(1),writer=id(2),reader=id(3);
const path=`/sync/v1/vaults/${vault}/changes`;
const body=n=>({operationId:id(100+n),recordId:id(20_000+n),revisionId:id(40_000+n),
  parentRevisions:[],keyEpoch:1,envelope:Buffer.from('synthetic opaque fixture matrix').toString('base64url')});
async function createFixture(t) {
  const authority=openDeviceAuthority();
  for(const [device,rights] of [[writer,['read','write']],[reader,['read','write']]])
    authority.registerVerifiedDevice(vault,device,{rights,keyEpoch:1});
  const auth={
    first:authority.mintForVerifiedDevice(vault,writer,{rights:['read','write']}),
    second:authority.mintForVerifiedDevice(vault,reader,{rights:['read','write']})
  };
  const sync=createSyncHandler({enabled:true,verifyDevice:authority.verifyDevice});
  const server=createServer(async(req,res)=>{if(!await sync.handle(req,res)){res.writeHead(404);res.end();}});
  await new Promise((ok,err)=>{server.once('error',err);server.listen(0,'127.0.0.1',ok);});
  t.after(async()=>{await new Promise(ok=>server.close(ok));sync.close();authority.close();});
  const url=`http://127.0.0.1:${server.address().port}`;
  return { revoke:()=>authority.revokeDevice(vault,reader),
    call: (who, suffix='',batch=null, key=1)=>fetch(url+path+suffix,{
      method:batch?'POST':'GET',headers:{
        Authorization:'Bearer '+auth[who],'X-SecurePassword-Client-Version':'1.2.0',
        ...(batch?{'Content-Type':'application/json','Idempotency-Key':id(100_000+key)}:{})
      },body:batch?JSON.stringify({schemaVersion:1,changes:batch}):undefined
    })};
}

for(const count of [0,1,1000,5000,10000])test(`matrix ${count}: distinct test devices observe exact revisions on loopback`,async t=>{
  const f=await createFixture(t);
  const cpu=process.cpuUsage();
  const started=performance.now();
  for(let offset=0;offset<count;offset+=100){
    const changes=Array.from({length:Math.min(count-offset,100)},(_,n)=>body(n+offset));
    const r=await f.call('first','',changes,offset);
    assert.equal(r.status,200);assert.equal((await r.json()).acceptedOperationIds.length,changes.length);
  }
  let seen=0,cursor=null,remaining=true;
  while(remaining){
    const r=await f.call('second',`?limit=100${cursor?'&cursor='+cursor:''}`);
    assert.equal(r.status,200);
    const page=await r.json();
    for(const entry of page.changes)assert.deepEqual(entry,body(seen++));
    remaining=page.hasMore;
    cursor=page.cursor;
  }
  assert.equal(seen,count);
  const used=process.cpuUsage(cpu);
  t.diagnostic('PERF '+JSON.stringify({rows:count, elapsedMs:performance.now()-started,
    cpuMs:(used.user+used.system)/1000, processPeakRssKiB:process.resourceUsage().maxRSS}));
});
test('two fixture identities see competing revisions; revoked identity then has no read or write access',async t=>{
  const f=await createFixture(t);
  const base=body(1);
  const first={...body(2),recordId:base.recordId,parentRevisions:[base.revisionId]};
  const second={...body(3),recordId:base.recordId,parentRevisions:[base.revisionId]};
  assert.equal((await f.call('first','',[base],1)).status,200);
  const responses=await Promise.all([f.call('first','',[first],2),f.call('second','',[second],3)]);
  for(const r of responses) assert.equal(r.status,200);
  const received=(await (await f.call('second')).json()).changes;
  assert.equal(received.length,3);
  assert.deepEqual(new Set(received.map(x=>x.revisionId)),new Set([base,first,second].map(x=>x.revisionId)));
  assert.equal(f.revoke(),true);
  assert.equal((await f.call('second')).status,401);
  assert.equal((await f.call('second','',[body(4)],4)).status,401);
  assert.equal((await f.call('first')).status,200);
});
