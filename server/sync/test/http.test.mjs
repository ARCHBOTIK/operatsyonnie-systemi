import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { test } from 'node:test';
import { createSyncHandler } from '../handler.mjs';

const id = n => '00000000-0000-4000-8000-' + n.toString(16).padStart(12,'0');
const vault = id(1), otherVault = id(2), device = id(3);
const changes = `/sync/v1/vaults/${vault}/changes`;
const ack = `/sync/v1/vaults/${vault}/acknowledgements`;
const defaultAuth = {
  test_write:{vault,device,keyEpoch:1,expiresAt:600_000,rights:['read','write','ack']},
  test_read:{vault,device:id(4),keyEpoch:1,expiresAt:600_000,rights:['read','ack']},
  test_expired:{vault,device,keyEpoch:1,expiresAt:0,rights:['read','write']},
  test_other:{vault:otherVault,device:id(5),keyEpoch:1,expiresAt:600_000,rights:['read']},
};
const nonceFixture = Buffer.from('synthetic opaque fixture').toString('base64url');
function mutation(n, extras={}) {
  return {operationId:id(100+n),recordId:id(20_000+n),revisionId:id(40_000+n),
    parentRevisions:[],keyEpoch:1,envelope:nonceFixture,...extras};
}

async function setup(t, config={}) {
  const sync = createSyncHandler({enabled:true, now:()=>0,verifyDevice: token=>defaultAuth[token], ...config});
  const server = createServer(async (req,res)=>{
    if (!await sync.handle(req,res)) { res.writeHead(404); res.end(); }
  });
  await new Promise((resolve,reject) => {
    server.once('error',reject); server.listen(0,'127.0.0.1',resolve);
  });
  t.after(async () => { await new Promise(resolve=>server.close(resolve)); sync.close(); });
  const url = `http://127.0.0.1:${server.address().port}`;
  return async (path, {token='test_write', data, batch=1, headers={}, raw}={}) => fetch(url+path,{
    method:data===undefined && raw===undefined ? 'GET':'POST',
    headers:{'X-SecurePassword-Client-Version':'1.2.0',
      ...(token?{Authorization:'Bearer '+token}:{}),
      ...(data===undefined && raw===undefined?{}:{'Content-Type':'application/json','Idempotency-Key':id(batch)}),...headers},
    body:raw ?? (data===undefined?undefined:JSON.stringify(data)),
  });
}

test('disabled by default and separate from admin or ordinary relay',async t=>{
  assert.throws(()=>createSyncHandler({enabled:true}),/verifier/);
  const api=await setup(t,{enabled:false});
  assert.equal((await api(changes)).status,404);
  assert.equal((await api('/api/v1/admin/status')).status,404);
});

test('missing or expired credentials and cross-vault or read-only requests are denied',async t=>{
  const api=await setup(t);
  assert.equal((await api(changes,{token:null})).status,401);
  assert.equal((await api(changes,{token:'test_missing'})).status,401);
  assert.equal((await api(changes,{token:'test_expired'})).status,401);
  assert.equal((await api('/api/v1/admin/status')).status,404);
  assert.equal((await api(changes,{token:'test_other'})).status,403);
  assert.equal((await api(changes,{token:'test_read',data:{schemaVersion:1,changes:[mutation(1)]}})).status,403);
  assert.equal((await api(changes,{headers:{'X-SecurePassword-Client-Version':'1.0.0'}})).status,426);
});

test('batch idempotence; rejects unauthorized fields; validates body and no partial writes',async t=>{
  const api=await setup(t);
  const rejected=await api(changes,{data:{schemaVersion:1,changes:[mutation(1), mutation(2,{title:'PRIVATE_MARKER'})]}});
  assert.equal(rejected.status,400);
  assert.doesNotMatch(await rejected.text(),/PRIVATE_MARKER/);
  assert.equal((await (await api(changes)).json()).changes.length,0);
  const make=items=>({schemaVersion:1,changes:items});
  const good=await (await api(changes,{data:make([mutation(1)])})).json();
  assert.deepEqual(await (await api(changes,{data:make([mutation(1)])})).json(),good);
  assert.equal((await api(changes,{data:make([mutation(2)])})).status,409);
  assert.equal((await api(changes,{batch:2,data:make([mutation(1)])})).status,200);
  assert.equal((await api(changes,{batch:3,data:make([mutation(2,{keyEpoch:2})])})).status,409);
  assert.equal((await api(changes,{raw:'x'.repeat(4*1024*1024+1)})).status,413);
  assert.equal((await (await api(changes)).json()).changes.length,1);
});

test('exact page replay, acknowledged window, scoped ETag/cursor and next incremental page',async t=>{
  const api=await setup(t);
  await (await api(changes,{data:{schemaVersion:1,changes:[mutation(1),mutation(2)]}})).text();
  const first=await (await api(changes+'?limit=1',{token:'test_read'})).json();
  const after=changes+`?cursor=${first.cursor}&limit=1`;
  const response=await api(after,{token:'test_read'});
  const next=await response.json();
  assert.equal(next.hasMore,false);
  await (await api(changes,{batch:2,data:{schemaVersion:1,changes:[mutation(3)]}})).text();
  assert.deepEqual(await (await api(after,{token:'test_read'})).json(),next);
  assert.equal((await api(after,{token:'test_read',headers:{'If-None-Match':response.headers.get('etag')}})).status,304);
  assert.equal((await api(after)).status,410);
  assert.equal((await api(ack,{token:'test_read',data:{cursor:next.cursor}})).status,204);
  assert.equal((await api(ack,{token:'test_read',data:{cursor:next.cursor}})).status,204);
  assert.equal((await api(ack,{token:'test_read',data:{cursor:first.cursor}})).status,409);
  assert.deepEqual((await (await api(changes,{token:'test_read'})).json()).changes,[mutation(3)]);
});

test('device rights lost while body is read cannot commit', async t=>{
  let lookups = 0;
  const api = await setup(t,{verifyDevice: token =>
    token === 'test_write' && ++lookups > 1 ? null : defaultAuth[token]});
  const response = await api(changes,{data:{schemaVersion:1,changes:[mutation(1)]}});
  assert.equal(response.status,401);
  assert.deepEqual((await (await api(changes,{token:'test_read'})).json()).changes,[]);
});

test('a continuation and a new acknowledgement require the original epoch', async t=>{
  let keyEpoch=1;
  const api=await setup(t,{verifyDevice: token=>token==='test_write' ? {...defaultAuth.test_write,keyEpoch} : null});
  assert.equal((await api(changes,{data:{schemaVersion:1,changes:[mutation(1)]}})).status,200);
  const {cursor}=await (await api(changes)).json();
  keyEpoch=2;
  assert.equal((await api(changes+'?cursor='+cursor)).status,410);
  assert.equal((await api(ack,{data:{cursor}})).status,410);
});

test('authorized rate limit emits Retry-After',async t=>{
  let instant=0;
  const api=await setup(t,{rateLimit:1,now:()=>instant});
  assert.equal((await api(changes)).status,200);
  instant=1000;
  const denied=await api(changes);
  assert.equal(denied.status,429);
  assert.equal(denied.headers.get('retry-after'),'59');
  instant=60_000;
  assert.equal((await api(changes)).status,200);
});

test('10000 changes across loopback pages in sequence',async t=>{
  const api=await setup(t);
  const start=performance.now();
  for(let n=0;n<100;n++){
    const response=await api(changes,{batch:1000+n,data:{schemaVersion:1,
      changes:Array.from({length:100},(_,j)=>mutation(n*100+j))}});
    assert.equal(response.status,200); await response.json();
  }
  let last, more=true, n=0;
  while(more){
    const path=changes+'?limit=100'+(last?`&cursor=${last}`:'');
    const page=await (await api(path,{token:'test_read'})).json();
    for(const entry of page.changes) assert.equal(entry.operationId,mutation(n++).operationId);
    last=page.cursor; more=page.hasMore;
  }
  assert.equal(n,10000);
  assert.equal((await api(ack,{token:'test_read',data:{cursor:last}})).status,204);
  t.diagnostic(`10000 loopback push+pull+ack ms: ${Math.round(performance.now()-start)}`);
});
