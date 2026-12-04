import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createServer } from 'node:http';
import { openWorkspaceAccess } from '../workspace-access.mjs';
import { createInviteHandler } from '../invite-handler.mjs';

const id=n=>'00000000-0000-4000-8000-'+n.toString(16).padStart(12,'0');
const vault=id(1);
const user=(n,d=100+n)=>({subject:id(n),device:id(d)});
const owner=user(2), viewer=user(3), sameUserOtherDevice=user(3,200), editor=user(4), outsider=user(5);
const identities={owner,viewer,other:sameUserOtherDevice,editor,outsider};
async function setup(t,enabled=true,recordAudit) {
  let time=0;
  const store=openWorkspaceAccess({now:()=>time});
  store.createWorkspace(owner.subject,vault,'shared');
  store.addVerifiedMember(owner.subject,vault,editor.subject,'editor');
  const handle=createInviteHandler({enabled,access:store,recordAudit,
    verifySession:req=>identities[req.headers.authorization?.replace(/^Bearer /,'')],
    verifyTarget:device=>Object.values(identities).find(x=>x.device===device)});
  const server=createServer(async(req,res)=>{
    if (!await handle(req,res)) {res.writeHead(404);res.end();}
  });
  await new Promise((ok,err)=>{server.once('error',err);server.listen(0,'127.0.0.1',ok);});
  t.after(async()=>{await new Promise(ok=>server.close(ok));store.close();});
  return {store,tick:n=>time+=n, call:(action,session,body,v=vault)=>fetch(
    `http://127.0.0.1:${server.address().port}/workspace/v1/vaults/${v}/invites/${action}`,{
      method:'POST',headers:{'Content-Type':'application/json',...(session?{Authorization:'Bearer '+session}:{})},
      body:JSON.stringify(body)
    })};
}
const invite=(target=viewer,n=10)=>({inviteId:id(n),targetDevice:target.device,role:'viewer',ttlMs:1000});

test('missing verifier and disabled handler fail closed; issue requires owner',async t=>{
  assert.throws(()=>createInviteHandler({enabled:true}),/verifier/);
  const off=await setup(t,false);
  assert.equal((await off.call('issue','owner',invite())).status,404);
  const a=await setup(t);
  assert.equal((await a.call('issue',null,invite())).status,401);
  assert.equal((await a.call('issue','editor',invite())).status,403);
  assert.equal((await a.call('issue','owner',{...invite(),role:'owner'})).status,400);
  assert.equal((await a.call('issue','owner',{...invite(),subject:viewer.subject})).status,400);
});

test('device and vault binding plus one-time parallel redemption',async t=>{
  const a=await setup(t);
  const issued=await a.call('issue','owner',invite());
  assert.equal(issued.status,201);
  assert.equal(issued.headers.get('cache-control'),'no-store');
  const {code}=await issued.json();
  assert.equal((await a.call('accept','other',{code})).status,403);
  assert.equal((await a.call('accept','outsider',{code})).status,403);
  assert.equal((await a.call('accept','viewer',{code},id(22))).status,403);
  const results=await Promise.all(Array.from({length:16},()=>a.call('accept','viewer',{code})));
  assert.equal(results.filter(r=>r.status===200).length,1);
  assert.equal(results.filter(r=>r.status===403).length,15);
  assert.equal(a.store.role(viewer.subject,vault),'viewer');
  assert.equal((await a.call('revoke','viewer',{inviteId:id(10)})).status,403);
  assert.equal((await a.call('issue','viewer',invite(outsider))).status,403);
});

test('expired, revoked, missing-device and oversized invitations fail without affecting membership',async t=>{
  const a=await setup(t);
  const first=(await (await a.call('issue','owner',invite())).json()).code;
  a.tick(1000);
  assert.equal((await a.call('accept','viewer',{code:first})).status,403);
  a.tick(-500);
  assert.equal((await a.call('accept','viewer',{code:first})).status,403);
  assert.equal((await a.call('issue','owner',invite(viewer,11))).status,403);
  a.tick(500);
  const second=await a.call('issue','owner',invite(viewer,11));
  assert.equal(second.status,201);
  const {code}=await second.json();
  assert.equal((await a.call('revoke','owner',{inviteId:id(11)})).status,200);
  assert.equal((await a.call('accept','viewer',{code})).status,403);
  assert.equal((await a.call('issue','owner',{...invite(),targetDevice:id(333)})).status,403);
  assert.equal((await a.call('accept','viewer',{code:'a'.repeat(2500)})).status,400);
  assert.equal(a.store.role(viewer.subject,vault),undefined);
});

test('invitation emits minimal audit events, not response codes or request bodies',async t=>{
  const registered=[];
  const a=await setup(t,true,e=>registered.push(e));
  const {code}=await (await a.call('issue','owner',invite())).json();
  assert.equal((await a.call('accept','outsider',{code})).status,403);
  assert.equal((await a.call('accept','viewer',{code})).status,200);
  assert.deepEqual(registered.map(x=>x.action),['invite_issued','access_denied','invite_accepted']);
  assert.ok(!JSON.stringify(registered).includes(code));
  assert.ok(registered.every(x=>Object.keys(x).sort().join(',')==='action,device,outcome,subject,vault'));
});
