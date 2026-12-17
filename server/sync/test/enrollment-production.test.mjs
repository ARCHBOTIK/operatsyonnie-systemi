import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto';
import { mkdtempSync, rmSync, copyFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { openDeviceAuthority } from '../device-access.mjs';
import { createSyncHandler } from '../handler.mjs';
import { enrollmentReceiptTranscript,credentialTranscript } from '../device-enrollment.mjs';

const origin='https://sync.example';
const keys=()=>generateKeyPairSync('ec',{namedCurve:'prime256v1'});
const spki=k=>k.export({format:'der',type:'spki'}).toString('base64url');
const digest=v=>createHash('sha256').update(v).digest();
const signature=(k,t)=>sign('sha256',t,{key:k,dsaEncoding:'ieee-p1363'}).toString('base64url');
// Rotation coordination unit double; SDK CAS is separately tested against Java
// DynamoDB Local. This double asserts ordering and durable-local-fence behavior.
function rotationAuthority() {
  const states=new Map([['1'.repeat(64),{active:true,revoked:new Set()}]]);
  return {states,failPrepare:false,loseActivation:false,
    async authorize(b,d){const s=states.get(b.keyId);assert.ok(s?.active&&!s.revoked.has(d));},
    async revokeDevice(b,d){states.get(b.keyId).revoked.add(d);},
    async prepareRotation(old,next,operation,devices){
      const state=states.get(old.keyId);state.active=false;
      if(state.operation)assert.equal(state.operation,operation);
      state.operation=operation;
      if(this.failPrepare){this.failPrepare=false;throw Error('Synthetic partial external rotation');}
      if(!states.has(next.keyId))states.set(next.keyId,{active:false,revoked:new Set(),operation,devices});
    },
    async activateRotation(b,operation){const s=states.get(b.keyId);assert.equal(s.operation,operation);s.active=true;
      if(this.loseActivation){this.loseActivation=false;throw Error('Synthetic lost activation response');}}
  };
}
function pairTranscript(p,c,owner='') {
  return Buffer.from(['SecurePassword device pairing',p,'2',origin,c.vault,c.requestId,c.publicKey,c.recipientKey,
    c.challenge,String(c.expiresAt),owner].join('\n'),'ascii');
}
function prepare(t,kind='shared',nonce) {
  const root=mkdtempSync(join(tmpdir(),'sp-enrollment-real-'));
  const database=join(root,'authority.sqlite');
  const owner=keys(),receiver=keys();
  const vault=randomUUID(),device=randomUUID(),subject=randomUUID();
  const recipientKey=generateKeyPairSync('x25519').publicKey.export({format:'jwk'}).x;
  const genesis={vault,device,subject,publicKey:spki(owner.publicKey),recipientKey,epoch:1,visibility:'uniform-vault',kind,
    ...(nonce?{keyId:'1'.repeat(64),budget:64}:{})};
  let time=2_000_000;
  const options={database,now:()=>time,pairing:{origin,owners:[genesis]},enrollment:{origin,owners:[genesis]},nonce};
  let authority=openDeviceAuthority(options);
  t.after(()=>{authority.close();rmSync(root,{recursive:true,force:true});});
  const ownerToken=authority.mintForVerifiedDevice(vault,device,{rights:['write','read','ack']});
  return {vault,device,owner,receiver,ownerToken,database,options,get a(){return authority;},tick:ms=>time+=ms,
    reopen(){authority.close();authority=openDeviceAuthority(options);},
    snapshot(){authority.close();copyFileSync(database,database+'.synthetic-backup');authority=openDeviceAuthority(options);},
    restore(){authority.close();copyFileSync(database+'.synthetic-backup',database);authority=openDeviceAuthority(options);},
    approved(role='editor',targetSubject=randomUUID()) {
      const requestId=randomUUID();
      const scope={version:2,origin,vault,requestId};
      const c=authority.pair('challenge',{...scope,publicKey:spki(receiver.publicKey),recipientKey},null);
      const proof={...scope,signature:signature(receiver.privateKey,pairTranscript('receiver-proof',c))};
      authority.pair('proof',proof,null);
      const fingerprint=digest(`SecurePassword pairing keys v2\n${c.publicKey}\n${c.recipientKey}`).toString('hex');
      const review=authority.pair('review',{...scope,fingerprint},ownerToken);
      authority.pair('decision',{...scope,fingerprint,decision:'approve',
        signature:signature(owner.privateKey,pairTranscript('owner-approve',review,device))},ownerToken);
      const secret=randomBytes(32).toString('base64url'),enrollmentToken=randomBytes(32).toString('base64url');
      // Opaque bytes exercise server transactions, not HPKE validity. HPKE has its own RFC vectors.
      const offer={vault,requestId,epoch:1,subject:targetSubject,role,packet:randomBytes(112).toString('base64url'),
        commitment:digest(Buffer.from(secret,'base64url')).toString('base64url')};
      const staged=authority.enrollment.offer(offer,ownerToken);
      const receipt={origin,vault,requestId,epoch:1,secret,enrollmentToken};
      receipt.signature=signature(receiver.privateKey,enrollmentReceiptTranscript(receipt));
      const body={deviceId:staged.device,deviceBinding:c.publicKey,schemaVersion:1},idempotency=randomUUID();
      return {proof,offer,receipt,body,idempotency,staged};
    },
    credential(target,key,epoch=1) {
      const token=randomBytes(32).toString('base64url');
      const c=authority.enrollment.challenge({origin,vault,device:target,epoch,requestId:randomUUID(),tokenHash:digest(token).toString('base64url')});
      const body={...c,token,signature:signature(key,credentialTranscript(c))};
      return {token,body,issue:()=>authority.enrollment.register(body)};
    },
  };
}
test('trusted genesis requires exact owner keys and real device proof to register credentials',t=>{
  const f=prepare(t);
  const own=f.credential(f.device,f.owner.privateKey);
  assert.deepEqual(own.issue().rights,['ack','read','write']);
  assert.equal(f.a.verifyDevice(own.token).device,f.device);
  const forged=f.credential(f.device,f.receiver.privateKey);
  assert.throws(forged.issue,/enrollment_unavailable/);
  assert.throws(()=>openDeviceAuthority({...f.options,enrollment:{origin,owners:[{...f.options.enrollment.owners[0],recipientKey:randomBytes(32).toString('base64url')}]}}),/Genesis identity changed/);
});
test('personal vault genesis permits only devices of its owner subject',t=>{
  const f=prepare(t,'personal');
  assert.throws(()=>f.approved(),/enrollment_unavailable/);
  const p=f.approved('editor',f.options.enrollment.owners[0].subject);
  f.a.enrollment.receipt(p.receipt);
  assert.equal(f.a.enrollment.enroll(f.vault,p.idempotency,p.receipt.enrollmentToken,p.body).status,201);
});
test('receipt does not issue access; enrollment and token registration survive exact lost-response retries',t=>{
  const f=prepare(t),p=f.approved('viewer');
  assert.throws(()=>f.a.enrollment.challenge({origin,vault:f.vault,device:p.body.deviceId,epoch:1,requestId:randomUUID(),tokenHash:digest('unused').toString('base64url')}));
  const packet=f.a.enrollment.packet(p.proof,f.a.pair);
  assert.equal(packet.packet,p.offer.packet);
  const receipt=f.a.enrollment.receipt(p.receipt);
  assert.equal(f.a.verifyDevice(p.receipt.enrollmentToken),null);
  assert.deepEqual(f.a.enrollment.receipt(p.receipt),receipt);
  const enrolled=f.a.enrollment.enroll(f.vault,p.idempotency,p.receipt.enrollmentToken,p.body);
  assert.equal(enrolled.status,201);
  f.reopen();
  assert.deepEqual(f.a.enrollment.enroll(f.vault,p.idempotency,p.receipt.enrollmentToken,p.body),{status:200,body:enrolled.body});
  assert.throws(()=>f.a.enrollment.enroll(f.vault,randomUUID(),p.receipt.enrollmentToken,p.body),/conflicting_enrollment/);
  const c=f.credential(p.body.deviceId,f.receiver.privateKey);
  const result=c.issue();
  assert.deepEqual(result.rights,['ack','read']);
  assert.equal(f.a.verifyDevice(c.token).rights.includes('write'),false);
  f.reopen();
  assert.deepEqual(c.issue(),result);
});
test('cold retry beyond both TTLs returns only the original committed grant',t=>{
  const f=prepare(t),p=f.approved();
  f.a.enrollment.receipt(p.receipt);
  const retry=()=>f.a.enrollment.enroll(f.vault,p.idempotency,p.receipt.enrollmentToken,p.body);
  const first=retry();
  assert.equal(first.status,201);
  f.tick(301_000);
  f.reopen();
  assert.deepEqual(retry(),{status:200,body:first.body});
  assert.throws(()=>f.a.enrollment.enroll(f.vault,randomUUID(),p.receipt.enrollmentToken,p.body),/conflicting_enrollment/);
});
test('wrong receipt key/secret/token and malformed envelope cannot consume enrollment',t=>{
  const f=prepare(t),p=f.approved();
  assert.throws(()=>f.a.enrollment.offer({...p.offer,packet:'AA'},f.ownerToken));
  assert.throws(()=>f.a.enrollment.receipt({...p.receipt,enrollmentToken:randomBytes(32).toString('base64url')}));
  assert.throws(()=>f.a.enrollment.receipt({...p.receipt,secret:randomBytes(32).toString('base64url')}));
  assert.throws(()=>f.a.enrollment.receipt({...p.receipt,signature:signature(f.owner.privateKey,enrollmentReceiptTranscript(p.receipt))}));
  f.a.enrollment.receipt(p.receipt);
  f.a.enrollment.enroll(f.vault,p.idempotency,p.receipt.enrollmentToken,p.body);
  assert.deepEqual(f.credential(p.body.deviceId,f.receiver.privateKey).issue().rights,['ack','read','write']);
});
test('scope creation and one-use enrollment consumption roll back in the same production transaction',t=>{
  const f=prepare(t),p=f.approved();f.a.enrollment.receipt(p.receipt);
  const db=new DatabaseSync(f.database);
  try {
    db.exec(`CREATE TRIGGER reject_enrollment BEFORE UPDATE OF enrollment_id ON enrollment_offers BEGIN SELECT RAISE(ABORT,'synthetic'); END`);
    assert.throws(()=>f.a.enrollment.enroll(f.vault,p.idempotency,p.receipt.enrollmentToken,p.body),/synthetic/);
    assert.equal(db.prepare('SELECT * FROM scopes WHERE device=?').get(p.body.deviceId),undefined);
    assert.equal(db.prepare('SELECT * FROM enrolled_identities WHERE device=?').get(p.body.deviceId),undefined);
    db.exec('DROP TRIGGER reject_enrollment');
    f.a.enrollment.enroll(f.vault,p.idempotency,p.receipt.enrollmentToken,p.body);
  } finally {db.close();}
});
test('a clock five seconds behind still sees bounded lifetimes and no expiry grace',t=>{
  const f=prepare(t),device=f.device;
  const clientNow=f.options.now()-5_000;
  const pending=f.credential(device,f.owner.privateKey);
  assert.ok(pending.body.expiresAt<=clientNow+60_000);
  const accepted=pending.issue();
  assert.ok(accepted.expiresAt<=clientNow+300_000);
  const other=f.credential(device,f.owner.privateKey);
  f.tick(other.body.expiresAt-f.options.now());
  assert.throws(other.issue,/enrollment_unavailable/);
  assert.ok(f.a.verifyDevice(pending.token));
  f.tick(accepted.expiresAt-f.options.now());
  assert.equal(f.a.verifyDevice(pending.token),null);
});
test('refresh needs a new signed challenge; expiry and revocation immediately deny all bearer reuse',t=>{
  const f=prepare(t),p=f.approved();f.a.enrollment.receipt(p.receipt);
  f.a.enrollment.enroll(f.vault,p.idempotency,p.receipt.enrollmentToken,p.body);
  const first=f.credential(p.body.deviceId,f.receiver.privateKey);first.issue();
  f.tick(20_000);
  const next=f.credential(p.body.deviceId,f.receiver.privateKey);next.issue();
  assert.notEqual(first.token,next.token);
  assert.ok(f.a.verifyDevice(next.token));
  f.a.revokeDevice(f.vault,p.body.deviceId);
  assert.equal(f.a.verifyDevice(first.token),null);
  assert.equal(f.a.verifyDevice(next.token),null);
  assert.throws(next.issue);
});
test('retiring expired pending proofs does not allow an old signature to authenticate a fresh challenge',t=>{
  const f=prepare(t),p=f.approved();f.a.enrollment.receipt(p.receipt);
  f.a.enrollment.enroll(f.vault,p.idempotency,p.receipt.enrollmentToken,p.body);
  const pending=f.credential(p.body.deviceId,f.receiver.privateKey),old=pending.body;
  f.tick(60_001);
  const fresh=f.a.enrollment.challenge({origin:old.origin,vault:old.vault,device:old.device,epoch:old.epoch,
    requestId:old.requestId,tokenHash:old.tokenHash});
  assert.notEqual(fresh.challengeId,old.challengeId);
  assert.throws(pending.issue);
  f.a.enrollment.register({...fresh,token:pending.token,signature:signature(f.receiver.privateKey,credentialTranscript(fresh))});
  assert.equal(f.a.verifyDevice(pending.token).device,p.body.deviceId);
});
test('only committed final expiry with an exact binding allows a terminal decision',t=>{
  const f=prepare(t),p=f.approved();
  f.a.enrollment.receipt(p.receipt);
  f.tick(301_000);
  f.reopen();
  const retry=(body=p.body,token=p.receipt.enrollmentToken)=>f.a.enrollment.enroll(f.vault,p.idempotency,token,body);
  const denied=e=>e.status===403&&e.code==='enrollment_unavailable';
  const expired=e=>e.status===410&&e.code==='enrollment_expired';
  assert.throws(()=>retry({...p.body,deviceBinding:spki(f.owner.publicKey)}),denied);
  assert.throws(()=>retry({...p.body,deviceId:randomUUID()}),denied);
  assert.throws(()=>retry(p.body,randomBytes(32).toString('base64url')),denied);
  const db=new DatabaseSync(f.database);
  try{
    db.exec("DELETE FROM device_pairing_key_requests; CREATE TRIGGER reject_expiry BEFORE UPDATE OF enrollment_expires ON enrollment_offers BEGIN SELECT RAISE(ABORT,'rollback expiry'); END");
    assert.throws(()=>retry(),/rollback expiry/);
    assert.ok(db.prepare('SELECT enrollment_expires AS t FROM enrollment_offers').get().t>0);
    db.exec('DROP TRIGGER reject_expiry');
    assert.throws(()=>retry(),expired);
    assert.equal(db.prepare('SELECT enrollment_expires AS t FROM enrollment_offers').get().t,0);
    f.reopen();
    assert.throws(()=>retry(),expired);
    assert.equal(db.prepare('SELECT COUNT(*) AS n FROM scopes WHERE device=?').get(p.body.deviceId).n,0);
    db.exec('UPDATE enrollment_offers SET body_hash=NULL');
    assert.throws(()=>retry(),denied);
  }finally{db.close();}
});
test('new epoch or one-use expiry cannot silently reuse the previous receipt/key verification',t=>{
  const f=prepare(t),p=f.approved();f.a.enrollment.receipt(p.receipt);f.tick(60_000);
  assert.throws(()=>f.a.enrollment.enroll(f.vault,p.idempotency,p.receipt.enrollmentToken,p.body));
  const db=new DatabaseSync(f.database);
  try {db.exec('UPDATE enrollment_genesis SET epoch=2; UPDATE scopes SET epoch=2');}finally{db.close();}
  assert.equal(f.a.verifyDevice(f.ownerToken),null);
  assert.throws(()=>f.credential(f.device,f.owner.privateKey,2));
  const trustedDb=new DatabaseSync(f.database);
  try {trustedDb.prepare('INSERT INTO verified_key_epochs VALUES(?,?,2)').run(f.vault,f.device);}finally{trustedDb.close();}
  const scope={version:2,origin,vault:f.vault,requestId:randomUUID()};
  const c=f.a.pair('challenge',{...scope,publicKey:spki(f.receiver.publicKey),recipientKey:f.options.enrollment.owners[0].recipientKey},null);
  f.a.pair('proof',{...scope,signature:signature(f.receiver.privateKey,pairTranscript('receiver-proof',c))},null);
  const fingerprint=digest(`SecurePassword pairing keys v2\n${c.publicKey}\n${c.recipientKey}`).toString('hex');
  assert.throws(()=>f.a.pair('review',{...scope,fingerprint},f.ownerToken),error=>error.status===403);
});
test('wire problems from the real handler are sanitized and throttles include seconds',async t=>{
  const f=prepare(t),p=f.approved();
  let free=Infinity;
  const api=createSyncHandler({enabled:true,verifyDevice:f.a.verifyDevice,pair:f.a.pair,enrollment:f.a.enrollment,
    now:f.options.now,getFreeBytes:()=>free,rateLimit:3});
  const server=createServer((req,res)=>api.handle(req,res));
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  t.after(async()=>{await new Promise(resolve=>server.close(resolve));api.close();});
  const url='http://127.0.0.1:'+server.address().port+'/sync/v1/';
  async function check(path,data,status,code,seconds=null,token=f.ownerToken){
    const response=await fetch(url+path,{method:'POST',headers:{'Content-Type':'application/json',
      'X-SecurePassword-Client-Version':'1.2.0','Idempotency-Key':randomUUID(),Authorization:'Bearer '+token},
      body:JSON.stringify(data)});
    const media=response.headers.get('content-type'),retry=response.headers.get('retry-after');
    assert.equal(response.status,status);
    assert.equal(media,'application/problem+json');
    assert.equal(retry,seconds===null?null:String(seconds));
    const raw=await response.text();
    const problem=JSON.parse(raw);
    // Nothing from the input, including a token or key, is permitted in the output.
    assert.ok(Object.keys(problem).sort().join(',')==='code,status,title,type'&&problem.type==='about:blank'&&
      problem.title===code&&problem.code===code&&problem.status===status);
    if(process.env.SP056_CAPTURE_PROBLEMS==='1')
      console.log('SP056-WIRE '+JSON.stringify({path:'/sync/v1/'+path.replace(f.vault,'{vaultId}'),status,media,retry,raw}));
  }
  await check('pairing/receipt',{secret:'synthetic-canary'},400,'invalid_request');
  await check('pairing/receipt',{...p.receipt,secret:randomBytes(32).toString('base64url')},403,'enrollment_unavailable');
  f.a.enrollment.receipt(p.receipt);
  const changed={...p.receipt,enrollmentToken:randomBytes(32).toString('base64url')};
  changed.signature=signature(f.receiver.privateKey,enrollmentReceiptTranscript(changed));
  await check('pairing/receipt',changed,409,'conflicting_receipt');
  const ack='vaults/'+f.vault+'/acknowledgements',page={cursor:'expired'};
  await check(ack,page,410,'cursor_expired');
  free=0;
  await check(ack,page,503,'temporarily_unavailable');
  await check(ack,page,503,'temporarily_unavailable');
  await check(ack,page,429,'rate_limited',40);
  const proofs=Array.from({length:8},()=>f.credential(f.device,f.owner.privateKey));
  await check('credentials/challenge',{origin,vault:f.vault,device:f.device,epoch:1,
    requestId:randomUUID(),tokenHash:digest('canary').toString('base64url')},429,'rate_limited',55);
  for(const proof of proofs.slice(0,7))proof.issue();
  await check('credentials/register',proofs[7].body,429,'rate_limited',295);
  const pairing=()=>({version:2,origin,vault:f.vault,requestId:randomUUID(),
    publicKey:spki(f.receiver.publicKey),recipientKey:f.options.enrollment.owners[0].recipientKey});
  for(let i=1;i<128;i++)f.a.pair('challenge',pairing(),null);
  await check('pairing/challenge',pairing(),429,'rate_limited',300);
  f.tick(60_001);
  await check('vaults/'+f.vault+'/devices',p.body,410,'enrollment_expired',null,p.receipt.enrollmentToken);
});
test('all opt-in enrollment methods declared by runtime OpenAPI execute through the actual HTTP handler',async t=>{
  const f=prepare(t),p=f.approved('viewer');
  const api=createSyncHandler({enabled:true,verifyDevice:f.a.verifyDevice,pair:f.a.pair,enrollment:f.a.enrollment,now:f.options.now});
  const server=createServer((req,res)=>api.handle(req,res));
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  const url=`http://127.0.0.1:${server.address().port}`,observed=[];
  async function call(path,body,token,extra={}) {
    const response=await fetch(url+path,{method:'POST',headers:{'Content-Type':'application/json',
      'X-SecurePassword-Client-Version':'1.2.0',...(token?{Authorization:`Bearer ${token}`} : {}),...extra},body:JSON.stringify(body)});
    assert.ok(response.status===200||(path.endsWith('/devices')&&response.status===201),`${path}: ${await response.clone().text()}`);
    observed.push(path.startsWith('/sync/v1/vaults/')?'/sync/v1/vaults/{vaultId}/devices':path);
    return response.json();
  }
  try {
    await call('/sync/v1/pairing/offer',p.offer,f.ownerToken);
    await call('/sync/v1/pairing/packet',p.proof);
    await call('/sync/v1/pairing/receipt',p.receipt);
    await call(`/sync/v1/vaults/${f.vault}/devices`,p.body,p.receipt.enrollmentToken,{'Idempotency-Key':p.idempotency});
    const token=randomBytes(32).toString('base64url');
    const c=await call('/sync/v1/credentials/challenge',{origin,vault:f.vault,device:p.body.deviceId,epoch:1,
      requestId:randomUUID(),tokenHash:digest(token).toString('base64url')});
    await call('/sync/v1/credentials/register',{...c,token,signature:signature(f.receiver.privateKey,credentialTranscript(c))});
    const headers={Authorization:`Bearer ${token}`,'X-SecurePassword-Client-Version':'1.2.0','Content-Type':'application/json','Idempotency-Key':randomUUID()};
    assert.equal((await fetch(`${url}/sync/v1/vaults/${f.vault}/changes`,{method:'POST',headers,body:'{}'})).status,403);
    assert.equal((await fetch(`${url}/sync/v1/vaults/${randomUUID()}/changes`,{headers})).status,403);
    assert.equal((await fetch(`${url}/sync/v1/vaults/${f.vault}/changes`,{headers})).status,200);
    const spec=JSON.parse(readFileSync(new URL('../../../documents/sync/openapi.runtime.json',import.meta.url)));
    const declared=Object.entries(spec.paths).filter(([,v])=>v.post?.['x-enrollment-required']).map(([path])=>path);
    assert.deepEqual(observed.sort(),declared.sort());
  }finally{await new Promise(resolve=>server.close(resolve));api.close();}
});

test('owner rotation exact recipients, receipt barrier, activation retry and restored SQLite cannot revive old key',async t=>{
  const nonce=rotationAuthority(),f=prepare(t,'shared',nonce),p=f.approved();
  f.a.enrollment.receipt(p.receipt);f.a.enrollment.enroll(f.vault,p.idempotency,p.receipt.enrollmentToken,p.body);
  const receiver=f.credential(p.body.deviceId,f.receiver.privateKey);receiver.issue();
  f.snapshot();
  const snapshot=f.a.enrollment.rotation.inspect({vault:f.vault},f.ownerToken);
  const request={vault:f.vault,operation:randomUUID(),version:snapshot.version,revoke:p.body.deviceId,keyId:'2'.repeat(64),budget:64};
  const plan=await f.a.enrollment.rotation.begin(request,f.ownerToken);
  assert.deepEqual(plan.recipients.map(r=>r.device),[f.device]);
  assert.equal(await f.a.verifyCurrentDevice(receiver.token),null);
  assert.equal(await f.a.verifyCurrentDevice(f.ownerToken),null);
  assert.deepEqual(await f.a.enrollment.rotation.begin(request,f.ownerToken),plan);
  await assert.rejects(f.a.enrollment.rotation.begin({...request,operation:randomUUID()},f.ownerToken));
  assert.throws(()=>f.a.revokeDevice(f.vault,p.body.deviceId),/rotation_conflict/);
  const secret=randomBytes(32),packet={device:f.device,requestId:randomUUID(),challenge:randomBytes(32).toString('base64url'),
    expiresAt:2_000_000+300_000,packet:randomBytes(112).toString('base64url'),commitment:digest(secret).toString('base64url')};
  assert.throws(()=>f.a.enrollment.rotation.publish({vault:f.vault,operation:request.operation,packets:[]},f.ownerToken));
  f.a.enrollment.rotation.publish({vault:f.vault,operation:request.operation,packets:[packet]},f.ownerToken);
  const box=f.a.enrollment.rotation.packet({vault:f.vault,device:f.device,operation:request.operation},f.ownerToken);
  assert.equal(box.scope.epoch,2);assert.equal(box.keyId,request.keyId);
  await assert.rejects(f.a.enrollment.rotation.activate({vault:f.vault,operation:request.operation},f.ownerToken));
  const receipt={origin,vault:f.vault,requestId:packet.requestId,epoch:2,secret:secret.toString('base64url'),enrollmentToken:randomBytes(32).toString('base64url')};
  receipt.signature=signature(f.owner.privateKey,enrollmentReceiptTranscript(receipt));
  assert.throws(()=>f.a.enrollment.rotation.receipt({...receipt,signature:signature(f.receiver.privateKey,enrollmentReceiptTranscript(receipt))}));
  f.a.enrollment.rotation.receipt(receipt);f.a.enrollment.rotation.receipt(receipt);
  f.reopen();nonce.loseActivation=true;
  await assert.rejects(f.a.enrollment.rotation.activate({vault:f.vault,operation:request.operation},f.ownerToken));
  const result=await f.a.enrollment.rotation.activate({vault:f.vault,operation:request.operation},f.ownerToken);
  assert.equal(result.phase,'active');
  assert.deepEqual(await f.a.enrollment.rotation.activate({vault:f.vault,operation:request.operation},f.ownerToken),result);
  assert.equal(await f.a.verifyCurrentDevice(f.ownerToken),null);
  const fresh=f.credential(f.device,f.owner.privateKey,2);fresh.issue();
  assert.equal((await f.a.verifyCurrentDevice(fresh.token)).keyEpoch,2);
  assert.throws(()=>f.credential(p.body.deviceId,f.receiver.privateKey,2));
  f.restore();
  assert.equal(f.a.verifyDevice(f.ownerToken).keyEpoch,1); // demonstrates the restored local claim
  assert.equal(await f.a.verifyCurrentDevice(f.ownerToken),null); // independent authority rejects it
  assert.equal(await f.a.verifyCurrentDevice(receiver.token),null);
});
test('a month offline preserves the receipt barrier and only the unconfirmed packet may be renewed',async t=>{
  const f=prepare(t,'shared',rotationAuthority()),p=f.approved();
  f.a.enrollment.receipt(p.receipt);
  f.a.enrollment.enroll(f.vault,p.idempotency,p.receipt.enrollmentToken,p.body);
  const vault=f.vault,operation=randomUUID(),editor=p.body.deviceId;
  const rotation=()=>f.a.enrollment.rotation;
  const plan=await rotation().begin({vault,operation,version:2,revoke:null,keyId:'4'.repeat(64),budget:64},f.ownerToken);
  function envelope(device,key) {
    const secret=randomBytes(32);
    const packet={device,requestId:randomUUID(),challenge:randomBytes(32).toString('base64url'),
      expiresAt:f.options.now()+300_000,packet:randomBytes(112).toString('base64url'),
      commitment:digest(secret).toString('base64url')};
    const receipt={origin,vault,requestId:packet.requestId,epoch:2,secret:secret.toString('base64url'),
      enrollmentToken:randomBytes(32).toString('base64url')};
    receipt.signature=signature(key,enrollmentReceiptTranscript(receipt));
    return {packet,receipt};
  }
  const owner=envelope(f.device,f.owner.privateKey),old=envelope(editor,f.receiver.privateKey);
  const publish=(a,b,token)=>rotation().publish({vault,operation,
    packets:plan.recipients.map(r=>r.device===f.device?a.packet:b.packet)},token);
  publish(owner,old,f.ownerToken);
  rotation().receipt(owner.receipt);
  f.tick(30*24*60*60*1000);
  f.reopen();
  const fresh=f.credential(f.device,f.owner.privateKey);
  fresh.issue();
  assert.equal(await f.a.verifyCurrentDevice(fresh.token),null);
  assert.equal(rotation().inspect({vault},fresh.token).rotating,true);
  await assert.rejects(rotation().activate({vault,operation},fresh.token));
  assert.throws(()=>rotation().receipt(old.receipt));
  const replacement=envelope(editor,f.receiver.privateKey);
  assert.throws(()=>publish(envelope(f.device,f.owner.privateKey),replacement,fresh.token));
  publish(owner,replacement,fresh.token);
  assert.throws(()=>rotation().receipt(old.receipt));
  await assert.rejects(rotation().activate({vault,operation},fresh.token));
  rotation().receipt(replacement.receipt);
  assert.equal((await rotation().activate({vault,operation},fresh.token)).phase,'active');
});
test('lost devices reply recovers only its existing receipt during the rotation fence',async t=>{
  const nonce=rotationAuthority(),f=prepare(t,'shared',nonce),p=f.approved();
  f.a.enrollment.receipt(p.receipt);
  const enroll=()=>f.a.enrollment.enroll(f.vault,p.idempotency,p.receipt.enrollmentToken,p.body);
  const first=enroll();
  await f.a.enrollment.rotation.begin({vault:f.vault,operation:randomUUID(),version:2,revoke:null,keyId:'3'.repeat(64),budget:64},f.ownerToken);
  assert.deepEqual(enroll(),{status:200,body:first.body});
  await f.a.enrollment.confirmExternalEnrollment(f.vault,p.body.deviceId);
  assert.equal(await f.a.verifyCurrentDevice(f.ownerToken),null);
});
test('partial external rotation rolls back SQLite but external retirement survives restart and restore',async t=>{
  const nonce=rotationAuthority(),f=prepare(t,'shared',nonce),p=f.approved();
  f.a.enrollment.receipt(p.receipt);f.a.enrollment.enroll(f.vault,p.idempotency,p.receipt.enrollmentToken,p.body);
  const request={vault:f.vault,operation:randomUUID(),version:2,revoke:p.body.deviceId,keyId:'3'.repeat(64),budget:64};
  nonce.failPrepare=true;await assert.rejects(f.a.enrollment.rotation.begin(request,f.ownerToken));
  f.reopen();
  assert.equal(f.a.enrollment.rotation.inspect({vault:f.vault},f.ownerToken).rotating,false);
  assert.equal(nonce.states.get('1'.repeat(64)).active,false);
  assert.equal(await f.a.verifyCurrentDevice(f.ownerToken),null);
  assert.equal((await f.a.enrollment.rotation.begin(request,f.ownerToken)).phase,'prepared');
  // Fresh proof can recover CONTROL credentials while data remains fenced.
  const refresh=f.credential(f.device,f.owner.privateKey);refresh.issue();
  assert.equal(await f.a.verifyCurrentDevice(refresh.token),null);
});
test('recipient authority lock denies concurrent mutation until external successor commits',async t=>{
  const nonce=rotationAuthority(),f=prepare(t,'shared',nonce),p=f.approved();
  f.a.enrollment.receipt(p.receipt);f.a.enrollment.enroll(f.vault,p.idempotency,p.receipt.enrollmentToken,p.body);
  const request={vault:f.vault,operation:randomUUID(),version:2,revoke:p.body.deviceId,keyId:'4'.repeat(64),budget:64};
  let release,started;const paused=new Promise(r=>release=r),entered=new Promise(r=>started=r);
  const prepareExternal=nonce.prepareRotation.bind(nonce);
  nonce.prepareRotation=async(...args)=>{started();await paused;return prepareExternal(...args);};
  const first=f.a.enrollment.rotation.begin(request,f.ownerToken);await entered;
  await assert.rejects(f.a.enrollment.rotation.begin({...request,operation:randomUUID()},f.ownerToken));
  assert.throws(()=>f.approved());
  release();assert.equal((await first).phase,'prepared');
});
test('SQLite commit failure after external retirement cannot revive old key after rollback',async t=>{
  const nonce=rotationAuthority(),f=prepare(t,'shared',nonce),p=f.approved();
  f.a.enrollment.receipt(p.receipt);f.a.enrollment.enroll(f.vault,p.idempotency,p.receipt.enrollmentToken,p.body);
  const db=new DatabaseSync(f.database);
  db.exec(`CREATE TRIGGER synthetic_control_failure BEFORE UPDATE OF phase ON enrollment_rotations
    WHEN NEW.phase='prepared' BEGIN SELECT RAISE(ABORT,'synthetic local commit failure'); END`);db.close();
  const request={vault:f.vault,operation:randomUUID(),version:2,revoke:p.body.deviceId,keyId:'5'.repeat(64),budget:64};
  await assert.rejects(f.a.enrollment.rotation.begin(request,f.ownerToken),/synthetic local commit failure/);
  f.reopen();assert.equal(f.a.enrollment.rotation.inspect({vault:f.vault},f.ownerToken).rotating,false);
  assert.equal(await f.a.verifyCurrentDevice(f.ownerToken),null);
  const repair=new DatabaseSync(f.database);repair.exec('DROP TRIGGER synthetic_control_failure');repair.close();
  assert.equal((await f.a.enrollment.rotation.begin(request,f.ownerToken)).phase,'prepared');
});
