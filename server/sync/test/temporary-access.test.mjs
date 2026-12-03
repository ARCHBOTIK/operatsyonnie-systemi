import assert from 'node:assert/strict';
import {test} from 'node:test';
import {randomBytes} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {openKeyEpoch} from '../key-epoch.mjs';
const id=n=>'00000000-0000-4000-8000-'+n.toString(16).padStart(12,'0');
const actor=(n,d=100+n)=>({subject:id(n),device:id(d)});
const v=id(1), owner=actor(2), member=actor(3), box=()=>randomBytes(72);
function activate(db) {
  const plan=db.inspect(owner,v);
  return db.activate(owner,v,plan.seq,plan.epoch+1,plan.recipients.map(device=>({device,box:box()})));
}
function setup(t, database=':memory:') {
  let ms=1000;
  let db=openKeyEpoch({now:()=>ms,database});
  db.provision(v,owner,box());
  db.addVerifiedDevice(owner,v,member,'editor',{durationMs:2000});
  activate(db);
  t.after(()=>db.close());
  return {get db(){return db;},advance:n=>ms+=n,reopen:()=>{db.close();db=openKeyEpoch({database,now:()=>ms});}};
}

test('expiry equality denies former member, starts rotation, does not remove owner',t=>{
  const x=setup(t),{db}=x;
  x.advance(1999);
  assert.ok(db.currentEnvelope(member,v));
  x.advance(1);
  assert.throws(()=>db.append(member,v,id(77),2,box()),/access_denied/);
  assert.equal(db.currentEnvelope(member,v),undefined);
  assert.equal(db.readCurrent(member,v),undefined);
  assert.equal(db.inspect(owner,v).rotating,1);
  assert.throws(()=>db.append(owner,v,id(77),2,box()),/rotation_required/);
  activate(db);
  db.append(owner,v,id(77),3,box());
  assert.equal(db.readCurrent(owner,v).length,1);
  assert.equal(db.expiryStatus(owner,v).expiresAt,null);
});

test('server recovery retains expired membership even if clocks regress',t=>{
  const dir=mkdtempSync(join(tmpdir(),'sp-expiry-'));
  const x=setup(t,join(dir,'private-test.sqlite'));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  x.advance(2000);
  assert.throws(()=>x.db.expiryStatus(member,v),/access_denied/);
  x.advance(-1900);
  x.reopen();
  assert.equal(x.db.currentEnvelope(member,v),undefined);
  assert.equal(x.db.expiryStatus(owner,v).serverNow,3000);
  assert.equal(x.db.inspect(owner,v).rotating,1);
});

test('only owner renews active temporary grant, never after expiry or for owner',t=>{
  const {db,advance}=setup(t);
  const old=db.expiryStatus(member,v);
  assert.deepEqual(old,{serverNow:1000,expiresAt:3000,warning:true});
  assert.throws(()=>db.renewTemporary(member,v,member.subject,4000),/access_denied/);
  assert.throws(()=>db.renewTemporary(owner,v,owner.subject,4000),/renewal_denied/);
  assert.equal(db.renewTemporary(owner,v,member.subject,4000),5000);
  advance(2000);
  assert.ok(db.currentEnvelope(member,v));
  advance(2000);
  assert.throws(()=>db.renewTemporary(owner,v,member.subject,4000),/renewal_denied/);
  assert.equal(db.inspect(owner,v).rotating,1);
});

test('expiry tick idempotently invalidates all devices in scope',t=>{
  const {db,advance}=setup(t);
  const second=actor(3,222);
  assert.throws(()=>db.addVerifiedDevice(owner,v,second,'editor',{durationMs:4000}),/renewal_required/);
  db.addVerifiedDevice(owner,v,second,'editor');
  activate(db);
  advance(2000);
  assert.equal(db.expireDue(owner,v),1);
  assert.equal(db.expireDue(owner,v),0);
  assert.equal(db.currentEnvelope(second,v),undefined);
  assert.deepEqual(db.inspect(owner,v).recipients,[owner.device]);
});
