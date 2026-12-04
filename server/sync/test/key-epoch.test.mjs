import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { openKeyEpoch } from '../key-epoch.mjs';
const id=n=>'00000000-0000-4000-8000-'+n.toString(16).padStart(12,'0');
const actor=(n,d=100+n)=>({subject:id(n),device:id(d)});
const v=id(1), owner=actor(2), member=actor(3), other=actor(4);
const box=()=>randomBytes(72);
const packets=ids=>ids.map(device=>({device,box:box()}));
function activate(db,plan=db.inspect(owner,v)) {
  return db.activate(owner,v,plan.seq,plan.epoch+1,packets(plan.recipients));
}
function setup(t) {
  const db=openKeyEpoch();
  t.after(()=>db.close());
  db.provision(v,owner,box());
  db.addVerifiedDevice(owner,v,member,'editor');
  activate(db);
  return db;
}

test('revoke fences writes until new epoch excludes old member and new data is inaccessible',t=>{
  const db=setup(t);
  db.append(member,v,id(30),2,box());
  const old=Buffer.from(db.currentEnvelope(member,v));
  db.revokeMember(owner,v,member.subject);
  assert.throws(()=>db.append(owner,v,id(31),2,box()),/rotation_required/);
  assert.throws(()=>db.append(member,v,id(31),2,box()),/access_denied/);
  assert.equal(db.readCurrent(member,v),undefined);
  assert.equal(db.currentEnvelope(owner,v),undefined);
  activate(db);
  db.append(owner,v,id(31),3,box());
  assert.equal(db.readCurrent(owner,v).length,1);
  assert.equal(db.currentEnvelope(member,v),undefined);
  assert.equal(db.readCurrent(member,v),undefined);
  assert.equal(old.length,72); // A retained copy cannot be erased by the server.
});

test('same subject requires new device and new envelopes after reinvitation',t=>{
  const db=setup(t);
  db.revokeMember(owner,v,member.subject);
  activate(db);
  assert.throws(()=>db.addVerifiedDevice(owner,v,member,'viewer'));
  assert.equal(db.currentEnvelope(member,v),undefined);
  const newDevice=actor(3,203);
  db.addVerifiedDevice(owner,v,newDevice,'viewer');
  assert.equal(db.currentEnvelope(newDevice,v),undefined);
  activate(db);
  assert.ok(db.currentEnvelope(newDevice,v));
  assert.equal(db.currentEnvelope(member,v),undefined);
  assert.throws(()=>db.append(newDevice,v,id(40),4,box()),/access_denied/);
});

test('stale rotation plan is rejected after role edit with no partial envelopes',t=>{
  const db=setup(t);
  db.addVerifiedDevice(owner,v,other,'editor');
  const before=db.inspect(owner,v);
  db.changeRole(owner,v,other.subject,'viewer');
  assert.throws(()=>activate(db,before),/rotation_conflict/);
  assert.equal(db.currentEnvelope(other,v),undefined);
  assert.equal(db.inspect(owner,v).epoch,before.epoch);
  activate(db);
  assert.ok(db.currentEnvelope(other,v));
  assert.throws(()=>db.append(other,v,id(40),3,box()),/access_denied/);
});

test('vault requires exact nonduplicated prepared recipients; no partial activation',t=>{
  const db=setup(t);
  db.revokeMember(owner,v,member.subject);
  const s=db.inspect(owner,v);
  for (const recipients of [[],[owner.device,member.device],[owner.device,owner.device]])
    assert.throws(()=>db.activate(owner,v,s.seq,s.epoch+1,packets(recipients)),/recipient_mismatch/);
  assert.equal(db.currentEnvelope(owner,v),undefined);
  assert.deepEqual(db.inspect(owner,v),s);
  activate(db);
  assert.throws(()=>activate(db,s),/rotation_conflict/);
});

test('a completed rotation accepts the exact envelopes after reopen until the plan changes',t=>{
  const dir=mkdtempSync(join(tmpdir(),'sp-epoch-'));
  const database=join(dir,'epochs.sqlite');
  let db=openKeyEpoch({database});
  t.after(()=>{db.close();rmSync(dir,{recursive:true,force:true});});
  db.provision(v,owner,box());
  db.addVerifiedDevice(owner,v,member,'editor');
  const plan=db.inspect(owner,v);
  const proposed=packets(plan.recipients);
  db.activate(owner,v,plan.seq,plan.epoch+1,proposed);
  const committed=db.inspect(owner,v);
  db.close();
  db=openKeyEpoch({database});

  db.activate(owner,v,plan.seq,plan.epoch+1,[...proposed].reverse());
  assert.deepEqual(db.inspect(owner,v),committed);
  assert.throws(()=>db.activate(member,v,plan.seq,plan.epoch+1,proposed),/access_denied/);
  assert.throws(()=>db.activate(owner,v,plan.seq,plan.epoch+1,packets(plan.recipients)),/rotation_conflict/);

  db.revokeMember(owner,v,member.subject);
  assert.throws(()=>db.activate(owner,v,plan.seq,plan.epoch+1,proposed),/rotation_conflict/);
  assert.equal(db.currentEnvelope(member,v),undefined);
});
