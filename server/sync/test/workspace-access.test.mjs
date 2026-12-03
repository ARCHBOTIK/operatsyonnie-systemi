import assert from 'node:assert/strict';
import { test } from 'node:test';
import { openWorkspaceAccess } from '../workspace-access.mjs';
import { randomBytes } from 'node:crypto';

const id=n=>'00000000-0000-4000-8000-'+n.toString(16).padStart(12,'0');
const [owner, editor, viewer, stranger, personal, shared, collection, record] = Array.from({length:8},(_,i)=>id(i+1));
const fresh = randomBytes(72);
const sameBytes = value=>assert.deepEqual(Buffer.from(value),fresh);
function setup(t,restricted=false) {
  const db=openWorkspaceAccess();
  t.after(()=>db.close());
  for(const [vault,kind] of [[personal,'personal'],[shared,'shared']]){
    db.createWorkspace(owner,vault,kind);
    db.createCollection(owner,vault,collection,restricted);
    db.createRecord(owner,vault,record,collection,restricted,fresh);
  }
  db.addVerifiedMember(owner,shared,editor,'editor');
  db.addVerifiedMember(owner,shared,viewer,'viewer');
  return db;
}

test('personal and shared vaults do not share membership or record scope', t=>{
  const db=setup(t);
  sameBytes(db.readRecord(owner,personal,record));
  sameBytes(db.readRecord(editor,shared,record));
  assert.equal(db.readRecord(editor,personal,record),undefined);
  assert.throws(()=>db.addVerifiedMember(owner,personal,viewer,'viewer'),/access_denied/);
  assert.throws(()=>db.createWorkspace(owner,id(13),'personal'));
  db.createWorkspace(owner,id(14),'shared');
  assert.equal(db.readRecord(owner,id(14),record),undefined);
});

test('unauthorized caller receives neither ciphertext nor distinction between missing records and denial',t=>{
  const db=setup(t);
  assert.equal(db.readRecord(stranger,shared,record),undefined);
  assert.equal(db.readRecord(stranger,shared,id(91)),undefined);
  assert.throws(()=>db.updateRecord(stranger,shared,record,fresh),/access_denied/);
});

test('role is a hard ceiling even with editor ACL grants',t=>{
  const db=setup(t,true);
  db.setGrant(owner,shared,'collection',collection,viewer,'editor');
  db.setGrant(owner,shared,'record',record,viewer,'editor');
  sameBytes(db.readRecord(viewer,shared,record));
  assert.throws(()=>db.updateRecord(viewer,shared,record,fresh),/access_denied/);
  assert.throws(()=>db.setGrant(editor,shared,'record',record,viewer,'editor'),/access_denied/);
});

test('both collection and record scopes restrict access; neither can widen the other',t=>{
  const db=setup(t,true);
  db.setGrant(owner,shared,'record',record,editor,'editor');
  assert.equal(db.readRecord(editor,shared,record),undefined);
  db.setGrant(owner,shared,'collection',collection,editor,'viewer');
  sameBytes(db.readRecord(editor,shared,record));
  assert.throws(()=>db.updateRecord(editor,shared,record,fresh),/access_denied/);
  db.setGrant(owner,shared,'collection',collection,editor,'editor');
  db.updateRecord(editor,shared,record,fresh);
  sameBytes(db.readRecord(editor,shared,record));
});

test('collection handles are scoped and payload must be bounded opaque bytes',t=>{
  const db=setup(t);
  db.createCollection(owner,personal,id(30),false);
  assert.throws(()=>db.createRecord(editor,shared,id(31),id(30),false,fresh),/access_denied/);
  assert.throws(()=>db.updateRecord(editor,shared,record,'plaintext'),/invalid_request/);
  assert.throws(()=>db.updateRecord(editor,shared,record,new Uint8Array(300_000)),/invalid_request/);
  sameBytes(db.readRecord(editor,shared,record));
});
