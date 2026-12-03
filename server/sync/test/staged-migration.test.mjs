import assert from 'node:assert/strict';
import {test} from 'node:test';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {randomBytes} from 'node:crypto';
import {openMigrationFixture} from '../staged-migration.mjs';
const id=n=>'00000000-0000-4000-8000-'+n.toString(16).padStart(12,'0');
const row=(record,revision,parent=null,deleted=false)=>({record:id(record),revision:id(revision),
  parent:parent===null?null:id(parent),deleted,envelope:randomBytes(72).toString('base64url')});
function setup(t) {
  const root=mkdtempSync(join(tmpdir(),'sp-cutover-'));
  let fixture=openMigrationFixture(root);
  const all=[row(1,11),row(1,12,11),row(1,13,11),row(2,21),row(2,22,21,true)];
  for(const entry of all) fixture.append('source',1,entry);
  t.after(()=>{fixture.close();rmSync(root,{recursive:true,force:true});});
  return {all,get db(){return fixture;},reopen(){fixture.close();fixture=openMigrationFixture(root);}};
}
test('snapshot copies ciphertext, divergent versions and tombstones; stale source fenced',t=>{
  const {db,all}=setup(t);
  const {batch,manifest}=db.exportSource();
  const id=db.start(manifest);
  db.stagePage(id,batch.slice(0,2));
  db.stagePage(id,batch.slice(0,2));
  db.stagePage(id,batch.slice(2));
  assert.throws(()=>db.activate(id,false),/stale_source/);
  const next=db.activate(id,true);
  assert.equal(next.side,'target');
  assert.equal(next.generation,2);
  assert.deepEqual(db.read('target',2),all);
  assert.throws(()=>db.append('source',1,row(3,31)),/stale_authority/);
  assert.throws(()=>db.read('source',2),/stale_authority/);
});
test('copy interruption and reopen preserve source; cancellation changes neither history nor authority',t=>{
  const x=setup(t);
  const {batch,manifest}=x.db.exportSource();
  const m=x.db.start(manifest);
  x.db.stagePage(m,batch.slice(0,2));
  x.reopen();
  assert.throws(()=>x.db.activate(m,true),/unverified_copy/);
  assert.deepEqual(x.db.read('source',1),x.all);
  const newEntry=row(4,40);
  x.db.append('source',1,newEntry);
  x.db.stagePage(m,batch.slice(2));
  assert.throws(()=>x.db.activate(m,true),/stale_source/);
  assert.equal(x.db.cancel(m).side,'source');
  assert.deepEqual(x.db.read('source',1),[...x.all,newEntry]);
  assert.throws(()=>x.db.read('target',1),/stale_authority/);
});
test('altered envelopes cannot be staged over a receipt or activated',t=>{
  const {db}=setup(t);
  const {batch,manifest}=db.exportSource();
  let m=db.start(manifest);
  db.stagePage(m,batch.slice(0,1));
  assert.throws(()=>db.stagePage(m,[{...batch[0],envelope:row(2,11).envelope}]),/invalid_snapshot/);
  db.cancel(m);
  m=db.start(manifest);
  db.stagePage(m,[{...batch[0],envelope:row(2,11).envelope},...batch.slice(1)]);
  assert.throws(()=>db.activate(m,true),/unverified_copy/);
  assert.equal(db.authority().side,'source');
});
test('verified rollback only before writes, with a new fence generation',t=>{
  const {db,all}=setup(t);
  const copy=()=>{
    const {batch,manifest}=db.exportSource();
    const m=db.start(manifest);
    db.stagePage(m,batch);
    return [m,db.activate(m,true)];
  };
  let [m,s]=copy();
  assert.throws(()=>db.rollbackPristine(m,false),/reverse_migration_required/);
  const back=db.rollbackPristine(m,true);
  assert.equal(back.generation,s.generation+1);
  assert.deepEqual(db.read('source',back.generation),all);
  assert.throws(()=>db.append('target',s.generation,row(9,99)),/stale_authority/);
  [m,s]=copy();
  const added=row(9,99);
  db.append('target',s.generation,added);
  assert.throws(()=>db.rollbackPristine(m,true),/reverse_migration_required/);
  assert.deepEqual(db.read('target',s.generation),[...all,added]);
});
