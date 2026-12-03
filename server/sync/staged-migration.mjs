import { DatabaseSync } from 'node:sqlite';
import { createHash, randomUUID } from 'node:crypto';
import { lstatSync, realpathSync } from 'node:fs';
import { join } from 'node:path';
import { AccessError, validId } from './workspace-access.mjs';

const sides=new Set(['source','target']);
const guard=(ok,error='cutover_conflict')=>{if(!ok) throw new AccessError(error);};
const maxBytes=64*1024*1024;
const maxRows=50_000;
const maxPage=128;
const fields=['deleted','envelope','parent','record','revision'];
const order=(a,b)=>a.revision<b.revision?-1:a.revision>b.revision?1:0;
const canonical=batch=>JSON.stringify(batch.map(r=>[r.record,r.revision,r.parent,r.deleted,r.envelope]));
const digest=batch=>createHash('sha256').update(canonical(batch),'utf8').digest('hex');

function row(data) {
  guard(data && Object.keys(data).sort().join(',')===fields.join(',')
    && validId(data.record)&&validId(data.revision)
    && (data.parent===null||validId(data.parent)&&data.parent!==data.revision)
    && typeof data.deleted==='boolean'
    && typeof data.envelope==='string'&&data.envelope.length<=349_526
    && /^[A-Za-z0-9_-]+$/.test(data.envelope),'invalid_snapshot');
  const bytes=Buffer.from(data.envelope,'base64url');
  guard(bytes.length>=28 && bytes.length<=256*1024 && bytes.toString('base64url')===data.envelope,'invalid_snapshot');
  return {...data};
}

function verifyHistory(batch) {
  const parentOf=new Map(batch.map(entry=>[entry.revision,entry]));
  const checked=new Set();
  for (const entry of batch) {
    const seen=new Set();
    let at=entry;
    while (at && !checked.has(at.revision)) {
      guard(!seen.has(at.revision),'invalid_snapshot');
      seen.add(at.revision);
      if (at.parent===null) break;
      const previous=parentOf.get(at.parent);
      guard(previous?.record===at.record,'invalid_snapshot');
      at=previous;
    }
    for (const id of seen) checked.add(id);
  }
}

// Rehearsal only. Both SQLite stores are local files in DELETE journal mode with a
// third file acting as one transactional write fence. Not a distributed authority.
export function openMigrationFixture(root) {
  const directory=realpathSync(root);
  const localFile=name=>{
    const f=join(directory,name);
    const stat=lstatSync(f,{throwIfNoEntry:false});
    guard(!stat||stat.isFile()&&stat.nlink===1,'invalid_fixture');
    return f;
  };
  const db=new DatabaseSync(localFile('fence.sqlite'));
  const q=sql=>db.prepare(sql);
  try {
    db.exec('PRAGMA main.journal_mode=DELETE; PRAGMA main.synchronous=FULL');
    for (const side of sides) {
      q(`ATTACH DATABASE ? AS ${side}`).run(localFile(side+'.sqlite'));
      db.exec(`PRAGMA ${side}.journal_mode=DELETE; PRAGMA ${side}.synchronous=FULL;
        CREATE TABLE IF NOT EXISTS ${side}.events(revision TEXT PRIMARY KEY, body TEXT NOT NULL);`);
    }
    db.exec(`
      CREATE TABLE IF NOT EXISTS authority (singleton INTEGER PRIMARY KEY CHECK(singleton=1),
        side TEXT CHECK(side IN('source','target')), generation INTEGER NOT NULL,
        sourceSeq INTEGER NOT NULL, targetSeq INTEGER NOT NULL);
      INSERT OR IGNORE INTO authority VALUES(1,'source',1,0,0);
      CREATE TABLE IF NOT EXISTS staging (singleton INTEGER PRIMARY KEY CHECK(singleton=1),
        id TEXT NOT NULL, sourceGeneration INTEGER NOT NULL, sourceSeq INTEGER NOT NULL,
        expectedCount INTEGER NOT NULL, expectedHash TEXT NOT NULL, bytesUsed INTEGER NOT NULL,
        state TEXT NOT NULL CHECK(state IN('copying','active')));
      CREATE TABLE IF NOT EXISTS staging_events(revision TEXT PRIMARY KEY, body TEXT NOT NULL);
    `);
  } catch(e) {db.close();throw e;}
  const state=q('SELECT side,generation,sourceSeq,targetSeq FROM authority WHERE singleton=1');
  const plan=q('SELECT * FROM staging WHERE singleton=1');
  const staged=q('SELECT body FROM staging_events ORDER BY revision');
  const cleanup=()=>db.exec('DELETE FROM staging_events; DELETE FROM staging;');
  const from=side=>q(`SELECT body FROM ${side}.events ORDER BY revision`).all().map(row=>JSON.parse(row.body));
  const assertSide=side=>guard(sides.has(side),'invalid_side');
  const mark=()=>state.get();
  function tx(fn) {
    db.exec('BEGIN IMMEDIATE');
    try {const value=fn();db.exec('COMMIT');return value;}
    catch(e){db.exec('ROLLBACK');throw e;}
  }
  return {
    close:()=>db.close(),
    authority:mark,
    append(side,generation,entry) {
      assertSide(side);
      const data=row(entry);
      return tx(()=>{
        const s=mark();
        guard(s.side===side&&s.generation===generation,'stale_authority');
        const prior=q(`SELECT body FROM ${side}.events WHERE revision=?`);
        if(entry.parent!==null) {
          const parent=prior.get(entry.parent);
          guard(parent&&JSON.parse(parent.body).record===entry.record,'invalid_history');
        }
        const usage=q(`SELECT COUNT(*) AS n,COALESCE(SUM(length(body)),0) AS bytes FROM ${side}.events`).get();
        const encoded=JSON.stringify(data);
        guard(usage.n<maxRows&&usage.bytes+Buffer.byteLength(encoded)<=maxBytes,'snapshot_limit');
        q(`INSERT INTO ${side}.events VALUES(?,?)`).run(data.revision,encoded);
        q(`UPDATE authority SET ${side}Seq=${side}Seq+1 WHERE singleton=1`).run();
      });
    },
    read(side,generation) {
      assertSide(side);
      return tx(()=>{
        const s=mark();guard(s.side===side&&s.generation===generation,'stale_authority');
        return from(side);
      });
    },
    exportSource() {
      return tx(()=>{
        const s=mark();
        guard(s.side==='source');
        const batch=from('source').sort(order);
        verifyHistory(batch);
        return {batch,manifest:{generation:s.generation,seq:s.sourceSeq,count:batch.length,hash:digest(batch)}};
      });
    },
    start(manifest) {
      return tx(()=>{
        const s=mark();
        guard(!plan.get()&&s.side==='source'&&s.generation===manifest?.generation&&s.sourceSeq===manifest.seq);
        guard(Number.isSafeInteger(manifest.count)&&manifest.count>=0&&manifest.count<=maxRows
          && typeof manifest.hash==='string'&&/^[a-f0-9]{64}$/.test(manifest.hash),'invalid_snapshot');
        guard(q('SELECT COUNT(*) AS rows FROM target.events').get().rows===0,'target_not_empty');
        const id=randomUUID();
        q("INSERT INTO staging VALUES (1,?,?,?,?,?,0,'copying')").run(id,manifest.generation,manifest.seq,manifest.count,manifest.hash);
        return id;
      });
    },
    stagePage(id,events) {
      guard(validId(id)&&Array.isArray(events)&&events.length>0&&events.length<=maxPage,'invalid_snapshot');
      const batch=events.map(row);
      return tx(()=>{
        const p=plan.get();
        guard(p?.id===id&&p.state==='copying');
        let bytes=p.bytesUsed;
        const old=q('SELECT body FROM staging_events WHERE revision=?');
        const insert=q('INSERT INTO staging_events VALUES(?,?)');
        for(const entry of batch) {
          const previous=old.get(entry.revision);
          if(previous) guard(digest([JSON.parse(previous.body)])===digest([entry]),'invalid_snapshot');
          else {
            const json=JSON.stringify(entry);
            bytes+=Buffer.byteLength(json);
            guard(bytes<=maxBytes,'snapshot_limit');
            insert.run(entry.revision,json);
          }
        }
        guard(q('SELECT COUNT(*) AS rows FROM staging_events').get().rows<=p.expectedCount,'invalid_snapshot');
        q('UPDATE staging SET bytesUsed=? WHERE singleton=1').run(bytes);
      });
    },
    activate(id,confirmed) {
      return tx(()=>{
        const p=plan.get(),s=mark();
        guard(confirmed===true&&p?.id===id&&p.state==='copying'&&s.side==='source'
          &&s.generation===p.sourceGeneration&&s.sourceSeq===p.sourceSeq,'stale_source');
        const target=q('SELECT COUNT(*) AS rows FROM target.events').get();
        guard(target.rows===0,'target_not_empty');
        const batch=staged.all().map(row=>JSON.parse(row.body));
        guard(batch.length===p.expectedCount&&digest(batch)===p.expectedHash,'unverified_copy');
        // Compare against the actual authoritative source, never trust client manifest alone.
        guard(digest(from('source'))===p.expectedHash,'stale_source');
        verifyHistory(batch);
        db.exec("INSERT INTO target.events SELECT * FROM staging_events; UPDATE staging SET state='active';");
        q("UPDATE authority SET side='target',generation=generation+1,targetSeq=? WHERE singleton=1").run(p.sourceSeq);
        return mark();
      });
    },
    cancel(id) {
      return tx(()=>{
        const p=plan.get();
        guard(p?.id===id&&p.state==='copying'&&mark().side==='source');
        cleanup();
        return mark();
      });
    },
    rollbackPristine(id, confirmed) {
      return tx(()=>{
        const p=plan.get(),s=mark();
        guard(confirmed===true&&p?.id===id&&p.state==='active'&&s.side==='target'&&s.targetSeq===p.sourceSeq,
          'reverse_migration_required');
        guard(digest(from('source'))===p.expectedHash && digest(from('target'))===p.expectedHash,'unverified_copy');
        db.exec("DELETE FROM target.events; UPDATE authority SET side='source',generation=generation+1,targetSeq=0;");
        cleanup();
        return mark();
      });
    }
  };
}
