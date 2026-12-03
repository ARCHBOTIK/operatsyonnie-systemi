import { createHmac } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { AccessError,validId } from './workspace-access.mjs';

const kinds=new Set(['device_registered','device_revoked','login','access_denied','invite_issued',
  'invite_cancelled','invite_accepted','permission_changed','key_rotated','record_deleted','export']);
const results=new Set(['accepted','denied','failed']);
const DAY=86_400_000;
const allowed=(value, min,max)=>Number.isSafeInteger(value)&&value>=min&&value<=max;

// Fixed schema; records may supply typed verified identity only; never request bodies, URLs,
// raw addresses, tokens, user-supplied record names or exceptions.
export function openSecurityAudit({database=':memory:',key,canReview,now=Date.now,retentionMs=30*DAY,
  maxEvents=50_000}={}) {
  if (!(key instanceof Uint8Array) || key.byteLength!==32 || typeof canReview!=='function'
    || !allowed(retentionMs,DAY,90*DAY)||!allowed(maxEvents,1,1_000_000))
    throw new TypeError('Audit needs a separate key, review policy and bounded retention');
  const hmacKey=Buffer.from(key);
  const db=new DatabaseSync(database);
  db.exec(`PRAGMA secure_delete=ON;
      CREATE TABLE IF NOT EXISTS security_audit (
      sequence INTEGER PRIMARY KEY, ts INTEGER NOT NULL, scope TEXT NOT NULL, action TEXT NOT NULL,
      outcome TEXT NOT NULL, actor TEXT, device TEXT);
      CREATE INDEX IF NOT EXISTS audit_by_scope ON security_audit(scope,sequence);
      CREATE INDEX IF NOT EXISTS audit_by_time ON security_audit(ts);`);
  const query=sql=>db.prepare(sql);
  const append=query('INSERT INTO security_audit(ts,scope,action,outcome,actor,device) VALUES(?,?,?,?,?,?)');
  const old=query('DELETE FROM security_audit WHERE ts<=?');
  const overflow=query(`DELETE FROM security_audit WHERE sequence IN
    (SELECT sequence FROM security_audit ORDER BY sequence DESC LIMIT -1 OFFSET ?)`);
  const visible=query(`SELECT ts,action,outcome,actor,device FROM security_audit
    WHERE scope=? AND ts>? ORDER BY sequence DESC LIMIT ?`);
  const tag=(namespace,value)=>createHmac('sha256',hmacKey).update(namespace+'\0'+value,'ascii').digest('hex').slice(0,32);
  const purge=instant=>old.run(instant-retentionMs);
  function time() {
    const instant=now();
    if (!allowed(instant,0,8_640_000_000_000_000)) throw new TypeError('invalid audit clock');
    return instant;
  }
  return {
    append(event) {
      if (!kinds.has(event?.action)||!results.has(event?.outcome)||!validId(event?.vault))
        throw new TypeError('unsupported audit event');
      const instant=time(),scope=tag('vault',event.vault);
      const actor=validId(event.subject)?tag(`actor:${scope}`,event.subject):null;
      const device=validId(event.device)?tag(`device:${scope}`,event.device):null;
      db.exec('BEGIN IMMEDIATE');
      try {
        purge(instant);
        append.run(instant,scope,event.action,event.outcome,actor,device);
        overflow.run(maxEvents);
        db.exec('COMMIT');
      } catch(e) {db.exec('ROLLBACK');throw e;}
    },
    read(caller,vault,limit=100) {
      if (!validId(vault)||!validId(caller?.subject)||!validId(caller?.device)||canReview(caller,vault)!==true)
        throw new AccessError('access_denied');
      if (!allowed(limit,1,500)) throw new AccessError('invalid_request');
      return visible.all(tag('vault',vault),time()-retentionMs,limit).map(row=>({...row}));
    },
    prune() {return purge(time()).changes;},
    close() {try {db.close();} finally {hmacKey.fill(0);}}
  };
}
