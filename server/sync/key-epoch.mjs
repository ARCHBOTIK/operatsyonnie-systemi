import { DatabaseSync } from 'node:sqlite';
import { AccessError, validId } from './workspace-access.mjs';

const guard = (condition,code='access_denied') => { if (!condition) throw new AccessError(code); };
const active = new Set(['owner','editor','viewer']);
const validActor = a => validId(a?.subject) && validId(a?.device);
const validVersion = n => Number.isSafeInteger(n) && n>=1;
const maxGrantMs = 7*86_400_000;
const duration = n => validVersion(n) && n>=1000 && n<=maxGrantMs;
const maxClock = 8_640_000_000_000_000 - maxGrantMs;
const envelope = b => b instanceof Uint8Array && b.byteLength>=28 && b.byteLength<=4096;

// Unmounted reference authority for one uniform visibility scope per vault. When wired,
// caller identities and device registrations must come from the verified enrollment service.
export function openKeyEpoch({database=':memory:',now=Date.now}={}) {
  const db=new DatabaseSync(database);
  db.exec(`
    PRAGMA foreign_keys=ON;
    CREATE TABLE IF NOT EXISTS vault_epoch (
      vault TEXT PRIMARY KEY, epoch INTEGER NOT NULL, seq INTEGER NOT NULL, rotating INTEGER NOT NULL CHECK(rotating IN(0,1)));
    CREATE TABLE IF NOT EXISTS epoch_members (
      vault TEXT NOT NULL REFERENCES vault_epoch(vault), subject TEXT NOT NULL, role TEXT NOT NULL
      CHECK(role IN('owner','editor','viewer','revoked')), PRIMARY KEY(vault,subject));
    CREATE TABLE IF NOT EXISTS grant_clock (
      singleton INTEGER PRIMARY KEY CHECK(singleton=1), floor_ms INTEGER NOT NULL);
    INSERT OR IGNORE INTO grant_clock VALUES(1,0);
    CREATE TABLE IF NOT EXISTS epoch_expiry (
      vault TEXT NOT NULL, subject TEXT NOT NULL, expires_ms INTEGER NOT NULL,
      PRIMARY KEY(vault,subject), FOREIGN KEY(vault,subject) REFERENCES epoch_members(vault,subject));
    CREATE INDEX IF NOT EXISTS epoch_expiry_due ON epoch_expiry(vault,expires_ms);
    CREATE TABLE IF NOT EXISTS epoch_devices (
      vault TEXT NOT NULL, device TEXT NOT NULL, subject TEXT NOT NULL, enabled INTEGER NOT NULL CHECK(enabled IN(0,1)),
      FOREIGN KEY(vault,subject) REFERENCES epoch_members(vault,subject), PRIMARY KEY(vault,device));
    CREATE TABLE IF NOT EXISTS key_envelopes (
      vault TEXT NOT NULL, epoch INTEGER NOT NULL, device TEXT NOT NULL, box BLOB NOT NULL,
      FOREIGN KEY(vault,device) REFERENCES epoch_devices(vault,device), PRIMARY KEY(vault,epoch,device));
    CREATE TABLE IF NOT EXISTS epoch_writes (
      vault TEXT NOT NULL, epoch INTEGER NOT NULL, op TEXT NOT NULL, body BLOB NOT NULL,
      FOREIGN KEY(vault) REFERENCES vault_epoch(vault), PRIMARY KEY(vault,op));
  `);
  const q = sql=>db.prepare(sql);
  const state = q('SELECT epoch,seq,rotating FROM vault_epoch WHERE vault=?');
  const role = q('SELECT role FROM epoch_members WHERE vault=? AND subject=?');
  const devices = q(`SELECT d.device FROM epoch_devices d JOIN epoch_members m USING(vault,subject)
    WHERE d.vault=? AND d.enabled=1 AND m.role!='revoked'`);
  const authenticated = q(`SELECT m.role FROM epoch_devices d JOIN epoch_members m USING(vault,subject)
    WHERE d.vault=? AND d.subject=? AND d.device=? AND d.enabled=1`);
  const packageFor = q('SELECT box FROM key_envelopes WHERE vault=? AND epoch=? AND device=?');
  const packagesFor = q('SELECT device,box FROM key_envelopes WHERE vault=? AND epoch=?');
  const mark = q('UPDATE vault_epoch SET seq=seq+1,rotating=1 WHERE vault=?');
  const due=q('SELECT subject FROM epoch_expiry WHERE vault=? AND expires_ms<=?');
  const expiry=q('SELECT expires_ms AS expiresAt FROM epoch_expiry WHERE vault=? AND subject=?');
  const endMember=q("UPDATE epoch_members SET role='revoked' WHERE vault=? AND subject=? AND role IN('viewer','editor')");
  const endDevices=q('UPDATE epoch_devices SET enabled=0 WHERE vault=? AND subject=?');
  const deleteExpiry=q('DELETE FROM epoch_expiry WHERE vault=? AND subject=?');
  const clockRead=q('SELECT floor_ms FROM grant_clock WHERE singleton=1');
  const clockWrite=q('UPDATE grant_clock SET floor_ms=? WHERE singleton=1');

  function transaction(fn,vault) {
    db.exec('BEGIN IMMEDIATE');
    try {
      const wall=now();
      guard(Number.isSafeInteger(wall)&&wall>=0&&wall<=maxClock,'clock_unavailable');
      const old=clockRead.get().floor_ms;
      const instant=Math.max(old,wall);
      if (instant!==old) clockWrite.run(instant);
      let expired=0;
      if (validId(vault)) {
        for(const {subject} of due.all(vault,instant)) {
          if (endMember.run(vault,subject).changes) {
            endDevices.run(vault,subject);
            expired++;
          }
          deleteExpiry.run(vault,subject);
        }
        if(expired) mark.run(vault);
      }
      db.exec('SAVEPOINT business');
      let value;
      try {value=fn(instant,expired);}
      catch(error) {
        if (!(error instanceof AccessError)) throw error;
        db.exec('ROLLBACK TO business; RELEASE business; COMMIT');
        return {denied:error};
      }
      db.exec('RELEASE business; COMMIT');
      return {value};
    } catch (error) { db.exec('ROLLBACK'); throw error; }
  }
  function apply(vault,fn) {
    const result=transaction(fn,vault);
    if (result.denied) throw result.denied;
    return result.value;
  }
  function access(actor,vault) {
    guard(validActor(actor)&&validId(vault),'invalid_request');
    return authenticated.get(vault,actor.subject,actor.device)?.role;
  }
  function owner(actor,vault) { guard(access(actor,vault)==='owner'); }
  return {
    close:()=>db.close(),
    provision(vault,actor,initialEnvelope) {
      guard(validId(vault)&&validActor(actor)&&envelope(initialEnvelope),'invalid_request');
      return apply(vault,()=>{
        q('INSERT INTO vault_epoch VALUES(?,1,1,0)').run(vault);
        q('INSERT INTO epoch_members VALUES(?,?,?)').run(vault,actor.subject,'owner');
        q('INSERT INTO epoch_devices VALUES(?,?,?,1)').run(vault,actor.device,actor.subject);
        q('INSERT INTO key_envelopes VALUES(?,1,?,?)').run(vault,actor.device,initialEnvelope);
      });
    },
    // Newly accepted members/devices have no usable envelope until a fresh activation.
    // Previously disabled device IDs are not reused.
    addVerifiedDevice(actor,vault,target,newRole,{durationMs=null}={}) {
      guard(validActor(target)&&['editor','viewer'].includes(newRole)
        && (durationMs===null || duration(durationMs)),'invalid_request');
      return apply(vault,instant=>{
        owner(actor,vault);
        const previous=role.get(vault,target.subject)?.role;
        guard(!previous || previous===newRole || previous==='revoked');
        guard(durationMs===null || !previous || previous==='revoked','renewal_required');
        q(`INSERT INTO epoch_members VALUES(?,?,?) ON CONFLICT(vault,subject)
           DO UPDATE SET role=excluded.role`).run(vault,target.subject,newRole);
        q('INSERT INTO epoch_devices VALUES(?,?,?,1)').run(vault,target.device,target.subject);
        if(durationMs!==null) q('INSERT INTO epoch_expiry VALUES(?,?,?)').run(vault,target.subject,instant+durationMs);
        mark.run(vault);
      });
    },
    revokeMember(actor,vault,subject) {
      guard(validId(subject),'invalid_request');
      return apply(vault,()=>{
        owner(actor,vault);
        guard(['editor','viewer'].includes(role.get(vault,subject)?.role));
        q("UPDATE epoch_members SET role='revoked' WHERE vault=? AND subject=?").run(vault,subject);
        endDevices.run(vault,subject);
        deleteExpiry.run(vault,subject);
        mark.run(vault);
      });
    },
    expiryStatus(actor,vault) {
      return apply(vault,instant=>{
        guard(active.has(access(actor,vault)));
        const entry=expiry.get(vault,actor.subject);
        return {serverNow:instant,expiresAt:entry?.expiresAt??null,
          warning:entry!==undefined&&entry.expiresAt-instant<=86_400_000};
      });
    },
    expireDue(actor,vault) {
      return apply(vault,(_,expired)=>{
        owner(actor,vault);
        return expired;
      });
    },
    renewTemporary(actor,vault,subject,durationMs) {
      guard(validId(subject)&&duration(durationMs),'invalid_request');
      return apply(vault,instant=>{
        owner(actor,vault);
        const previous=expiry.get(vault,subject);
        guard(previous && ['editor','viewer'].includes(role.get(vault,subject)?.role)
          && instant+durationMs>previous.expiresAt,'renewal_denied');
        q('UPDATE epoch_expiry SET expires_ms=? WHERE vault=? AND subject=?').run(instant+durationMs,vault,subject);
        return instant+durationMs;
      });
    },
    changeRole(actor,vault,subject,newRole) {
      guard(validId(subject)&&['editor','viewer'].includes(newRole),'invalid_request');
      return apply(vault,()=>{
        owner(actor,vault);
        guard(['editor','viewer'].includes(role.get(vault,subject)?.role));
        q('UPDATE epoch_members SET role=? WHERE vault=? AND subject=?').run(newRole,vault,subject);
        mark.run(vault);
      });
    },
    inspect(actor,vault) {
      return apply(vault,()=>{
        owner(actor,vault);
        const s=state.get(vault);
        return {...s,recipients:devices.all(vault).map(row=>row.device).sort()};
      });
    },
    activate(actor,vault,expectedSeq,nextEpoch,packages) {
      guard(validVersion(expectedSeq)&&validVersion(nextEpoch)&&Array.isArray(packages)
        && packages.length<=1024
        && packages.every(row=>validId(row?.device)&&envelope(row.box)),'invalid_request');
      return apply(vault,()=>{
        owner(actor,vault);
        const s=state.get(vault);
        const got=new Map(packages.map(row=>[row.device,row.box]));
        if (s.rotating===0 && s.seq===expectedSeq+1 && s.epoch===nextEpoch) {
          // A lost response can be retried while this is still the current plan.
          const stored=packagesFor.all(vault,nextEpoch);
          guard(got.size===packages.length && stored.length===got.size &&
            stored.every(({device,box})=>got.has(device)&&Buffer.compare(got.get(device),box)===0),
          'rotation_conflict');
          return;
        }
        guard(s.rotating===1 && s.seq===expectedSeq && nextEpoch===s.epoch+1,'rotation_conflict');
        const expected=devices.all(vault);
        guard(got.size===packages.length && expected.length===got.size && expected.every(x=>got.has(x.device)),
          'recipient_mismatch');
        const insert=q('INSERT INTO key_envelopes VALUES(?,?,?,?)');
        for (const [device,box] of got) insert.run(vault,nextEpoch,device,box);
        q('UPDATE vault_epoch SET epoch=?,seq=seq+1,rotating=0 WHERE vault=?').run(nextEpoch,vault);
      });
    },
    currentEnvelope(actor,vault) {
      return apply(vault,()=>{
        if (!active.has(access(actor,vault))) return undefined;
        const s=state.get(vault);
        return s.rotating ? undefined : packageFor.get(vault,s.epoch,actor.device)?.box;
      });
    },
    append(actor,vault,op,epoch,body) {
      guard(validId(op)&&validVersion(epoch)&&body instanceof Uint8Array&&body.byteLength>=28
        && body.byteLength<=256*1024,'invalid_request');
      return apply(vault,()=>{
        guard(['owner','editor'].includes(access(actor,vault)));
        const s=state.get(vault);
        guard(!s.rotating&&s.epoch===epoch&&packageFor.get(vault,epoch,actor.device),'rotation_required');
        q('INSERT INTO epoch_writes VALUES(?,?,?,?)').run(vault,epoch,op,body);
      });
    },
    readCurrent(actor,vault) {
      return apply(vault,()=>{
        if (!active.has(access(actor,vault))) return undefined;
        const s=state.get(vault);
        if (s.rotating || !packageFor.get(vault,s.epoch,actor.device)) return undefined;
        return q('SELECT body FROM epoch_writes WHERE vault=? AND epoch=? ORDER BY rowid').all(vault,s.epoch).map(r=>r.body);
      });
    }
  };
}
