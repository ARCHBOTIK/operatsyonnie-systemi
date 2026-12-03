import { DatabaseSync } from 'node:sqlite';
import { AccessError, validId } from './workspace-access.mjs';

const guard = (condition,code='access_denied') => { if (!condition) throw new AccessError(code); };
const active = new Set(['owner','editor','viewer']);
const validActor = a => validId(a?.subject) && validId(a?.device);
const validVersion = n => Number.isSafeInteger(n) && n>=1;
const envelope = b => b instanceof Uint8Array && b.byteLength>=28 && b.byteLength<=4096;

// Unmounted reference authority for one uniform visibility scope per vault. When wired,
// caller identities and device registrations must come from the verified enrollment service.
export function openKeyEpoch({database=':memory:'}={}) {
  const db=new DatabaseSync(database);
  db.exec(`
    PRAGMA foreign_keys=ON;
    CREATE TABLE IF NOT EXISTS vault_epoch (
      vault TEXT PRIMARY KEY, epoch INTEGER NOT NULL, seq INTEGER NOT NULL, rotating INTEGER NOT NULL CHECK(rotating IN(0,1)));
    CREATE TABLE IF NOT EXISTS epoch_members (
      vault TEXT NOT NULL REFERENCES vault_epoch(vault), subject TEXT NOT NULL, role TEXT NOT NULL
      CHECK(role IN('owner','editor','viewer','revoked')), PRIMARY KEY(vault,subject));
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
  const mark = q('UPDATE vault_epoch SET seq=seq+1,rotating=1 WHERE vault=?');
  function transaction(fn) {
    db.exec('BEGIN IMMEDIATE');
    try {const value=fn();db.exec('COMMIT');return value;}
    catch (error) {db.exec('ROLLBACK');throw error;}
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
      return transaction(()=>{
        q('INSERT INTO vault_epoch VALUES(?,1,1,0)').run(vault);
        q('INSERT INTO epoch_members VALUES(?,?,?)').run(vault,actor.subject,'owner');
        q('INSERT INTO epoch_devices VALUES(?,?,?,1)').run(vault,actor.device,actor.subject);
        q('INSERT INTO key_envelopes VALUES(?,1,?,?)').run(vault,actor.device,initialEnvelope);
      });
    },
    // Newly accepted members/devices have no usable envelope until a fresh activation.
    // Previously disabled device IDs are not reused.
    addVerifiedDevice(actor,vault,target,newRole) {
      guard(validActor(target)&&['editor','viewer'].includes(newRole),'invalid_request');
      return transaction(()=>{
        owner(actor,vault);
        const previous=role.get(vault,target.subject)?.role;
        guard(!previous || previous===newRole || previous==='revoked');
        q(`INSERT INTO epoch_members VALUES(?,?,?) ON CONFLICT(vault,subject)
           DO UPDATE SET role=excluded.role`).run(vault,target.subject,newRole);
        q('INSERT INTO epoch_devices VALUES(?,?,?,1)').run(vault,target.device,target.subject);
        mark.run(vault);
      });
    },
    revokeMember(actor,vault,subject) {
      guard(validId(subject),'invalid_request');
      return transaction(()=>{
        owner(actor,vault);
        guard(['editor','viewer'].includes(role.get(vault,subject)?.role));
        q("UPDATE epoch_members SET role='revoked' WHERE vault=? AND subject=?").run(vault,subject);
        q('UPDATE epoch_devices SET enabled=0 WHERE vault=? AND subject=?').run(vault,subject);
        mark.run(vault);
      });
    },
    changeRole(actor,vault,subject,newRole) {
      guard(validId(subject)&&['editor','viewer'].includes(newRole),'invalid_request');
      return transaction(()=>{
        owner(actor,vault);
        guard(['editor','viewer'].includes(role.get(vault,subject)?.role));
        q('UPDATE epoch_members SET role=? WHERE vault=? AND subject=?').run(newRole,vault,subject);
        mark.run(vault);
      });
    },
    inspect(actor,vault) {
      return transaction(()=>{
        owner(actor,vault);
        const s=state.get(vault);
        return {...s,recipients:devices.all(vault).map(row=>row.device).sort()};
      });
    },
    activate(actor,vault,expectedSeq,nextEpoch,packages) {
      guard(validVersion(expectedSeq)&&validVersion(nextEpoch)&&Array.isArray(packages)
        && packages.length<=1024
        && packages.every(row=>validId(row?.device)&&envelope(row.box)),'invalid_request');
      return transaction(()=>{
        owner(actor,vault);
        const s=state.get(vault);
        guard(s.rotating===1 && s.seq===expectedSeq && nextEpoch===s.epoch+1,'rotation_conflict');
        const got=new Map(packages.map(row=>[row.device,row.box]));
        const expected=devices.all(vault);
        guard(got.size===packages.length && expected.length===got.size && expected.every(x=>got.has(x.device)),
          'recipient_mismatch');
        const insert=q('INSERT INTO key_envelopes VALUES(?,?,?,?)');
        for (const [device,box] of got) insert.run(vault,nextEpoch,device,box);
        q('UPDATE vault_epoch SET epoch=?,seq=seq+1,rotating=0 WHERE vault=?').run(nextEpoch,vault);
      });
    },
    currentEnvelope(actor,vault) {
      return transaction(()=>{
        if (!active.has(access(actor,vault))) return undefined;
        const s=state.get(vault);
        return s.rotating ? undefined : packageFor.get(vault,s.epoch,actor.device)?.box;
      });
    },
    append(actor,vault,op,epoch,body) {
      guard(validId(op)&&validVersion(epoch)&&body instanceof Uint8Array&&body.byteLength>=28
        && body.byteLength<=256*1024,'invalid_request');
      return transaction(()=>{
        guard(['owner','editor'].includes(access(actor,vault)));
        const s=state.get(vault);
        guard(!s.rotating&&s.epoch===epoch&&packageFor.get(vault,epoch,actor.device),'rotation_required');
        q('INSERT INTO epoch_writes VALUES(?,?,?,?)').run(vault,epoch,op,body);
      });
    },
    readCurrent(actor,vault) {
      return transaction(()=>{
        if (!active.has(access(actor,vault))) return undefined;
        const s=state.get(vault);
        if (s.rotating || !packageFor.get(vault,s.epoch,actor.device)) return undefined;
        return q('SELECT body FROM epoch_writes WHERE vault=? AND epoch=? ORDER BY rowid').all(vault,s.epoch).map(r=>r.body);
      });
    }
  };
}
