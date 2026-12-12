import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import { fields, invalid, SyncProblem, UUID } from './store.mjs';

const denied=()=>new SyncProblem(403,'rotation_unavailable');
const conflict=()=>new SyncProblem(409,'rotation_conflict');
const digest=b=>createHash('sha256').update(b).digest();
const validId=s=>typeof s==='string'&&UUID.test(s);
// Shares the enrollment authority's transaction, identities, ACL and clock.
// Only the already approved HPKE v2 box and receipt transcript are used.
export function prepareEnrollmentRotation(db,h) {
  const {origin,tx,instant,genesis,identity,scope,owner,nonce,bytes,proves,receiptTranscript,tokenHash}=h;
  const q=sql=>db.prepare(sql);
  db.exec(`CREATE TABLE IF NOT EXISTS enrollment_rotations(vault TEXT PRIMARY KEY,operation TEXT UNIQUE NOT NULL,
    version INTEGER NOT NULL,previous TEXT NOT NULL,next TEXT NOT NULL,recipients TEXT NOT NULL,phase TEXT NOT NULL,target TEXT);
    CREATE TABLE IF NOT EXISTS rotation_packets(vault TEXT NOT NULL,operation TEXT NOT NULL,device TEXT NOT NULL,
    request TEXT UNIQUE NOT NULL,challenge TEXT NOT NULL,expires INTEGER NOT NULL,packet TEXT NOT NULL,
    commitment BLOB NOT NULL,receipt_hash BLOB,PRIMARY KEY(vault,operation,device));`);
  if(!q('PRAGMA table_info(enrollment_rotations)').all().some(c=>c.name==='target'))db.exec('ALTER TABLE enrollment_rotations ADD COLUMN target TEXT');
  const plan=v=>q('SELECT * FROM enrollment_rotations WHERE vault=?').get(v);
  async function exclusive(work) {
    // Deliberately hold the ACL write lock across this bounded control operation.
    // Other authority transactions fail closed instead of changing recipients
    // between the reviewed snapshot and the independent successor CAS.
    db.exec('BEGIN IMMEDIATE');
    try {const result=await work();db.exec('COMMIT');return result;}
    catch(error){db.exec('ROLLBACK');throw error;}
  }
  const members=v=>q(`SELECT i.device,i.public_key AS publicKey,i.recipient_key AS recipientKey,i.role
    FROM enrolled_identities i JOIN scopes s USING(vault,device) WHERE i.vault=? AND s.revoked=0 ORDER BY i.device`).all(v);
  const binding=g=>({vault:g.vault,epoch:g.epoch,keyId:g.key_id,budget:g.budget});
  function control(v,token,device) {
    const g=genesis(v),s=g&&scope(v,device),i=g&&identity(v,device),hash=tokenHash(token);
    const c=q('SELECT * FROM device_credentials WHERE hash=?').get(hash);
    const e=q('SELECT epoch FROM credential_epochs WHERE hash=?').get(hash);
    if(!g||!s||s.revoked||!i||s.epoch!==g.epoch||!c||c.vault!==v||c.device!==device||c.expires<=instant()||e?.epoch!==g.epoch)throw denied();
    return g;
  }
  function reviewed(v,token,operation) {
    const p=plan(v);
    if(!p||p.operation!==operation)throw conflict();
    if(p.phase==='active') {
      const g=genesis(v),hash=tokenHash(token),c=q('SELECT * FROM device_credentials WHERE hash=?').get(hash);
      const e=q('SELECT epoch FROM credential_epochs WHERE hash=?').get(hash);
      if(!c||c.vault!==v||c.device!==g.owner||c.expires<=instant()||!JSON.parse(c.rights).includes('write')||
        ![JSON.parse(p.previous).epoch,JSON.parse(p.next).epoch].includes(e?.epoch))throw denied();
    }else owner(v,token,instant(),true);
    if(p.phase!=='active'&&JSON.stringify(members(v))!==p.recipients)throw conflict();
    return p;
  }
  const view=p=>({vault:p.vault,operation:p.operation,version:p.version,previous:JSON.parse(p.previous),
    next:JSON.parse(p.next),recipients:JSON.parse(p.recipients),phase:p.phase,
    confirmed:q('SELECT device FROM rotation_packets WHERE vault=? AND operation=? AND receipt_hash IS NOT NULL ORDER BY device').all(p.vault,p.operation).map(r=>r.device)});
  return {
    current(b,token) {
      if(!fields(b,['vault','device']))throw invalid();
      return tx(()=>{control(b.vault,token,b.device);const p=plan(b.vault);
        return p?{operation:p.operation,phase:p.phase,next:JSON.parse(p.next)}:null;});
    },
    inspect(b,token) {
      if(!fields(b,['vault'])||!validId(b.vault))throw invalid();
      return tx(()=>{const g=owner(b.vault,token,instant(),true),current=plan(b.vault);
        const snapshot={vault:b.vault,epoch:g.epoch,version:g.version,rotating:!!g.rotating,
          recipients:members(b.vault),plan:current?view(current):null};
        // Full plans duplicate the recipient list. The optional copy can be
        // omitted without changing the exact reviewed list or its version.
        if(Buffer.byteLength(JSON.stringify(snapshot))>131072)snapshot.plan=null;
        return snapshot;});
    },
    async begin(b,token) {
      if(!fields(b,['vault','operation','version','revoke','keyId','budget'])||!validId(b.vault)||!validId(b.operation)||
        (b.revoke!==null&&!validId(b.revoke))||!/^[a-f0-9]{64}$/.test(b.keyId??'')||!Number.isInteger(b.budget)||b.budget<1||b.budget>0xffffffff)throw invalid();
      return exclusive(async()=>{const p=(()=>{
        const g=owner(b.vault,token,instant(),true),old=plan(b.vault);
        if(old?.operation===b.operation) {
          const next=JSON.parse(old.next);
          if(next.keyId!==b.keyId||next.budget!==b.budget||old.version!==b.version+1||old.target!==b.revoke)throw conflict();
          return old;
        }
        if((g.rotating&&old&&old.phase!=='active')||g.version!==b.version||b.revoke===g.owner||
          (b.revoke!==null&&(!identity(b.vault,b.revoke)||(!g.rotating&&scope(b.vault,b.revoke)?.revoked)))||
          !g.key_id||g.key_id===b.keyId||g.epoch>=0x7fffffff)throw conflict();
        if(b.revoke!==null) {
          q('UPDATE scopes SET revoked=1 WHERE vault=? AND device=?').run(b.vault,b.revoke);
          q('DELETE FROM device_credentials WHERE vault=? AND device=?').run(b.vault,b.revoke);
        }
        q('UPDATE enrollment_genesis SET rotating=1,version=version+1 WHERE vault=?').run(b.vault);
        const recipients=members(b.vault);if(!recipients.length||recipients.length>256)throw conflict();
        q(`INSERT INTO enrollment_rotations(vault,operation,version,previous,next,recipients,phase,target) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(vault) DO UPDATE SET
          operation=excluded.operation,version=excluded.version,previous=excluded.previous,next=excluded.next,
          recipients=excluded.recipients,phase=excluded.phase,target=excluded.target`).run(b.vault,b.operation,g.version+1,JSON.stringify(binding(g)),
          JSON.stringify({vault:b.vault,epoch:g.epoch+1,keyId:b.keyId,budget:b.budget}),JSON.stringify(recipients),'fenced',b.revoke);
        return plan(b.vault);
      })();
      if(p.phase==='active')return view(p);
      // External retirement is durable BEFORE the local fence/revoke commits.
      // Crash or restore before SQLite commit cannot re-enable the old key.
      // Unknown external outcome rolls back SQLite; exact protected-plan retry
      // recovers the immutable successor without ever reactivating the old key.
      await nonce.prepareRotation(JSON.parse(p.previous),JSON.parse(p.next),p.operation,JSON.parse(p.recipients).map(r=>r.device));
      if(b.revoke!==null)await nonce.revokeDevice(JSON.parse(p.previous),b.revoke);
      if(p.phase==='fenced')q("UPDATE enrollment_rotations SET phase='prepared' WHERE vault=?").run(b.vault);
      return view(plan(b.vault));});
    },
    publish(b,token) {
      if(!fields(b,['vault','operation','packets'])||!Array.isArray(b.packets)||b.packets.length>256)throw invalid();
      return tx(()=>{
        const p=reviewed(b.vault,token,b.operation),next=JSON.parse(p.next),recipients=JSON.parse(p.recipients),t=instant();
        if(!['prepared','published'].includes(p.phase)||new Set(b.packets.map(x=>x.device)).size!==b.packets.length||
          recipients.length!==b.packets.length)throw conflict();
        for(const r of recipients) {
          const x=b.packets.find(x=>x.device===r.device);
          if(!fields(x,['device','requestId','challenge','expiresAt','packet','commitment'])||!validId(x.requestId))throw invalid();
          bytes(x.packet,112);bytes(x.challenge,32);const commitment=bytes(x.commitment,32);
          const old=q('SELECT * FROM rotation_packets WHERE vault=? AND operation=? AND device=?').get(b.vault,b.operation,r.device);
          if(old&&old.request===x.requestId&&old.challenge===x.challenge&&old.expires===x.expiresAt&&old.packet===x.packet&&
            timingSafeEqual(old.commitment,commitment))continue;
          if(old&&(old.receipt_hash||old.expires>t))throw conflict();
          if(!Number.isSafeInteger(x.expiresAt)||x.expiresAt<=t||x.expiresAt-t>7*60_000)throw invalid();
          q(`INSERT INTO rotation_packets VALUES(?,?,?,?,?,?,?,?,NULL) ON CONFLICT(vault,operation,device) DO UPDATE SET
            request=excluded.request,challenge=excluded.challenge,expires=excluded.expires,packet=excluded.packet,
            commitment=excluded.commitment,receipt_hash=NULL`).run(b.vault,b.operation,r.device,x.requestId,x.challenge,x.expiresAt,x.packet,commitment);
        }
        q("UPDATE enrollment_rotations SET phase='published' WHERE vault=?").run(b.vault);
        return {vault:b.vault,operation:b.operation,epoch:next.epoch};
      });
    },
    packet(b,token) {
      if(!fields(b,['vault','device','operation']))throw invalid();
      return tx(()=>{const g=control(b.vault,token,b.device),p=plan(b.vault);
        if(!p||p.operation!==b.operation||p.phase!=='published'||!g.rotating)throw conflict();
        const x=q('SELECT * FROM rotation_packets WHERE vault=? AND operation=? AND device=?').get(b.vault,b.operation,b.device);
        if(!x)throw denied();const next=JSON.parse(p.next),i=identity(b.vault,b.device);
        return {device:b.device,keyId:next.keyId,budget:next.budget,packet:x.packet,scope:{origin,vault:b.vault,requestId:x.request,
          challenge:x.challenge,expiresAt:x.expires,ownerDevice:g.owner,epoch:next.epoch,
          fingerprint:digest(`SecurePassword pairing keys v2\n${i.public_key}\n${i.recipient_key}`).toString('hex')}};
      });
    },
    receipt(b) {
      if(!fields(b,['origin','vault','requestId','epoch','secret','enrollmentToken','signature'])||b.origin!==origin)throw invalid();
      const secret=bytes(b.secret,32),h=tokenHash(b.enrollmentToken);
      try{return tx(()=>{
        const x=q('SELECT * FROM rotation_packets WHERE request=? AND vault=?').get(b.requestId,b.vault),p=plan(b.vault);
        const g=genesis(b.vault),i=x&&identity(b.vault,x.device);
        if(!x||!p||p.phase!=='published'||p.operation!==x.operation||!g.rotating||scope(b.vault,x.device)?.revoked||
          b.epoch!==JSON.parse(p.next).epoch||!timingSafeEqual(x.commitment,digest(secret))||
          !proves(i.public_key,receiptTranscript(b),b.signature))throw denied();
        if(x.receipt_hash) {if(!timingSafeEqual(x.receipt_hash,h))throw conflict();}
        else {
          if(x.expires<=instant())throw denied();
          q('UPDATE rotation_packets SET receipt_hash=? WHERE request=?').run(h,x.request);
        }
        return {device:x.device,epoch:b.epoch,operation:p.operation};
      });}finally{secret.fill(0);}
    },
    async activate(b,token) {
      if(!fields(b,['vault','operation']))throw invalid();
      const p=tx(()=>{
        const p=reviewed(b.vault,token,b.operation);
        if(p.phase==='active')return p;
        if(p.phase!=='published'||q('SELECT COUNT(*) AS n FROM rotation_packets WHERE vault=? AND operation=? AND receipt_hash IS NOT NULL')
          .get(b.vault,b.operation).n!==JSON.parse(p.recipients).length)throw conflict();
        return p;
      });
      if(p.phase==='active')return view(p);
      await nonce.activateRotation(JSON.parse(p.next),p.operation);
      return tx(()=>{
        const current=reviewed(b.vault,token,b.operation),next=JSON.parse(current.next);
        if(current.phase==='active')return view(current);
        q('UPDATE enrollment_genesis SET epoch=?,key_id=?,budget=?,rotating=0,version=version+1 WHERE vault=?')
          .run(next.epoch,next.keyId,next.budget,b.vault);
        for(const r of JSON.parse(current.recipients)) {
          q('UPDATE scopes SET epoch=? WHERE vault=? AND device=? AND revoked=0').run(next.epoch,b.vault,r.device);
          q('INSERT OR IGNORE INTO verified_key_epochs VALUES(?,?,?)').run(b.vault,r.device,next.epoch);
        }
        // Old credentials remain hashes of the old epoch and fail closed. They
        // allow only an exact activation receipt lookup through control below.
        q("UPDATE enrollment_rotations SET phase='active' WHERE vault=?").run(b.vault);
        return view(plan(b.vault));
      });
    },
  };
}
