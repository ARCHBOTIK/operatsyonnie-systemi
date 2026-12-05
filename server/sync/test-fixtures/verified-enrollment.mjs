import { createHash, createHmac, createPublicKey, createSecretKey, randomUUID, timingSafeEqual, verify } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { prepareAuthorizationClock } from '../authorization-clock.mjs';
import { fields, invalid, SyncProblem, UUID } from '../store.mjs';

const rights=JSON.stringify(['read']);
const lifetime=120_000;
const hash=bytes=>createHash('sha256').update(bytes).digest();
const denied=()=>new SyncProblem(403,'pairing_unavailable');

function decode(value,bytes) {
  if (typeof value!=='string' || value.length!==Math.ceil(bytes*4/3) || !/^[A-Za-z0-9_-]+$/.test(value))
    throw invalid();
  const result=Buffer.from(value,'base64url');
  if (result.length!==bytes || result.toString('base64url')!==value) throw invalid();
  return result;
}

export function receiptTranscript({origin,vault,requestId,epoch,secret}) {
  return Buffer.from(['SecurePassword pairing receipt','1',origin,vault,requestId,String(epoch),secret].join('\n'),'ascii');
}

// Used only with the disposable, uniform-visibility acceptance profile. The
// receipt, receiver scope and credential hash share the authority transaction.
export function openVerifiedEnrollment({database,owner,origin,key,now=Date.now}) {
  if (!Buffer.isBuffer(key) || key.length!==32 || !UUID.test(owner?.vault ?? '') || !UUID.test(owner?.device ?? '') ||
      !Number.isInteger(owner.epoch) || owner.epoch<1 || owner.epoch>2147483647 || typeof origin!=='string' ||
      !origin.startsWith('https://'))
    throw new TypeError('Expected an explicit synthetic authority profile');
  const derivationKey=createSecretKey(key);

  const db=new DatabaseSync(database);
  try {
    db.exec(`PRAGMA foreign_keys=ON; PRAGMA busy_timeout=1000;
      CREATE TABLE IF NOT EXISTS preview_enrollments (
        request TEXT PRIMARY KEY, vault TEXT NOT NULL, device TEXT NOT NULL, epoch INTEGER NOT NULL,
        commitment BLOB NOT NULL, packet TEXT NOT NULL, expires INTEGER NOT NULL, issued_until INTEGER,
        credential_hash BLOB, UNIQUE(vault,device));`);
    const clock=prepareAuthorizationClock(db,now,5*60_000);
    const q=sql=>db.prepare(sql);
    const request=q('SELECT * FROM device_pairing_key_requests WHERE id=?');
    const offer=q('SELECT * FROM preview_enrollments WHERE request=?');
    const scope=q('SELECT rights,epoch,revoked FROM scopes WHERE vault=? AND device=?');
    const credential=q('SELECT vault,device,rights,expires FROM device_credentials WHERE hash=?');
    const stage=q('INSERT INTO preview_enrollments(request,vault,device,epoch,commitment,packet,expires) VALUES(?,?,?,?,?,?,?)');
    const enroll=q('INSERT INTO scopes(vault,device,rights,epoch) VALUES(?,?,?,?)');
    const issue=q('INSERT INTO device_credentials VALUES(?,?,?,?,?)');
    const mark=q('UPDATE preview_enrollments SET issued_until=?,credential_hash=? WHERE request=?');
    const requestsForVault=q('SELECT device FROM preview_enrollments WHERE vault=? AND issued_until IS NOT NULL');
    const ownerKeyHash=hash(decode(owner.publicKey,91)).toString('hex');

    function transaction(work) {
      db.exec('BEGIN IMMEDIATE');
      try {
        const instant=clock();
        if (instant===null) throw new SyncProblem(503,'temporarily_unavailable');
        const result=work(instant);
        db.exec('COMMIT');
        return result;
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      }
    }

    function approved(id,instant) {
      if (typeof id!=='string' || !UUID.test(id)) throw invalid();
      const row=request.get(id);
      const current=scope.get(owner.vault,owner.device);
      if (!row || row.vault!==owner.vault || row.origin!==origin || row.expires<=instant || !row.proved ||
          row.decision!=='approve' || row.owner!==owner.device || row.owner_key!==ownerKeyHash || row.owner_epoch!==owner.epoch ||
          !current || current.revoked || current.epoch!==owner.epoch || !JSON.parse(current.rights).includes('write')) throw denied();
      return row;
    }

    return {
      close:()=>db.close(),
      stage({requestId,token,commitment,packet,epoch}) {
        decode(packet,112);
        const expected=decode(commitment,32);
        const ownerCredentialHash=hash(decode(token,32).toString('base64url'));
        if (epoch!==owner.epoch) throw denied();
        return transaction(instant=>{
          const row=approved(requestId,instant);
          const bearer=credential.get(ownerCredentialHash);
          if (!bearer || bearer.vault!==row.vault || bearer.device!==owner.device || bearer.expires<=instant ||
              !JSON.parse(bearer.rights).includes('write')) throw denied();
          const saved=offer.get(requestId);
          if (saved) {
            if (saved.packet!==packet || !timingSafeEqual(saved.commitment,expected))
              throw new SyncProblem(409,'conflicting_offer');
            return;
          }
          stage.run(requestId,row.vault,randomUUID(),epoch,expected,packet,row.expires);
        });
      },
      read(requestId) {
        return transaction(instant=>{
          const row=approved(requestId,instant);
          const saved=offer.get(row.id);
          if (!saved) throw new SyncProblem(404,'not_found');
          if (saved.issued_until!==null) {
            const recipient=scope.get(row.vault,saved.device);
            if (!recipient || recipient.revoked || saved.issued_until<=instant) throw denied();
          }
          return {epoch:saved.epoch,packet:saved.packet};
        });
      },
      claim(body) {
        if (!fields(body,['origin','vault','requestId','epoch','secret','signature']) ||
            body.origin!==origin || body.vault!==owner.vault || body.epoch!==owner.epoch) throw denied();
        const secret=decode(body.secret,32);
        try {
          const signature=decode(body.signature,64);
          return transaction(instant=>{
            const row=approved(body.requestId,instant);
            const saved=offer.get(row.id);
            if (!saved || saved.expires<=instant || !timingSafeEqual(hash(secret),saved.commitment)) throw denied();
            const signer=createPublicKey({key:decode(row.public_key,91),type:'spki',format:'der'});
            if (!verify('sha256',receiptTranscript(body),{key:signer,dsaEncoding:'ieee-p1363'},signature)) throw denied();
            const token=createHmac('sha256',derivationKey).update(['SecurePassword preview read token','1',origin,
              row.vault,row.id,saved.device,String(saved.epoch)].join('\n'),'ascii').digest('base64url');
            const tokenHash=hash(token);
            const expiresAt=saved.issued_until ?? Math.min(instant+lifetime,saved.expires);
            if (saved.issued_until===null) {
              enroll.run(row.vault,saved.device,rights,saved.epoch);
              issue.run(tokenHash,row.vault,saved.device,rights,expiresAt);
              mark.run(expiresAt,tokenHash,row.id);
            } else {
              const recipient=scope.get(row.vault,saved.device);
              const bearer=credential.get(tokenHash);
              if (!recipient || recipient.revoked || recipient.rights!==rights || recipient.epoch!==saved.epoch ||
                  expiresAt<=instant || !timingSafeEqual(saved.credential_hash,tokenHash) || !bearer ||
                  bearer.vault!==row.vault || bearer.device!==saved.device || bearer.rights!==rights || bearer.expires!==expiresAt)
                throw denied();
            }
            return {requestId:row.id,vault:row.vault,device:saved.device,epoch:saved.epoch,rights:['read'],expiresAt,token};
          });
        } finally { secret.fill(0); }
      },
      issuedDevices:()=>requestsForVault.all(owner.vault).map(row=>row.device),
    };
  } catch (error) {
    db.close();
    throw error;
  }
}
