import { createHash, createPublicKey, randomBytes, randomUUID, timingSafeEqual, verify } from 'node:crypto';
import { fields, invalid, SyncProblem, UUID } from './store.mjs';
import { prepareEnrollmentRotation } from './enrollment-rotation.mjs';

const denied=()=>new SyncProblem(403,'enrollment_unavailable');
// Issue inside E's strict client ceilings (60 s and 5 min). A slightly slow
// device must not see an overlong lifetime. Never extend expiry on verification.
const issueMarginMs=5_000;
const hash=value=>createHash('sha256').update(value).digest();
const id=value=>typeof value==='string'&&UUID.test(value)&&!/^0{8}-0{4}-0{4}-0{4}-0{12}$/.test(value);
function bytes(value,length) {
  if(typeof value!=='string'||value.length!==Math.ceil(length*4/3)||!/^[A-Za-z0-9_-]+$/.test(value))throw invalid();
  const result=Buffer.from(value,'base64url');
  if(result.length!==length||result.toString('base64url')!==value)throw invalid();
  return result;
}
const tokenHash=token=>{bytes(token,32);return hash(token);};
function signer(value) {
  const der=bytes(value,91);
  try {
    const key=createPublicKey({key:der,format:'der',type:'spki'});
    if(key.asymmetricKeyType!=='ec'||key.asymmetricKeyDetails.namedCurve!=='prime256v1'||
      !key.export({format:'der',type:'spki'}).equals(der))throw invalid();
    return key;
  } catch {throw invalid();}
}
function proves(key,transcript,signature) {
  return verify('sha256',transcript,{key:signer(key),dsaEncoding:'ieee-p1363'},bytes(signature,64));
}
export function enrollmentReceiptTranscript(b) {
  return Buffer.from(['SecurePassword pairing receipt','2',b.origin,b.vault,b.requestId,String(b.epoch),
    b.secret,tokenHash(b.enrollmentToken).toString('base64url')].join('\n'),'ascii');
}
export function credentialTranscript(b) {
  return Buffer.from(['SecurePassword device credential','1',b.origin,b.vault,b.device,String(b.epoch),
    b.challengeId,b.challenge,String(b.expiresAt),b.tokenHash,b.requestId].join('\n'),'ascii');
}

// Production opt-in operational stage. Uses the SAME SQLite transaction and
// scopes/credentials as the data-route verifier. No fixture imports or token mint
// endpoint based solely on approval. Genesis is explicit trusted process config.
export function prepareDeviceEnrollment(db,{origin,owners},pairing,tx,clock,nonce) {
  if(!pairing||!Array.isArray(owners)||!owners.length||new URL(origin).origin!==origin||!origin.startsWith('https://'))
    throw new TypeError('Explicit trusted enrollment genesis required');
  db.exec(`
    CREATE TABLE IF NOT EXISTS enrollment_genesis(vault TEXT PRIMARY KEY,owner TEXT NOT NULL,subject TEXT NOT NULL,
      public_key TEXT NOT NULL,hpke_key TEXT NOT NULL,kind TEXT NOT NULL CHECK(kind IN('personal','shared')),
      epoch INTEGER NOT NULL,rotating INTEGER NOT NULL DEFAULT 0,version INTEGER NOT NULL DEFAULT 1);
    CREATE TABLE IF NOT EXISTS enrolled_identities(vault TEXT NOT NULL,device TEXT NOT NULL,subject TEXT NOT NULL,
      public_key TEXT NOT NULL,recipient_key TEXT NOT NULL,role TEXT NOT NULL,PRIMARY KEY(vault,device));
    CREATE TABLE IF NOT EXISTS enrollment_offers(request TEXT PRIMARY KEY,vault TEXT NOT NULL,device TEXT NOT NULL,
      epoch INTEGER NOT NULL,role TEXT NOT NULL,subject TEXT NOT NULL,packet TEXT NOT NULL,commitment BLOB NOT NULL,
      genesis_version INTEGER NOT NULL,enrollment_hash BLOB UNIQUE,enrollment_expires INTEGER,enrollment_id TEXT,
      idempotency TEXT,body_hash BLOB,UNIQUE(vault,device));
    CREATE TABLE IF NOT EXISTS credential_proofs(id TEXT PRIMARY KEY,vault TEXT NOT NULL,device TEXT NOT NULL,epoch INTEGER NOT NULL,
      challenge TEXT NOT NULL,expires INTEGER NOT NULL,token_hash BLOB NOT NULL,request TEXT NOT NULL,
      consumed INTEGER NOT NULL DEFAULT 0,token_expires INTEGER,UNIQUE(vault,device,request));
    CREATE TABLE IF NOT EXISTS credential_epochs(hash BLOB PRIMARY KEY,epoch INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS verified_key_epochs(vault TEXT NOT NULL,device TEXT NOT NULL,epoch INTEGER NOT NULL,
      PRIMARY KEY(vault,device,epoch));
    CREATE TABLE IF NOT EXISTS epoch_deliveries(vault TEXT NOT NULL,epoch INTEGER NOT NULL,device TEXT NOT NULL,packet TEXT NOT NULL,
      PRIMARY KEY(vault,epoch,device));
  `);
  const columns=db.prepare('PRAGMA table_info(enrollment_genesis)').all().map(c=>c.name);
  if(!columns.includes('key_id'))db.exec('ALTER TABLE enrollment_genesis ADD COLUMN key_id TEXT');
  if(!columns.includes('budget'))db.exec('ALTER TABLE enrollment_genesis ADD COLUMN budget INTEGER');
  const q=sql=>db.prepare(sql);
  const genesis=v=>q('SELECT * FROM enrollment_genesis WHERE vault=?').get(v);
  const identity=(v,d)=>q('SELECT * FROM enrolled_identities WHERE vault=? AND device=?').get(v,d);
  const scope=(v,d)=>q('SELECT * FROM scopes WHERE vault=? AND device=?').get(v,d);
  const instant=()=>{const t=clock();if(t===null)throw new SyncProblem(503,'temporarily_unavailable');return t;};
  const active=(v,d,control=false)=>{const s=scope(v,d),g=genesis(v),i=identity(v,d);
    if(!s||s.revoked||!g||(!control&&g.rotating)||s.epoch!==g.epoch||!i||
      !q('SELECT 1 FROM verified_key_epochs WHERE vault=? AND device=? AND epoch=?').get(v,d,g.epoch))throw denied();return {s,g,i};};
  function owner(v,token,t,control=false) {
    const g=genesis(v);
    if(!g)throw denied();
    const {s}=active(v,g.owner,control);
    const h=tokenHash(token);
    const c=q('SELECT * FROM device_credentials WHERE hash=?').get(h);
    const e=q('SELECT epoch FROM credential_epochs WHERE hash=?').get(h);
    if(!c||c.vault!==v||c.device!==g.owner||c.expires<=t||e?.epoch!==g.epoch||
      !JSON.parse(c.rights).includes('write')||!JSON.parse(s.rights).includes('write'))throw denied();
    return g;
  }
  function approved(requestId,t) {
    const r=q('SELECT * FROM device_pairing_key_requests WHERE id=?').get(requestId);
    const g=r&&genesis(r.vault);
    if(!r||!g||r.origin!==origin||r.expires<=t||!r.proved||r.decision!=='approve'||r.owner!==g.owner||
      r.owner_epoch!==g.epoch||r.owner_key!==hash(bytes(g.public_key,91)).toString('hex'))throw denied();
    active(r.vault,g.owner);
    return {r,g};
  }
  const saved=id=>q('SELECT * FROM enrollment_offers WHERE request=?').get(id);
  function offered(requestId,t) {
    const result=approved(requestId,t),o=saved(requestId);
    if(!o||o.genesis_version!==result.g.version||o.epoch!==result.g.epoch)throw denied();
    return {...result,o};
  }
  // Trusted genesis config is never populated by HTTP claims or a server reply.
  tx(()=>{
    for(const o of owners) {
      if(!id(o.vault)||!id(o.device)||!id(o.subject)||o.epoch!==1||o.visibility!=='uniform-vault'||!['personal','shared'].includes(o.kind))throw invalid();
      signer(o.publicKey);bytes(o.recipientKey,32);
      const configured=pairing.owners.find(p=>p.vault===o.vault);
      if(configured?.device!==o.device||configured.publicKey!==o.publicKey||pairing.origin!==origin)throw invalid();
      const old=genesis(o.vault);
      if(old) {
        if(old.owner!==o.device||old.subject!==o.subject||old.public_key!==o.publicKey||old.hpke_key!==o.recipientKey||old.kind!==o.kind)
          throw new TypeError('Genesis identity changed');
        if(nonce&&old.epoch===1&&(!/^[a-f0-9]{64}$/.test(o.keyId??'')||old.key_id!==o.keyId||old.budget!==o.budget))
          throw new TypeError('Trusted initial key binding changed or requires explicit migration');
        continue;
      }
      if(scope(o.vault,o.device)||q('SELECT 1 FROM scopes WHERE vault=?').get(o.vault))
        throw new TypeError('Existing unverified scope cannot become genesis');
      q('INSERT INTO enrollment_genesis(vault,owner,subject,public_key,hpke_key,kind,epoch) VALUES(?,?,?,?,?,?,1)')
        .run(o.vault,o.device,o.subject,o.publicKey,o.recipientKey,o.kind);
      q('INSERT INTO scopes(vault,device,rights,epoch) VALUES(?,?,?,1)').run(o.vault,o.device,JSON.stringify(['ack','read','write']));
      q('INSERT INTO enrolled_identities VALUES(?,?,?,?,?,?)').run(o.vault,o.device,o.subject,o.publicKey,o.recipientKey,'owner');
      q('INSERT INTO verified_key_epochs VALUES(?,?,1)').run(o.vault,o.device);
      if(nonce) {
        if(!/^[a-f0-9]{64}$/.test(o.keyId??'')||!Number.isInteger(o.budget)||o.budget<1||o.budget>0xffffffff)throw invalid();
        q('UPDATE enrollment_genesis SET key_id=?,budget=? WHERE vault=?').run(o.keyId,o.budget,o.vault);
      }
    }
  });
  return {
    rotation:nonce?prepareEnrollmentRotation(db,{origin,tx,instant,genesis,identity,scope,owner,nonce,
      bytes,proves,receiptTranscript:enrollmentReceiptTranscript,tokenHash}):null,
    nonceBinding(vault) {const g=genesis(vault);return g?.key_id?{vault,epoch:g.epoch,keyId:g.key_id,budget:g.budget}:null;},
    async confirmExternalEnrollment(vault,device) {
      if(!nonce)return;
      const {g}=active(vault,device,true);
      // A surviving device may need its non-secret enrollment receipt to
      // participate in rotation. Never add it to a fenced external key.
      if(g.rotating)return;
      await nonce.allowDevice({vault,epoch:g.epoch,keyId:g.key_id,budget:g.budget},device);
      active(vault,device);
    },
    deviceCurrent(v,d,epoch){try{return active(v,d).g.epoch===epoch;}catch{return false;}},
    rememberCredential(h,epoch){q('INSERT INTO credential_epochs VALUES(?,?)').run(h,epoch);},
    credentialCurrent(h,v,d,epoch){
      const g=genesis(v),e=q('SELECT epoch FROM credential_epochs WHERE hash=?').get(h);
      return !!g&&!g.rotating&&g.epoch===epoch&&e?.epoch===epoch&&!!identity(v,d)&&
        !!q('SELECT 1 FROM verified_key_epochs WHERE vault=? AND device=? AND epoch=?').get(v,d,epoch);
    },
    offer(b,token) {
      if(!fields(b,['vault','requestId','epoch','subject','role','packet','commitment'])||!id(b.vault)||!id(b.requestId)||
        !id(b.subject)||!['viewer','editor'].includes(b.role))throw invalid();
      bytes(b.packet,112);const commitment=bytes(b.commitment,32);
      return tx(()=>{
        const t=instant(),g=owner(b.vault,token,t),{r}=approved(b.requestId,t);
        if(r.vault!==b.vault||b.epoch!==g.epoch||(g.kind==='personal'&&b.subject!==g.subject))throw denied();
        const old=saved(b.requestId);
        if(old) {
          if(old.packet!==b.packet||old.role!==b.role||old.subject!==b.subject||!timingSafeEqual(old.commitment,commitment))
            throw new SyncProblem(409,'conflicting_offer');
          return {device:old.device,epoch:old.epoch};
        }
        const device=randomUUID();
        q(`INSERT INTO enrollment_offers(request,vault,device,epoch,role,subject,packet,commitment,genesis_version)
          VALUES(?,?,?,?,?,?,?,?,?)`).run(r.id,r.vault,device,g.epoch,b.role,b.subject,b.packet,commitment,g.version);
        return {device,epoch:g.epoch};
      });
    },
    packet(b,pair) {
      // Reuses the existing receiver-proof transcript and verifier.
      pair('proof',b,null);
      return tx(()=>{const {o}=offered(b.requestId,instant());
        return {requestId:b.requestId,device:o.device,epoch:o.epoch,packet:o.packet};});
    },
    receipt(b) {
      if(!fields(b,['origin','vault','requestId','epoch','secret','enrollmentToken','signature'])||
        b.origin!==origin||!id(b.vault)||!id(b.requestId))throw invalid();
      const secret=bytes(b.secret,32),h=tokenHash(b.enrollmentToken);
      try {return tx(()=>{
        const t=instant(),{r,o}=offered(b.requestId,t);
        if(r.vault!==b.vault||o.epoch!==b.epoch||!timingSafeEqual(hash(secret),o.commitment)||
          !proves(r.public_key,enrollmentReceiptTranscript(b),b.signature))throw denied();
        if(o.enrollment_hash&&!timingSafeEqual(o.enrollment_hash,h))throw new SyncProblem(409,'conflicting_receipt');
        if(!o.enrollment_hash)q('UPDATE enrollment_offers SET enrollment_hash=?,enrollment_expires=?,body_hash=? WHERE request=?')
          .run(h,Math.min(t+60_000,r.expires),hash(JSON.stringify([o.device,r.public_key,1])),r.id);
        const current=saved(r.id);
        if(current.enrollment_expires<=t)throw denied();
        return {requestId:r.id,deviceId:o.device,expiresAt:current.enrollment_expires};
      });} finally {secret.fill(0);}
    },
    enroll(vault,key,token,b) {
      if(!id(vault)||!id(key)||!fields(b,['deviceId','deviceBinding','schemaVersion'])||!id(b.deviceId)||b.schemaVersion!==1)throw invalid();
      const h=tokenHash(token),bodyHash=hash(JSON.stringify([b.deviceId,b.deviceBinding,b.schemaVersion]));
      const result=tx(()=>{
        const t=instant(),o=q('SELECT * FROM enrollment_offers WHERE enrollment_hash=?').get(h);
        if(!o||o.vault!==vault||o.device!==b.deviceId)throw denied();
        if(o.enrollment_id) {
          active(vault,o.device,true);
          if(identity(vault,o.device)?.public_key!==b.deviceBinding)throw denied();
          if(o.idempotency!==key||!timingSafeEqual(o.body_hash,bodyHash))throw new SyncProblem(409,'conflicting_enrollment');
          return {status:200,body:{deviceId:o.device,enrollmentId:o.enrollment_id}};
        }
        if(!Number.isSafeInteger(o.enrollment_expires)||scope(vault,o.device)||identity(vault,o.device))throw denied();
        if(o.body_hash&&!timingSafeEqual(o.body_hash,bodyHash))throw denied();
        if(o.enrollment_expires<=t){
          // Legacy uncommitted offers may lack the binding. Never infer it from
          // a recycled request ID after the original pairing row was pruned.
          if(!o.body_hash)throw denied();
          const expiry=q('UPDATE enrollment_offers SET enrollment_expires=0 WHERE request=? AND enrollment_id IS NULL AND enrollment_expires<=?')
            .run(o.request,t);
          if(expiry.changes!==1)throw denied();
          return new SyncProblem(410,'enrollment_expired');
        }
        const {r}=offered(o.request,t);
        if(b.deviceBinding!==r.public_key)throw denied();
        if(q('SELECT COUNT(*) AS n FROM scopes WHERE vault=? AND revoked=0').get(vault).n>=256)throw denied();
        const enrollmentId=randomUUID(),rights=o.role==='editor'?['ack','read','write']:['ack','read'];
        q('INSERT INTO scopes(vault,device,rights,epoch) VALUES(?,?,?,?)').run(vault,o.device,JSON.stringify(rights),o.epoch);
        q('INSERT INTO enrolled_identities VALUES(?,?,?,?,?,?)').run(vault,o.device,o.subject,r.public_key,r.recipient_key,o.role);
        q('INSERT INTO verified_key_epochs VALUES(?,?,?)').run(vault,o.device,o.epoch);
        q('UPDATE enrollment_offers SET enrollment_id=?,idempotency=?,body_hash=? WHERE request=?').run(enrollmentId,key,bodyHash,o.request);
        q('UPDATE enrollment_genesis SET version=version+1 WHERE vault=?').run(vault);
        return {status:201,body:{deviceId:o.device,enrollmentId}};
      });
      // Throw outside tx: a failed COMMIT must never be reported as terminal.
      if(result instanceof SyncProblem)throw result;
      return result;
    },
    challenge(b) {
      if(!fields(b,['origin','vault','device','epoch','requestId','tokenHash'])||b.origin!==origin||
        !id(b.vault)||!id(b.device)||!id(b.requestId))throw invalid();
      const h=bytes(b.tokenHash,32);
      return tx(()=>{
        const t=instant(),{g}=active(b.vault,b.device,true);
        if(b.epoch!==g.epoch)throw denied();
        // An expired server challenge cannot authenticate a future registration:
        // challengeId/random value/expiry are all in the signed transcript.
        // Keep consumed rows until their issued token also expires for exact retries.
        q('DELETE FROM credential_proofs WHERE expires<=? AND (token_expires IS NULL OR token_expires<=?)').run(t,t);
        q('DELETE FROM device_credentials WHERE expires<=?').run(t);
        q('DELETE FROM credential_epochs WHERE hash NOT IN (SELECT hash FROM device_credentials)').run();
        let c=q('SELECT * FROM credential_proofs WHERE vault=? AND device=? AND request=?').get(b.vault,b.device,b.requestId);
        if(c) {
          if(c.epoch!==b.epoch||!timingSafeEqual(c.token_hash,h)||c.expires<=t)throw denied();
        } else {
          // A bounded active challenge budget per device, in addition to ingress rate limits.
          const proofs=q('SELECT COUNT(*) AS n,MIN(expires) AS first FROM credential_proofs WHERE vault=? AND device=? AND expires>?').get(b.vault,b.device,t);
          if(proofs.n>=8)throw new SyncProblem(429,'rate_limited',Math.ceil((proofs.first-t)/1000));
          const challengeId=randomUUID();
          q('INSERT INTO credential_proofs(id,vault,device,epoch,challenge,expires,token_hash,request) VALUES(?,?,?,?,?,?,?,?)')
            .run(challengeId,b.vault,b.device,b.epoch,randomBytes(32).toString('base64url'),t+60_000-issueMarginMs,h,b.requestId);
          c=q('SELECT * FROM credential_proofs WHERE id=?').get(challengeId);
        }
        return {...b,challengeId:c.id,challenge:c.challenge,expiresAt:c.expires};
      });
    },
    register(b) {
      if(!fields(b,['origin','vault','device','epoch','requestId','tokenHash','challengeId','challenge','expiresAt','token','signature'])||
        b.origin!==origin||!id(b.vault)||!id(b.device)||!id(b.requestId)||!id(b.challengeId))throw invalid();
      const h=tokenHash(b.token);
      if(!timingSafeEqual(h,bytes(b.tokenHash,32)))throw denied();
      return tx(()=>{
        const t=instant(),{g,s,i}=active(b.vault,b.device,true),c=q('SELECT * FROM credential_proofs WHERE id=?').get(b.challengeId);
        if(!c||c.vault!==b.vault||c.device!==b.device||c.epoch!==g.epoch||b.epoch!==c.epoch||c.request!==b.requestId||
          c.challenge!==b.challenge||c.expires!==b.expiresAt||c.expires<=t||!timingSafeEqual(c.token_hash,h)||
          !proves(i.public_key,credentialTranscript(b),b.signature))throw denied();
        if(c.consumed) {
          const old=q('SELECT * FROM device_credentials WHERE hash=?').get(h);
          if(!old||old.expires<=t||old.vault!==b.vault||old.device!==b.device)throw denied();
          return {device:b.device,vault:b.vault,epoch:g.epoch,rights:JSON.parse(old.rights),expiresAt:old.expires};
        }
        // Fresh possession proof recovers a previously committed token after a
        // response was lost beyond the first challenge TTL, without extending it.
        const committed=q('SELECT * FROM device_credentials WHERE hash=?').get(h);
        if(committed) {
          const e=q('SELECT epoch FROM credential_epochs WHERE hash=?').get(h);
          if(committed.vault!==b.vault||committed.device!==b.device||committed.expires<=t||e?.epoch!==g.epoch||committed.rights!==s.rights)throw denied();
          q('UPDATE credential_proofs SET consumed=1,token_expires=? WHERE id=?').run(committed.expires,c.id);
          return {device:b.device,vault:b.vault,epoch:g.epoch,rights:JSON.parse(committed.rights),expiresAt:committed.expires};
        }
        const expires=t+5*60_000-issueMarginMs;
        q('DELETE FROM device_credentials WHERE expires<=?').run(t);
        const credentials=q('SELECT COUNT(*) AS n,MIN(expires) AS first FROM device_credentials WHERE vault=? AND device=?').get(b.vault,b.device);
        if(credentials.n>=8)throw new SyncProblem(429,'rate_limited',Math.ceil((credentials.first-t)/1000));
        q('INSERT INTO device_credentials VALUES(?,?,?,?,?)').run(h,b.vault,b.device,s.rights,expires);
        q('INSERT INTO credential_epochs VALUES(?,?)').run(h,g.epoch);
        q('UPDATE credential_proofs SET consumed=1,token_expires=? WHERE id=?').run(expires,c.id);
        return {device:b.device,vault:b.vault,epoch:g.epoch,rights:JSON.parse(s.rights),expiresAt:expires};
      });
    },
    // Server-side fence only. Client generation, authenticated rotation envelopes
    // and external nonce retirement must be completed before activation is exposed.
    fence(vault,token,device) {
      return tx(()=>{owner(vault,token,instant());
        if(!id(device)||device===genesis(vault).owner||!identity(vault,device))throw denied();
        q('UPDATE scopes SET revoked=1 WHERE vault=? AND device=?').run(vault,device);
        q('DELETE FROM device_credentials WHERE vault=? AND device=?').run(vault,device);
        q('UPDATE enrollment_genesis SET rotating=1,version=version+1 WHERE vault=?').run(vault);
      });
    },
  };
}
