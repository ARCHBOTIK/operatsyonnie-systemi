import { createHash, createPublicKey, randomBytes, verify } from 'node:crypto';
import { fields, invalid, SyncProblem, UUID } from './store.mjs';

const ttl=5*60_000;
const maxPending=128;
const denied=()=>new SyncProblem(403,'pairing_unavailable');
const validId=value=>typeof value==='string' && UUID.test(value) && value!=='00000000-0000-0000-0000-000000000000';

function originValue(value) {
  if (typeof value!=='string' || value.length>255) return false;
  try {const url=new URL(value);return url.protocol==='https:' && url.origin===value;}
  catch {return false;}
}

function publicKey(value) {
  if (typeof value!=='string' || !/^[A-Za-z0-9_-]{122}$/.test(value)) throw invalid();
  const der=Buffer.from(value,'base64url');
  if (der.toString('base64url')!==value) throw invalid();
  try {
    const key=createPublicKey({key:der,format:'der',type:'spki'});
    if (key.asymmetricKeyType!=='ec' || key.asymmetricKeyDetails.namedCurve!=='prime256v1' ||
        !key.export({format:'der',type:'spki'}).equals(der)) throw invalid();
    return key;
  } catch {throw invalid();}
}

function proves(key,message,value) {
  if (typeof value!=='string' || !/^[A-Za-z0-9_-]{86}$/.test(value)) return false;
  const signature=Buffer.from(value,'base64url');
  return signature.toString('base64url')===value && verify('sha256',message,
    {key,dsaEncoding:'ieee-p1363'},signature);
}

function transcript(purpose,origin,row,owner='') {
  return Buffer.from(['SecurePassword device pairing',purpose,'1',origin,row.vault,row.id,row.public_key,
    row.challenge,String(row.expires),owner].join('\n'),'ascii');
}

function fingerprint(publicKey) {
  return createHash('sha256').update(Buffer.from(publicKey,'base64url')).digest('hex');
}

// Approval is a durable record of intent. This service cannot create sync scopes,
// mint credentials, distribute vault keys, or change the current key epoch.
export function prepareDevicePairing(db,{origin,owners},tx,observeClock,activeOwner) {
  if (!originValue(origin) || !Array.isArray(owners) || owners.length===0)
    throw new TypeError('Pairing needs an explicit HTTPS origin and configured owner keys');
  const byVault=new Map();
  for (const owner of owners) {
    if (!validId(owner?.vault) || !validId(owner.device) || byVault.has(owner.vault))
      throw new TypeError('Expected one configured owner device per vault');
    byVault.set(owner.vault,{device:owner.device,key:publicKey(owner.publicKey),fingerprint:fingerprint(owner.publicKey)});
  }
  db.exec(`
    CREATE TABLE IF NOT EXISTS device_pairing_requests (
      id TEXT PRIMARY KEY, origin TEXT NOT NULL, vault TEXT NOT NULL, public_key TEXT NOT NULL,
      challenge TEXT NOT NULL, expires INTEGER NOT NULL, proved INTEGER NOT NULL DEFAULT 0,
      decision TEXT, owner TEXT, owner_epoch INTEGER, owner_key TEXT);
    CREATE INDEX IF NOT EXISTS pairing_expiry ON device_pairing_requests(expires);
  `);
  const byId=db.prepare('SELECT * FROM device_pairing_requests WHERE id=?');
  const prune=db.prepare('DELETE FROM device_pairing_requests WHERE expires<=?');
  const count=db.prepare('SELECT COUNT(*) AS n FROM device_pairing_requests');
  const insert=db.prepare(`INSERT INTO device_pairing_requests(id,origin,vault,public_key,challenge,expires)
    VALUES(?,?,?,?,?,?)`);
  const prove=db.prepare('UPDATE device_pairing_requests SET proved=1 WHERE id=?');
  const decide=db.prepare('UPDATE device_pairing_requests SET decision=?,owner=?,owner_epoch=?,owner_key=? WHERE id=?');

  function challenge(row) {
    return {version:1,origin,vault:row.vault,requestId:row.id,publicKey:row.public_key,
      challenge:row.challenge,expiresAt:row.expires};
  }

  function review(row,owner) {
    return {...challenge(row),ownerDevice:owner.device,fingerprint:fingerprint(row.public_key)};
  }

  function status(row,instant) {
    if (row.decision===null) return 'pending_approval';
    const owner=byVault.get(row.vault);
    if (row.decision==='cancel' || row.owner!==owner?.device || row.owner_key!==owner.fingerprint ||
        activeOwner(row.vault,row.owner,null,instant)!==row.owner_epoch) return 'unavailable';
    return 'approval_recorded';
  }

  const endpoints={
    challenge:['publicKey'], proof:['signature'], review:['fingerprint'], decision:['fingerprint','decision','signature'],
  };
  return (action,body,token)=>{
    if (!fields(body,['version','origin','vault','requestId',...endpoints[action]]) || body.version!==1 ||
        body.origin!==origin || !validId(body.vault) || !validId(body.requestId)) throw invalid();
    if (action==='challenge') publicKey(body.publicKey);
    if (action==='decision' && !['approve','cancel'].includes(body.decision)) throw invalid();

    const result=tx(()=>{
      const instant=observeClock();
      if (instant===null) return new SyncProblem(503,'temporarily_unavailable');
      const row=byId.get(body.requestId);
      if (row && (row.origin!==origin || row.vault!==body.vault || row.expires<=instant)) return denied();
      if (action==='challenge') {
        if (row) return row.public_key===body.publicKey ? challenge(row) : denied();
        prune.run(instant);
        if (count.get().n>=maxPending) return new SyncProblem(429,'rate_limited');
        insert.run(body.requestId,origin,body.vault,body.publicKey,randomBytes(32).toString('base64url'),instant+ttl);
        return challenge(byId.get(body.requestId));
      }
      if (!row) return denied();
      if (action==='proof') {
        if (!proves(publicKey(row.public_key),transcript('receiver-proof',origin,row),body.signature)) return denied();
        if (!row.proved) prove.run(row.id);
        return {version:1,vault:row.vault,requestId:row.id,state:status(row,instant),expiresAt:row.expires};
      }

      const owner=byVault.get(body.vault);
      const epoch=owner && token && activeOwner(row.vault,owner.device,token,instant);
      if (!epoch || !row.proved || body.fingerprint!==fingerprint(row.public_key)) return denied();
      if (action==='review') return review(row,owner);
      if (!proves(owner.key,transcript('owner-'+body.decision,origin,row,owner.device),body.signature)) return denied();
      if (row.decision!==null && (row.owner!==owner.device || row.owner_epoch!==epoch ||
          row.owner_key!==owner.fingerprint || row.decision==='cancel' && body.decision!=='cancel')) return denied();
      if (row.decision!==body.decision) decide.run(body.decision,owner.device,epoch,owner.fingerprint,row.id);
      return {version:1,vault:row.vault,requestId:row.id,state:status(byId.get(row.id),instant),expiresAt:row.expires};
    });
    if (result instanceof SyncProblem) throw result;
    return result;
  };
}
