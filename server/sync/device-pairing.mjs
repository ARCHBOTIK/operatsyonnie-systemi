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

function transcript(purpose,origin,row,version,owner='') {
  const keys=version===2 ? `${row.public_key}\n${row.recipient_key}` : row.public_key;
  return Buffer.from(['SecurePassword device pairing',purpose,String(version),origin,row.vault,row.id,keys,
    row.challenge,String(row.expires),owner].join('\n'),'ascii');
}

function fingerprint(publicKey) {
  return createHash('sha256').update(Buffer.from(publicKey,'base64url')).digest('hex');
}

function requestFingerprint(row,version) {
  if (version===1) return fingerprint(row.public_key);
  return createHash('sha256').update(`SecurePassword pairing keys v2\n${row.public_key}\n${row.recipient_key}`,'ascii').digest('hex');
}

function recipientKey(value) {
  return typeof value==='string' && /^[A-Za-z0-9_-]{43}$/.test(value) &&
    Buffer.from(value,'base64url').toString('base64url')===value;
}

// Old server binaries only read the v1 table. Keeping v2 rows apart means a
// rollback cannot reinterpret a request that carries a recipient key as v1.
function prepareRequests(db,version) {
  const bound=version===2;
  const table=bound ? 'device_pairing_key_requests' : 'device_pairing_requests';
  const index=bound ? 'pairing_key_expiry' : 'pairing_expiry';
  db.exec(`
    CREATE TABLE IF NOT EXISTS ${table} (
      id TEXT PRIMARY KEY, origin TEXT NOT NULL, vault TEXT NOT NULL, public_key TEXT NOT NULL,
      challenge TEXT NOT NULL, expires INTEGER NOT NULL, proved INTEGER NOT NULL DEFAULT 0,
      decision TEXT, owner TEXT, owner_epoch INTEGER, owner_key TEXT${bound ? ', recipient_key TEXT NOT NULL' : ''});
    CREATE INDEX IF NOT EXISTS ${index} ON ${table}(expires);
  `);
  const insert=db.prepare(`INSERT INTO ${table}(id,origin,vault,public_key,challenge,expires${bound ? ',recipient_key' : ''})
    VALUES(?,?,?,?,?,?${bound ? ',?' : ''})`);
  const byId=db.prepare(`SELECT * FROM ${table} WHERE id=?`);
  return {
    find:id=>byId.get(id),
    prune:db.prepare(`DELETE FROM ${table} WHERE expires<=?`),
    count:db.prepare(`SELECT COUNT(*) AS n,MIN(expires) AS first FROM ${table}`),
    insert(body,instant) {
      const values=[body.requestId,body.origin,body.vault,body.publicKey,randomBytes(32).toString('base64url'),instant+ttl];
      if (bound) values.push(body.recipientKey);
      insert.run(...values);
    },
    prove:db.prepare(`UPDATE ${table} SET proved=1 WHERE id=?`),
    decide:db.prepare(`UPDATE ${table} SET decision=?,owner=?,owner_epoch=?,owner_key=? WHERE id=?`),
  };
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
  const legacy=prepareRequests(db,1);
  const bound=prepareRequests(db,2);

  function challenge(row,version) {
    return {version,origin,vault:row.vault,requestId:row.id,publicKey:row.public_key,
      challenge:row.challenge,expiresAt:row.expires,...(version===2 ? {recipientKey:row.recipient_key} : {})};
  }

  function status(row,instant) {
    if (row.decision===null) return 'pending_approval';
    const owner=byVault.get(row.vault);
    if (row.decision==='cancel' || row.owner!==owner?.device || row.owner_key!==owner.fingerprint ||
        activeOwner(row.vault,row.owner,null,instant)!==row.owner_epoch) return 'unavailable';
    return 'approval_recorded';
  }

  function response(row,version,instant) {
    return {version,vault:row.vault,requestId:row.id,state:status(row,instant),expiresAt:row.expires};
  }

  const endpoints={
    challenge:['publicKey'], proof:['signature'], review:['fingerprint'], decision:['fingerprint','decision','signature'],
  };
  return (action,body,token)=>{
    const version=body?.version;
    if (version!==1 && version!==2) throw invalid();
    const challengeWithKey=version===2 && action==='challenge';
    const required=['version','origin','vault','requestId',...endpoints[action]];
    if (challengeWithKey) required.push('recipientKey');
    if (!fields(body,required) || (challengeWithKey && !recipientKey(body.recipientKey)) ||
        body.origin!==origin || !validId(body.vault) || !validId(body.requestId)) throw invalid();
    if (action==='challenge') publicKey(body.publicKey);
    if (action==='decision' && !['approve','cancel'].includes(body.decision)) throw invalid();
    const requests=version===2 ? bound : legacy;
    const other=version===2 ? legacy : bound;

    const result=tx(()=>{
      const instant=observeClock();
      if (instant===null) return new SyncProblem(503,'temporarily_unavailable');
      const row=requests.find(body.requestId);
      if (other.find(body.requestId)?.expires>instant) return denied();
      if (row && (row.origin!==origin || row.vault!==body.vault || row.expires<=instant)) return denied();
      if (action==='challenge') {
        if (row) return row.public_key===body.publicKey && row.recipient_key===body.recipientKey
          ? challenge(row,version) : denied();
        legacy.prune.run(instant);
        bound.prune.run(instant);
        const v1=legacy.count.get(),v2=bound.count.get();
        if (v1.n+v2.n>=maxPending) {
          const first=Math.min(v1.first??Infinity,v2.first??Infinity);
          return new SyncProblem(429,'rate_limited',Math.ceil((first-instant)/1000));
        }
        requests.insert(body,instant);
        return challenge(requests.find(body.requestId),version);
      }
      if (!row) return denied();
      if (action==='proof') {
        if (!proves(publicKey(row.public_key),transcript('receiver-proof',origin,row,version),body.signature)) return denied();
        if (!row.proved) requests.prove.run(row.id);
        return response(row,version,instant);
      }

      const owner=byVault.get(body.vault);
      const epoch=owner && token && activeOwner(row.vault,owner.device,token,instant);
      const expectedFingerprint=requestFingerprint(row,version);
      if (!epoch || !row.proved || body.fingerprint!==expectedFingerprint) return denied();
      if (action==='review') return {...challenge(row,version),ownerDevice:owner.device,fingerprint:expectedFingerprint};
      if (!proves(owner.key,transcript('owner-'+body.decision,origin,row,version,owner.device),body.signature)) return denied();
      if (row.decision!==null && (row.owner!==owner.device || row.owner_epoch!==epoch ||
          row.owner_key!==owner.fingerprint || row.decision==='cancel' && body.decision!=='cancel')) return denied();
      if (row.decision!==body.decision) requests.decide.run(body.decision,owner.device,epoch,owner.fingerprint,row.id);
      return response(requests.find(row.id),version,instant);
    });
    if (result instanceof SyncProblem) throw result;
    return result;
  };
}
