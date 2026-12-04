import { createHash, randomBytes } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { prepareAuthorizationClock } from './authorization-clock.mjs';
import { prepareDevicePairing } from './device-pairing.mjs';
import { UUID } from './store.mjs';

const allowed = new Set(['read','write','ack']);
const digest = value => createHash('sha256').update(value,'ascii').digest();
const valid = value => typeof value === 'string' && UUID.test(value);
const tokenShape = /^[A-Za-z0-9_-]{43}$/;
const maxTTL = 5 * 60_000;

// Device scopes are created by trusted provisioning. Pairing approvals do not create scopes.
export function openDeviceAuthority({database=':memory:',now=Date.now,pairing}={}) {
  const db = new DatabaseSync(database);
  db.exec(`
    PRAGMA foreign_keys=ON;
    CREATE TABLE IF NOT EXISTS scopes(vault TEXT NOT NULL, device TEXT NOT NULL,
      rights TEXT NOT NULL, epoch INTEGER NOT NULL CHECK(epoch>=1), revoked INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY(vault,device));
    CREATE TABLE IF NOT EXISTS device_credentials(hash BLOB PRIMARY KEY, vault TEXT NOT NULL,
      device TEXT NOT NULL, rights TEXT NOT NULL, expires INTEGER NOT NULL,
      FOREIGN KEY(vault,device) REFERENCES scopes(vault,device));
    CREATE INDEX IF NOT EXISTS credentials_scope ON device_credentials(vault,device);
    CREATE INDEX IF NOT EXISTS credentials_expiration ON device_credentials(expires);
  `);
  const query = sql=>db.prepare(sql);
  const enroll = query('INSERT INTO scopes(vault,device,rights,epoch) VALUES(?,?,?,?)');
  const scope = query('SELECT rights,epoch,revoked FROM scopes WHERE vault=? AND device=?');
  const issue = query('INSERT INTO device_credentials VALUES(?,?,?,?,?)');
  const prune = query('DELETE FROM device_credentials WHERE expires<=?');
  const slots = query('SELECT COUNT(*) AS n FROM device_credentials WHERE vault=? AND device=?');
  const lookup = query(`SELECT t.vault,t.device,t.rights,t.expires,s.epoch,s.revoked,s.rights AS currentRights
    FROM device_credentials t JOIN scopes s USING(vault,device) WHERE t.hash=?`);
  const retire = query('UPDATE scopes SET revoked=1 WHERE vault=? AND device=? AND revoked=0');
  const clear = query('DELETE FROM device_credentials WHERE vault=? AND device=?');
  const observeClock = prepareAuthorizationClock(db,now,maxTTL);

  function tx(callback) {
    db.exec('BEGIN IMMEDIATE');
    try { const result=callback(); db.exec('COMMIT'); return result; }
    catch (error) { db.exec('ROLLBACK'); throw error; }
  }
  function checkRights(list) {
    if (!Array.isArray(list) || !list.length || list.some(right=>!allowed.has(right)) ||
        new Set(list).size !== list.length) throw new TypeError('invalid sync rights');
    return [...list].sort();
  }

  function activeOwner(vault,device,token,instant) {
    const entry=scope.get(vault,device);
    if (!entry || entry.revoked || !JSON.parse(entry.rights).includes('write')) return null;
    if (token===null) return entry.epoch;
    if (!tokenShape.test(token)) return null;
    const credential=lookup.get(digest(token));
    return credential?.vault===vault && credential.device===device && credential.expires>instant &&
      JSON.parse(credential.rights).includes('write') ? entry.epoch : null;
  }
  let pair;
  try { if (pairing) pair=prepareDevicePairing(db,pairing,tx,observeClock,activeOwner); }
  catch(error) {db.close();throw error;}
  return {
    close:()=>db.close(),
    pair,
    registerVerifiedDevice(vault,device,{rights,keyEpoch}) {
      if (!valid(vault) || !valid(device) || !Number.isInteger(keyEpoch) || keyEpoch < 1 || keyEpoch > 2147483647)
        throw new TypeError('invalid device scope');
      // Trusted pairing acceptance must have been checked before calling this method.
      return tx(()=>{
        if (scope.get(vault,device)) throw new Error('device identity already allocated');
        enroll.run(vault,device,JSON.stringify(checkRights(rights)),keyEpoch);
      });
    },
    mintForVerifiedDevice(vault,device,{rights,ttlMs=maxTTL}) {
      if (!valid(vault) || !valid(device) || !Number.isInteger(ttlMs) || ttlMs<1000 || ttlMs>maxTTL)
        throw new TypeError('invalid credential request');
      const requested=checkRights(rights);
      return tx(()=>{
        const entry=scope.get(vault,device);
        if (!entry || entry.revoked || requested.some(right=>!JSON.parse(entry.rights).includes(right)))
          throw new Error('scope not authorized');
        const instant=observeClock();
        if (instant===null) throw new Error('credential clock unavailable');
        prune.run(instant);
        if (slots.get(vault,device).n >= 8) throw new Error('too many active credentials');
        const token=randomBytes(32).toString('base64url');
        issue.run(digest(token),vault,device,JSON.stringify(requested),instant+ttlMs);
        return token;
      });
    },
    verifyDevice(token) {
      if (typeof token!=='string' || !tokenShape.test(token)) return null;
      const hash=digest(token);
      if (!lookup.get(hash)) return null;
      return tx(()=>{
        const row=lookup.get(hash);
        if (!row || row.revoked) return null;
        const instant=observeClock();
        if (instant===null || row.expires<=instant) return null;
        const current=JSON.parse(row.currentRights);
        const rights=JSON.parse(row.rights).filter(right=>current.includes(right));
        if (!rights.length) return null;
        return {vault:row.vault,device:row.device,keyEpoch:row.epoch,rights,expiresAt:row.expires};
      });
    },
    revokeDevice(vault,device) {
      if (!valid(vault) || !valid(device)) throw new TypeError('invalid device scope');
      return tx(()=>{
        const changed=retire.run(vault,device).changes!==0;
        clear.run(vault,device);
        return changed;
      });
    }
  };
}
