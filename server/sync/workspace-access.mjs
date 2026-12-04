import { createHash, randomBytes } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { prepareAuthorizationClock } from './authorization-clock.mjs';
import { UUID } from './store.mjs';

export const validId = id => typeof id === 'string' && UUID.test(id);
const roles = new Set(['viewer','editor']);
const can = (role, action) => role === 'owner' || action === 'read' && roles.has(role)
  || action === 'write' && role === 'editor';

export class AccessError extends Error {
  constructor(code) { super(code); this.code = code; }
}
const requireAccess = ok => { if (!ok) throw new AccessError('access_denied'); };
const requireInput = ok => { if (!ok) throw new AccessError('invalid_request'); };

// Separate opt-in catalog. No key material or plaintext from a vault is accepted here.
const digestInvite = token => createHash('sha256').update(token,'ascii').digest();
const validSession = value => validId(value?.subject) && validId(value?.device);
const inviteTokenSyntax = /^[A-Za-z0-9_-]{43}$/;
const maxInviteTTL = 10*60_000;

export function openWorkspaceAccess({database=':memory:',now=Date.now}={}) {
  const db = new DatabaseSync(database);
  db.exec(`
    PRAGMA foreign_keys=ON;
    CREATE TABLE IF NOT EXISTS workspaces (
      id TEXT PRIMARY KEY, kind TEXT NOT NULL CHECK(kind IN('personal','shared')), owner TEXT NOT NULL);
    CREATE UNIQUE INDEX IF NOT EXISTS one_personal ON workspaces(owner) WHERE kind='personal';
    CREATE TABLE IF NOT EXISTS members (
      vault TEXT NOT NULL REFERENCES workspaces(id), subject TEXT NOT NULL, role TEXT NOT NULL
      CHECK(role IN('editor','viewer')), PRIMARY KEY(vault,subject));
    CREATE TABLE IF NOT EXISTS invites (
      vault TEXT NOT NULL REFERENCES workspaces(id), id TEXT NOT NULL, token_hash BLOB UNIQUE NOT NULL,
      subject TEXT NOT NULL, device TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN('editor','viewer')),
      expires INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0 CHECK(used IN(0,1)),
      revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN(0,1)), PRIMARY KEY(vault,id));
    CREATE TABLE IF NOT EXISTS collections (
      vault TEXT NOT NULL REFERENCES workspaces(id), id TEXT NOT NULL,
      restricted INTEGER NOT NULL CHECK(restricted IN(0,1)), PRIMARY KEY(vault,id));
    CREATE TABLE IF NOT EXISTS records (
      vault TEXT NOT NULL, id TEXT NOT NULL, collection TEXT NOT NULL,
      restricted INTEGER NOT NULL CHECK(restricted IN(0,1)), envelope BLOB NOT NULL,
      PRIMARY KEY(vault,id), FOREIGN KEY(vault,collection) REFERENCES collections(vault,id));
    CREATE TABLE IF NOT EXISTS collection_acl (
      vault TEXT NOT NULL, item TEXT NOT NULL, subject TEXT NOT NULL, ceiling TEXT NOT NULL
      CHECK(ceiling IN('editor','viewer')), PRIMARY KEY(vault,item,subject),
      FOREIGN KEY(vault,item) REFERENCES collections(vault,id), FOREIGN KEY(vault,subject) REFERENCES members(vault,subject));
    CREATE TABLE IF NOT EXISTS record_acl (
      vault TEXT NOT NULL, item TEXT NOT NULL, subject TEXT NOT NULL, ceiling TEXT NOT NULL
      CHECK(ceiling IN('editor','viewer')), PRIMARY KEY(vault,item,subject),
      FOREIGN KEY(vault,item) REFERENCES records(vault,id), FOREIGN KEY(vault,subject) REFERENCES members(vault,subject));
  `);
  const query = sql => db.prepare(sql);
  const observeClock = prepareAuthorizationClock(db,now,maxInviteTTL);
  const ws = query('SELECT kind,owner FROM workspaces WHERE id=?');
  const membership = query('SELECT role FROM members WHERE vault=? AND subject=?');
  const collection = query('SELECT restricted FROM collections WHERE vault=? AND id=?');
  const record = query('SELECT collection,restricted,envelope FROM records WHERE vault=? AND id=?');
  const acl = {
    collection: query('SELECT ceiling FROM collection_acl WHERE vault=? AND item=? AND subject=?'),
    record: query('SELECT ceiling FROM record_acl WHERE vault=? AND item=? AND subject=?')
  };
  const setAcl = {
    collection: query('INSERT INTO collection_acl VALUES(?,?,?,?) ON CONFLICT(vault,item,subject) DO UPDATE SET ceiling=excluded.ceiling'),
    record: query('INSERT INTO record_acl VALUES(?,?,?,?) ON CONFLICT(vault,item,subject) DO UPDATE SET ceiling=excluded.ceiling')
  };
  function transaction(body) {
    db.exec('BEGIN IMMEDIATE');
    try {const result=body();db.exec('COMMIT');return result;}
    catch (error) {db.exec('ROLLBACK');throw error;}
  }
  function role(subject,vault) {
    if (!validId(subject) || !validId(vault)) return undefined;
    const workspace = ws.get(vault);
    if (!workspace) return undefined;
    return workspace.owner === subject ? 'owner' : workspace.kind === 'shared' ? membership.get(vault,subject)?.role : undefined;
  }
  function rule(r, scope, resource, subject, vault, id, action) {
    return !!resource && (r==='owner' || !resource.restricted || can(acl[scope].get(vault,id,subject)?.ceiling,action));
  }
  function canRecord(subject,vault,id,action,r=role(subject,vault)) {
    if (!can(r,action) || !validId(id)) return false;
    const row = record.get(vault,id);
    return !!row && rule(r,'record',row,subject,vault,id,action)
      && rule(r,'collection',collection.get(vault,row.collection),subject,vault,row.collection,action);
  }
  const bytes = value => value instanceof Uint8Array && value.byteLength>=28 && value.byteLength<=256*1024;
  return {
    close:()=>db.close(),
    role,
    createWorkspace(owner,id,kind) {
      requireInput(validId(owner) && validId(id) && ['personal','shared'].includes(kind));
      query('INSERT INTO workspaces VALUES(?,?,?)').run(id,kind,owner);
    },
    // Trusted provisioning only. Invitations above this layer own device proof and redemption.
    addVerifiedMember(owner,vault,subject,newRole) {
      requireInput(validId(subject) && roles.has(newRole) && subject!==owner);
      return transaction(()=>{
        requireAccess(role(owner,vault)==='owner' && ws.get(vault).kind==='shared');
        query('INSERT INTO members VALUES(?,?,?)').run(vault,subject,newRole);
      });
    },
    // Sessions and targets are supplied exclusively by a trusted device verifier.
    issueInvite(actor,vault,id,target,newRole,ttl=maxInviteTTL) {
      requireInput(validSession(actor) && validSession(target) && validId(id) && roles.has(newRole)
        && Number.isSafeInteger(ttl) && ttl>=1_000 && ttl<=maxInviteTTL);
      return transaction(()=>{
        requireAccess(role(actor.subject,vault)==='owner' && ws.get(vault).kind==='shared');
        requireAccess(!role(target.subject,vault));
        const instant=observeClock();
        requireAccess(instant!==null);
        query('DELETE FROM invites WHERE vault=? AND expires<=?').run(vault,instant);
        requireAccess(query('SELECT COUNT(*) AS n FROM invites WHERE vault=?').get(vault).n<1000);
        const token=randomBytes(32).toString('base64url');
        query('INSERT INTO invites(vault,id,token_hash,subject,device,role,expires) VALUES(?,?,?,?,?,?,?)')
          .run(vault,id,digestInvite(token),target.subject,target.device,newRole,instant+ttl);
        return token; // Pass only on the already authenticated channel. Never log.
      });
    },
    declineInvite(actor,vault,id) {
      requireInput(validSession(actor) && validId(vault) && validId(id));
      return transaction(()=>{
        requireAccess(role(actor.subject,vault)==='owner');
        return query('UPDATE invites SET revoked=1 WHERE vault=? AND id=? AND used=0 AND revoked=0')
          .run(vault,id).changes===1;
      });
    },
    redeemInvite(actor,vault,token) {
      requireInput(validSession(actor) && validId(vault) && typeof token==='string' && inviteTokenSyntax.test(token));
      const granted=transaction(()=>{
        const row=query('SELECT * FROM invites WHERE vault=? AND token_hash=?').get(vault,digestInvite(token));
        requireAccess(row && row.subject===actor.subject && row.device===actor.device
          && !row.used && !row.revoked && !role(actor.subject,vault));
        const instant=observeClock();
        // Commit observed expiry even when the response denies access.
        if (instant===null || row.expires<=instant) return undefined;
        query('INSERT INTO members VALUES(?,?,?)').run(vault,actor.subject,row.role);
        query('UPDATE invites SET used=1 WHERE vault=? AND id=?').run(vault,row.id);
        return row.role;
      });
      requireAccess(granted!==undefined);
      return granted;
    },
    createCollection(subject,vault,id,restricted) {
      requireInput(validId(id) && typeof restricted==='boolean');
      return transaction(()=>{
        requireAccess(role(subject,vault)==='owner');
        query('INSERT INTO collections VALUES(?,?,?)').run(vault,id,+restricted);
      });
    },
    setGrant(owner,vault,scope,id,subject,ceiling) {
      requireInput(Object.hasOwn(setAcl,scope) && validId(id) && validId(subject) && roles.has(ceiling));
      return transaction(()=>{
        requireAccess(role(owner,vault)==='owner' && roles.has(role(subject,vault)));
        const item=(scope==='collection'?collection:record).get(vault,id);
        requireInput(!!item && item.restricted===1);
        setAcl[scope].run(vault,id,subject,ceiling);
      });
    },
    createRecord(subject,vault,id,parent,restricted,envelope) {
      requireInput(validId(id) && validId(parent) && typeof restricted==='boolean' && bytes(envelope));
      return transaction(()=>{
        const r=role(subject,vault);
        requireAccess(can(r,'write') && (!restricted || r==='owner')
          && rule(r,'collection',collection.get(vault,parent),subject,vault,parent,'write'));
        query('INSERT INTO records VALUES(?,?,?,?,?)').run(vault,id,parent,+restricted,envelope);
      });
    },
    updateRecord(subject,vault,id,envelope) {
      requireInput(bytes(envelope));
      return transaction(()=>{
        requireAccess(canRecord(subject,vault,id,'write'));
        query('UPDATE records SET envelope=? WHERE vault=? AND id=?').run(envelope,vault,id);
      });
    },
    readRecord(subject,vault,id) {
      // Evaluate both ACL ceilings and read from one transaction snapshot.
      db.exec('BEGIN');
      try {
        const value=canRecord(subject,vault,id,'read') ? record.get(vault,id).envelope : undefined;
        db.exec('COMMIT');
        return value;
      } catch (e) {db.exec('ROLLBACK');throw e;}
    }
  };
}
