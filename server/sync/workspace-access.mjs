import { DatabaseSync } from 'node:sqlite';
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
export function openWorkspaceAccess({database=':memory:'}={}) {
  const db = new DatabaseSync(database);
  db.exec(`
    PRAGMA foreign_keys=ON;
    CREATE TABLE IF NOT EXISTS workspaces (
      id TEXT PRIMARY KEY, kind TEXT NOT NULL CHECK(kind IN('personal','shared')), owner TEXT NOT NULL);
    CREATE UNIQUE INDEX IF NOT EXISTS one_personal ON workspaces(owner) WHERE kind='personal';
    CREATE TABLE IF NOT EXISTS members (
      vault TEXT NOT NULL REFERENCES workspaces(id), subject TEXT NOT NULL, role TEXT NOT NULL
      CHECK(role IN('editor','viewer')), PRIMARY KEY(vault,subject));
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
