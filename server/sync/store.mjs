import { DatabaseSync } from 'node:sqlite';
import { createHash, randomBytes } from 'node:crypto';

export class SyncProblem extends Error {
  constructor(status, code, retryAfter) { super(code); Object.assign(this, {status, code, retryAfter}); }
}
export const MAX_BODY = 4 * 1024 * 1024;
export const MAX_ENVELOPE = 256 * 1024;
export const UUID = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;
const base64url = /^[A-Za-z0-9_-]+$/;
const uuid = value => typeof value === 'string' && UUID.test(value);
export const invalid = () => new SyncProblem(400, 'invalid_request');
export const digest = bytes => createHash('sha256').update(bytes).digest('hex');
export const fields = (data, keys) => data !== null && typeof data === 'object' &&
  !Array.isArray(data) && Object.keys(data).length === keys.length &&
  keys.every(key => Object.hasOwn(data, key));

function mutation(value) {
  if (!fields(value, ['operationId','recordId','revisionId','parentRevisions','keyEpoch','envelope'])) throw invalid();
  const { operationId, recordId, revisionId, parentRevisions, keyEpoch, envelope } = value;
  if (![operationId,recordId,revisionId].every(uuid) || !Array.isArray(parentRevisions) ||
      parentRevisions.length > 8 || !parentRevisions.every(uuid) ||
      parentRevisions.includes(revisionId) || new Set(parentRevisions).size !== parentRevisions.length ||
      !Number.isInteger(keyEpoch) || keyEpoch < 1 || keyEpoch > 2147483647 ||
      typeof envelope !== 'string') throw invalid();
  if (envelope.length > 349526) throw new SyncProblem(413, 'payload_too_large');
  if (!base64url.test(envelope)) throw invalid();
  const raw = Buffer.from(envelope, 'base64url');
  if (raw.length > MAX_ENVELOPE) throw new SyncProblem(413, 'payload_too_large');
  if (!raw.length || raw.toString('base64url') !== envelope) throw invalid();
  return { operationId, recordId, revisionId, parentRevisions, keyEpoch, envelope };
}

export function openSyncStore({database, now, maxEvents=50_000, cursorTtl=15*60_000}) {
  const db = new DatabaseSync(database);
  db.exec(`
    CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY, vault TEXT NOT NULL, device TEXT NOT NULL,
      op TEXT NOT NULL, revision TEXT NOT NULL, body TEXT NOT NULL,
      UNIQUE(vault,device,op), UNIQUE(vault,revision));
    CREATE INDEX IF NOT EXISTS events_by_vault_seq ON events(vault,seq);
    CREATE TABLE IF NOT EXISTS receipts(vault TEXT NOT NULL, device TEXT NOT NULL, route TEXT NOT NULL,
      batch TEXT NOT NULL, digest TEXT NOT NULL, response TEXT,
      PRIMARY KEY(vault,device,route,batch));
    CREATE TABLE IF NOT EXISTS applied(vault TEXT NOT NULL, device TEXT NOT NULL, seq INTEGER NOT NULL,
      PRIMARY KEY(vault,device));
  `);
  const statement = sql => db.prepare(sql);
  const receipts = statement('SELECT digest,response FROM receipts WHERE vault=? AND device=? AND route=? AND batch=?');
  const saveReceipt = statement('INSERT INTO receipts VALUES (?,?,?,?,?,?)');
  const prior = statement('SELECT body FROM events WHERE vault=? AND device=? AND op=?');
  const priorRevision = statement('SELECT 1 FROM events WHERE vault=? AND revision=?');
  const insert = statement('INSERT INTO events(vault,device,op,revision,body) VALUES (?,?,?,?,?)');
  const progress = statement('SELECT seq FROM applied WHERE vault=? AND device=?');
  const latest = statement(`SELECT COALESCE(MAX(seq),0) AS seq FROM events
    WHERE vault=? AND json_extract(body,'$.keyEpoch')=?`);
  const page = statement(`SELECT seq,body FROM events
    WHERE vault=? AND json_extract(body,'$.keyEpoch')=? AND seq>? AND seq<=? ORDER BY seq LIMIT ?`);
  const count = statement('SELECT COUNT(*) AS n FROM events');
  const countReceipts = statement('SELECT COUNT(*) AS n FROM receipts');
  const usage = statement('SELECT COALESCE(SUM(length(body)),0) AS n FROM events');
  const maxBytes = 96 * 1024 * 1024;
  const setProgress = statement(`INSERT INTO applied VALUES (?,?,?) ON CONFLICT(vault,device)
    DO UPDATE SET seq=MAX(applied.seq,excluded.seq)`);

  const tokens = new Map(), positions = new Map();
  function position(vault,device,keyEpoch,cursor) {
    const found = tokens.get(cursor);
    if (!found || found.vault !== vault || found.device !== device || found.keyEpoch !== keyEpoch || now() >= found.expires)
      throw new SyncProblem(410, 'cursor_expired');
    return found;
  }
  function nextCursor(vault,device,keyEpoch,last,ceiling) {
    const key = [vault,device,keyEpoch,last,ceiling].join('/');
    const known = positions.get(key), instant = now();
    if (known && tokens.get(known).expires > instant) return known;
    for (const [token,entry] of tokens) {
      if (instant >= entry.expires) { tokens.delete(token); positions.delete(entry.key); }
    }
    if (tokens.size >= 8192) throw new SyncProblem(503,'temporarily_unavailable');
    const token = randomBytes(24).toString('base64url');
    tokens.set(token,{key,vault,device,keyEpoch,last,ceiling,expires:instant+cursorTtl});
    positions.set(key,token);
    return token;
  }
  function withReceipt(vault,device,route,key,body,write) {
    db.exec('BEGIN IMMEDIATE');
    try {
      const hash = digest(body);
      const old = receipts.get(vault,device,route,key);
      if (old && old.digest !== hash) throw new SyncProblem(409,'idempotency_conflict');
      if (!old && countReceipts.get().n >= 100_000) throw new SyncProblem(503,'temporarily_unavailable');
      const output = old ? (old.response === null ? null : JSON.parse(old.response)) : write();
      if (!old) saveReceipt.run(vault,device,route,key,hash,output === null ? null : JSON.stringify(output));
      db.exec('COMMIT');
      return output;
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
  }

  let closed = false;
  return {
    close() { if (!closed) { db.close(); closed = true; } },
    available() {
      if (closed) return false;
      try { statement('SELECT 1 FROM events LIMIT 1').get(); return true; }
      catch { return false; }
    },
    push({vault,device,keyEpoch},key,raw,data) {
      if (!fields(data,['schemaVersion','changes']) || data.schemaVersion !== 1 ||
          !Array.isArray(data.changes) || data.changes.length < 1 || data.changes.length > 100) throw invalid();
      const values = data.changes.map(mutation);
      if (new Set(values.map(value=>value.operationId)).size !== values.length) throw invalid();
      if (values.some(event => event.keyEpoch !== keyEpoch)) throw new SyncProblem(409,'revision_conflict');
      return withReceipt(vault,device,'push',key,raw,() => {
        let n = count.get().n, bytes = usage.get().n;
        for (const event of values) {
          const body = JSON.stringify(event), old = prior.get(vault,device,event.operationId);
          if (old) {
            if (old.body !== body) throw new SyncProblem(409,'idempotency_conflict');
          } else {
            if (priorRevision.get(vault,event.revisionId)) throw new SyncProblem(409,'revision_conflict');
            if (++n > maxEvents || (bytes += Buffer.byteLength(body)) > maxBytes)
              throw new SyncProblem(503,'temporarily_unavailable');
            insert.run(vault,device,event.operationId,event.revisionId,body);
          }
        }
        return {batchId:key,acceptedOperationIds:values.map(value=>value.operationId)};
      });
    },
    pull({vault,device,keyEpoch},cursor,limit) {
      const location = cursor ? position(vault,device,keyEpoch,cursor) :
        {last:progress.get(vault,device)?.seq ?? 0,ceiling:latest.get(vault,keyEpoch).seq};
      let {last,ceiling} = location, hasMore = false;
      const changes = [];
      let bytes = Buffer.byteLength(JSON.stringify({schemaVersion:1,changes:[],cursor:'x'.repeat(32),hasMore:false}));
      for (const row of page.iterate(vault,keyEpoch,last,ceiling,limit+1)) {
        const size = Buffer.byteLength(row.body) + (changes.length ? 1 : 0);
        if (changes.length === limit || bytes + size > MAX_BODY) { hasMore = true; break; }
        changes.push(JSON.parse(row.body)); bytes += size; last = row.seq;
      }
      return {schemaVersion:1,changes,cursor:nextCursor(vault,device,keyEpoch,last,ceiling),hasMore};
    },
    ack({vault,device,keyEpoch},key,raw,cursor) {
      return withReceipt(vault,device,'ack',key,raw,() => {
        setProgress.run(vault,device,position(vault,device,keyEpoch,cursor).last);
        return null;
      });
    }
  };
}
