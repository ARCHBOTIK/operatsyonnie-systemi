import {statfsSync} from 'node:fs';
import {dirname,resolve} from 'node:path';
import { digest, fields, invalid, MAX_BODY, MAX_ENVELOPE, openSyncStore, SyncProblem, UUID } from './store.mjs';

const routePattern = /^\/sync\/v1\/vaults\/([^/]+)\/(changes|acknowledgements)$/;
const pairingRoute = /^\/sync\/v1\/pairing\/(challenge|proof|review|decision)$/;
const cursorPattern = /^[A-Za-z0-9_-]{1,512}$/;
const decoder = new TextDecoder('utf-8', { fatal:true });
const recognized = ['read','write','ack'];

function requireClientVersion(req) {
  const version = /^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}$/.exec(req.headers['x-securepassword-client-version'] ?? '');
  if (!version) throw new SyncProblem(426,'client_upgrade_required');
  const [major,minor] = version[0].split('.').map(Number);
  if (major < 1 || major === 1 && minor < 2) throw new SyncProblem(426,'client_upgrade_required');
}

async function readJson(req,max) {
  if (req.headers['content-type']?.split(';',1)[0].trim().toLowerCase() !== 'application/json' ||
      (req.headers['content-encoding'] && req.headers['content-encoding'] !== 'identity'))
    throw new SyncProblem(415,'unsupported_media_type');
  if (+req.headers['content-length'] > max) throw new SyncProblem(413,'payload_too_large');
  let length = 0;
  const chunks = [];
  for await (const chunk of req.iterator({destroyOnReturn:false})) {
    if ((length += chunk.length) > max) throw new SyncProblem(413,'payload_too_large');
    chunks.push(chunk);
  }
  const bytes = Buffer.concat(chunks,length);
  try { return [bytes,JSON.parse(decoder.decode(bytes))]; }
  catch { throw invalid(); }
}

function respond(res,status,value,headers={}) {
  res.setHeader('Cache-Control','private, no-store');
  res.setHeader('X-Content-Type-Options','nosniff');
  if (status === 204 || status === 304) { res.writeHead(status,headers); res.end(); return; }
  const bytes = Buffer.from(JSON.stringify(value));
  res.writeHead(status,{'Content-Type':status>=400?'application/problem+json':'application/json',
    'Content-Length':bytes.length,...headers});
  res.end(bytes);
}

// Existing HTTP listener may explicitly mount handle(); importing never opens a port.
// The verifier supplies trusted identity/rights, not request headers or client assertions.
export function createSyncHandler({enabled=false, verifyDevice, pair, enrollment, database=':memory:',
  now=Date.now, rateLimit=600, preAuthLimit=1200, cursorTtl, reportStatus=()=>{},
  minimumFreeBytes=64*1024*1024, getFreeBytes, maxEvents}={}) {
  if (!enabled) return { handle: async () => false, close: () => {} };
  if (typeof verifyDevice !== 'function') throw new TypeError('An explicit device verifier is required.');
  if (!Number.isSafeInteger(minimumFreeBytes) || minimumFreeBytes < 0)
    throw new TypeError('invalid storage reserve');
  const store = openSyncStore({database,now,cursorTtl,maxEvents});
  const free = getFreeBytes ?? (() => {
    if (database === ':memory:') return Infinity;
    const disk = statfsSync(dirname(resolve(database)), {bigint:true});
    return Number(disk.bavail * disk.bsize);
  });
  const healthyStorage = () => {
    try { return store.available() && free() >= minimumFreeBytes; }
    catch { return false; }
  };
  const buckets = new Map();
  const budget = (scope,max=rateLimit) => {
    const time = now(), bucket = Math.floor(time/60_000);
    let entry = buckets.get(scope);
    if (!entry || entry.bucket !== bucket) {
      if (buckets.size >= 4096) {
        for (const [key,value] of buckets) if (value.bucket !== bucket) buckets.delete(key);
        if (buckets.size >= 4096 && !buckets.has(scope)) throw new SyncProblem(503,'temporarily_unavailable');
      }
      entry = {bucket,count:0}; buckets.set(scope,entry);
    }
    if (++entry.count > max) throw new SyncProblem(429,'rate_limited',Math.ceil((60_000-time%60_000)/1000));
  };
  async function context(req,vault,right) {
    if (!recognized.includes(right)) throw invalid();
    const credential = req.headers.authorization;
    if (typeof credential !== 'string' || !/^Bearer [A-Za-z0-9_.~-]{1,1024}$/.test(credential))
      throw new SyncProblem(401,'unauthorized');
    const auth = await verifyDevice(credential.slice(7));
    if (!auth || !(auth.expiresAt > now())) throw new SyncProblem(401,'unauthorized');
    if (auth.vault !== vault || !UUID.test(auth.device ?? '') || !Array.isArray(auth.rights) || !auth.rights.includes(right) ||
        !Number.isInteger(auth.keyEpoch) || auth.keyEpoch < 1) throw new SyncProblem(403,'forbidden');
    return {vault,device:auth.device,keyEpoch:auth.keyEpoch};
  }

  return {close:store.close, async handle(req,res) {
    if (!req.url?.startsWith('/sync/v1/')) return false;
    try {
      const url = new URL(req.url,'http://fixture.invalid');
      if (req.method === 'GET' && url.pathname === '/sync/v1/health') {
        budget('probe:health');
        respond(res,200,{ok:true}); return true;
      }
      if (req.method === 'GET' && url.pathname === '/sync/v1/readiness') {
        budget('probe:readiness');
        if (!healthyStorage()) throw new SyncProblem(503,'temporarily_unavailable');
        respond(res,200,{ok:true}); return true;
      }
      if (url.pathname === '/sync/v1/capabilities' && req.method === 'GET') {
        budget('public');
        respond(res,200,{protocolVersion:1,schemaVersion:1,minimumClientVersion:'1.2.0',
          maxBatchBytes:MAX_BODY,maxEnvelopeBytes:MAX_ENVELOPE,maxPageSize:100}); return true;
      }
      const rotation=/^\/sync\/v1\/rotation\/(current|inspect|begin|publish|packet|receipt|activate)$/.exec(url.pathname);
      if(enrollment?.rotation&&rotation&&req.method==='POST'&&!url.search) {
        requireClientVersion(req);budget('rotation:'+(req.socket.remoteAddress??'unknown'),60);
        const [,data]=await readJson(req,rotation[1]==='publish'?128*1024:4096);
        const header=req.headers.authorization;
        const token=typeof header==='string'&&header.startsWith('Bearer ')?header.slice(7):null;
        respond(res,200,await enrollment.rotation[rotation[1]](data,token));return true;
      }
      const operational=/^\/sync\/v1\/(pairing\/(offer|packet|receipt)|credentials\/(challenge|register))$/.exec(url.pathname);
      const devices=/^\/sync\/v1\/vaults\/([^/]+)\/devices$/.exec(url.pathname);
      if(enrollment && req.method==='POST' && !url.search && (operational||devices)) {
        requireClientVersion(req);
        budget('enrollment:'+(req.socket.remoteAddress??'unknown'),60);
        const [,data]=await readJson(req,4096);
        const header=req.headers.authorization;
        const token=typeof header==='string'&&header.startsWith('Bearer ')?header.slice(7):null;
        let value;
        if(devices) {
          const result=enrollment.enroll(devices[1],req.headers['idempotency-key'],token,data);
          await enrollment.confirmExternalEnrollment(devices[1],result.body.deviceId);
          respond(res,result.status,result.body);return true;
        }
        else switch(operational[2]??operational[3]) {
          case 'offer':value=enrollment.offer(data,token);break;
          case 'packet':value=enrollment.packet(data,pair);break;
          case 'receipt':value=enrollment.receipt(data);break;
          case 'challenge':value=enrollment.challenge(data);break;
          case 'register':value=enrollment.register(data);break;
        }
        respond(res,200,value);return true;
      }
      const [,action] = pairingRoute.exec(url.pathname) ?? [];
      if (pair && action && req.method==='POST' && !url.search) {
        requireClientVersion(req);
        budget('pairing:'+ (req.socket.remoteAddress ?? 'unknown'),60);
        const [,data]=await readJson(req,2048);
        const authorization=req.headers.authorization;
        const token=typeof authorization==='string' && authorization.startsWith('Bearer ') ? authorization.slice(7) : null;
        respond(res,200,pair(action,data,token));
        return true;
      }
      const [,vault,resource] = routePattern.exec(url.pathname) ?? [];
      if (typeof vault !== 'string' || !UUID.test(vault) ||
          !(resource === 'changes' && ['GET','POST'].includes(req.method) ||
            resource === 'acknowledgements' && req.method === 'POST')) throw new SyncProblem(404,'not_found');
      budget('peer:'+ (req.socket.remoteAddress ?? 'unknown'),preAuthLimit);
      requireClientVersion(req);
      const right = req.method === 'GET' ? 'read' : resource === 'changes' ? 'write' : 'ack';
      const first = await context(req,vault,right);
      budget(`${vault}/${first.device}`);
      if (right === 'read') {
        const limit = url.searchParams.get('limit') ?? '50', cursor = url.searchParams.get('cursor');
        if (!/^(?:[1-9][0-9]?|100)$/.test(limit) || (cursor !== null && !cursorPattern.test(cursor)) ||
            new Set(url.searchParams.keys()).size !== [...url.searchParams].length ||
            [...url.searchParams.keys()].some(key => !['limit','cursor'].includes(key))) throw invalid();
        const value = store.pull(first,cursor,+limit);
        const etag = '"' + digest(JSON.stringify(value)) + '"';
        respond(res,req.headers['if-none-match'] === etag ? 304 : 200,value,{ETag:etag});
      } else {
        const key = req.headers['idempotency-key'];
        if (!UUID.test(key ?? '') || url.search) throw invalid();
        if (!healthyStorage()) throw new SyncProblem(503,'temporarily_unavailable');
        const [raw,data] = await readJson(req,right==='write'?MAX_BODY:1024);
        const auth = await context(req,vault,right);
        if (auth.device !== first.device) throw new SyncProblem(403,'forbidden');
        if (!healthyStorage()) throw new SyncProblem(503,'temporarily_unavailable');
        if (right === 'write') respond(res,200,store.push(auth,key,raw,data));
        else {
          if (!fields(data,['cursor']) || typeof data.cursor !== 'string' || !cursorPattern.test(data.cursor))
            throw invalid();
          store.ack(auth,key,raw,data.cursor); respond(res,204);
        }
      }
    } catch (error) {
      const {status,code,retryAfter} = error instanceof SyncProblem ? error :
        {status:503,code:'temporarily_unavailable'};
      try { reportStatus({status,code}); } catch { /* telemetry cannot break authorization */ }
      if (!res.headersSent) {
        respond(res,status,{type:'about:blank',status,code,title:code},
          retryAfter ? {'Retry-After':retryAfter} : status===401 ? {'WWW-Authenticate':'Bearer'} : {});
      }
    }
    return true;
  }};
}
