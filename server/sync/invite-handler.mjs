import { AccessError,validId } from './workspace-access.mjs';

const pathPattern = /^\/workspace\/v1\/vaults\/([^/]+)\/invites\/(issue|accept|revoke)$/;
const only = (body,keys) => body && typeof body==='object' && !Array.isArray(body)
  && keys.length===Object.keys(body).length && keys.every(k=>Object.hasOwn(body,k));
const maxBody = 2048;

async function readJson(req) {
  if (req.headers['content-type']!=='application/json'
      || req.headers['content-encoding']) throw new AccessError('invalid_request');
  // Require a bounded stated size; also enforce the actual number of bytes.
  const length=Number(req.headers['content-length']);
  if (!Number.isSafeInteger(length) || length<=0 || length>maxBody) throw new AccessError('invalid_request');
  const chunks=[];
  let seen=0;
  for await (const chunk of req) {
    seen+=chunk.length;
    if (seen>length || seen>maxBody) throw new AccessError('invalid_request');
    chunks.push(chunk);
  }
  if (seen!==length) throw new AccessError('invalid_request');
  try {return JSON.parse(Buffer.concat(chunks).toString('utf8'));}
  catch {throw new AccessError('invalid_request');}
}

const respond=(res,status,value) => {
  const b=Buffer.from(JSON.stringify(value));
  res.writeHead(status,{'Content-Type':'application/json','Cache-Control':'no-store','Content-Length':b.length});
  res.end(b);
};

// Optional fixture adapter only; require verified sessions & a trusted target-device
// registry before mounting. Never infer identity from user-provided headers or JSON.
export function createInviteHandler({enabled=false,access,verifySession,verifyTarget,recordAudit}={}) {
  if (!enabled) return async()=>false;
  if (!access || typeof verifySession!=='function' || typeof verifyTarget!=='function')
    throw new TypeError('An explicit identity and device verifier is required');
  const audit=(vault,action,outcome,caller)=> {
    // Successful business transactions are not reversed by a failed optional observer.
    try {recordAudit?.({vault,action,outcome,subject:caller?.subject,device:caller?.device});}
    catch { /* No user material or error rendering in a fallback log. */ }
  };
  return async (req,res)=>{
    const [,vault,action]=pathPattern.exec(req.url??'')??[];
    if (req.method!=='POST' || !validId(vault)) return false;
    let observed=null;
    try {
      if (!await verifySession(req)) {
        audit(vault,'access_denied','denied',null);
        respond(res,401,{error:'authorization_required'});return true;
      }
      const body=await readJson(req);
      // Re-read after the potentially asynchronous body before making any policy decision.
      const caller=await verifySession(req);
      observed=caller;
      if (!caller) {
        audit(vault,'access_denied','denied',null);
        respond(res,401,{error:'authorization_required'});return true;
      }
      if (action==='accept' && only(body,['code'])) {
        const role=access.redeemInvite(caller,vault,body.code);
        audit(vault,'invite_accepted','accepted',caller);
        respond(res,200,{role});
      } else if (action==='revoke' && only(body,['inviteId'])) {
        const revoked=access.declineInvite(caller,vault,body.inviteId);
        if(revoked) audit(vault,'invite_cancelled','accepted',caller);
        respond(res,200,{revoked});
      } else if (action==='issue' && only(body,['inviteId','targetDevice','role','ttlMs']) && validId(body.targetDevice)) {
        if (access.role(caller.subject,vault)!=='owner') throw new AccessError('access_denied');
        const target=await verifyTarget(body.targetDevice);
        const current=await verifySession(req);
        if (!target || target.device!==body.targetDevice || !current
            || current.subject!==caller.subject || current.device!==caller.device) throw new AccessError('access_denied');
        const code=access.issueInvite(current,vault,body.inviteId,target,body.role,body.ttlMs);
        audit(vault,'invite_issued','accepted',current);
        respond(res,201,{code});
      } else {throw new AccessError('invalid_request');}
    } catch (e) {
      if (e instanceof AccessError) {
        if(e.code!=='invalid_request') audit(vault,'access_denied','denied',observed);
        respond(res,e.code==='invalid_request'?400:403,{error:e.code});
      }
      else if (e?.code?.startsWith('SQLITE_CONSTRAINT') || e?.errcode===1555 || e?.errcode===2067)
        respond(res,409,{error:'conflict'});
      else respond(res,503,{error:'temporarily_unavailable'});
    }
    return true;
  };
}
