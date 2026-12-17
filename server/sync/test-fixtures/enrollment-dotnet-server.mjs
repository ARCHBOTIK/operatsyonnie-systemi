import { createInterface } from 'node:readline';
import { createServer } from 'node:http';
import { openDeviceAuthority } from '../device-access.mjs';
import { createSyncHandler } from '../handler.mjs';
import { openLocalTestBackend } from '../nonce-authority/local-test-backend.mjs';
import { createNonceAuthorityHandler } from '../nonce-authority/handler.mjs';
import { NonceAuthorityUnavailable } from '../nonce-authority/dynamodb.mjs';

// Test transport only. Production authority/crypto/protocol are not replaced.
// Caller supplies only newly generated SYNTHETIC public genesis configuration.
const lines=createInterface({input:process.stdin,crlfDelay:Infinity});
let authority,api,server,lose,drop,delay=0,local,nonceHandler;
let barrier,retirementVerified=false;
// Hold a genuine authenticated reservation at the adapter boundary. Only
// dispatch the storage request once the owner has retired the old domain.
async function advance(binding,device,counter){
  if(!barrier)return local.authority.advance(binding,device,counter);
  barrier.entered.resolve();
  await barrier.release.promise;
  let observed=false;
  local.observeReads(row=>{
    const slot=row?.writers?.['w'+binding.writer];
    observed=row?.keyId===binding.keyId&&row.retired===true&&row.active===false&&
      row.used<row.budget&&slot?.device===device&&!slot.revoked&&slot.counter===counter&&counter===1;
  });
  try{return await local.authority.advance(binding,device,counter);}
  catch(error){retirementVerified=observed&&error instanceof NonceAuthorityUnavailable;throw error;}
  finally{local.observeReads(null);barrier=null;}
}
for await(const line of lines) {
  const b=JSON.parse(line);
  if(!authority) {
    if(b.synthetic!==true||b.origin!=='https://sync.example')throw new Error('Synthetic profile required');
    const pairing={origin:b.origin,owners:[b.owner]};
    if(b.localNonce===true) {
      local=await openLocalTestBackend(process.env.SP056_DYNAMODB_LOCAL,b.authorityId);
      await local.authority.provisionKey({vault:b.owner.vault,epoch:1,keyId:b.owner.keyId,budget:b.owner.budget});
    }
    // Test-only service switch for a separately provisioned replacement.
    // All operations still execute against the pinned production adapter.
    const nonce=local&&Object.fromEntries(['allowDevice','authorize','prepareRotation','revokeDevice','activateRotation']
      .map(method=>[method,(...args)=>local.authority[method](...args)]));
    authority=openDeviceAuthority({pairing,enrollment:pairing,nonce});
    api=createSyncHandler({enabled:true,verifyDevice:token=>authority.verifyCurrentDevice(token),pair:authority.pair,enrollment:authority.enrollment});
    if(local)nonceHandler=createNonceAuthorityHandler({authority:{...local.authority,advance},verifyDevice:token=>authority.verifyCurrentDevice(token)});
    server=createServer(async(req,res)=>{
      const end=res.end.bind(res),path=req.url;
      if(drop===path){drop=null;req.destroy();return;}
      res.end=(...args)=>{
        if(lose===path){lose=null;res.destroy();return res;}
        if(delay){const ms=delay;delay=0;setTimeout(()=>end(...args),ms);return res;}
        return end(...args);
      };
      if(!nonceHandler||!await nonceHandler(req,res))await api.handle(req,res);
    });
    await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
    console.log(JSON.stringify({port:server.address().port,authorityId:local?.authority.authorityId}));
  }else if(b.lose){lose=b.lose;console.log('ok');}
  else if(b.drop){drop=b.drop;console.log('ok');}
  else if(b.pauseAdvance){barrier={entered:Promise.withResolvers(),release:Promise.withResolvers()};console.log('ok');}
  else if(b.waitAdvance){
    await Promise.race([barrier.entered.promise,new Promise((_,reject)=>setTimeout(()=>reject(Error('No external advance')),8000).unref())]);
    console.log('ok');
  }
  else if(b.releaseAdvance){barrier.release.resolve();console.log('ok');}
  else if(b.checkRetired){if(!retirementVerified)throw Error('Missing external retirement evidence');console.log('ok');}
  else if(b.delay){delay=b.delay;console.log('ok');}
  else if(b.revoke){authority.revokeDevice(b.vault,b.revoke);console.log('ok');}
  else if(b.recovery&&local){
    if(b.recovery.previousAuthorityId!==local.authority.authorityId)throw Error('Incorrect test predecessor');
    await local.close();
    local=await openLocalTestBackend(process.env.SP056_DYNAMODB_LOCAL,b.recovery.authorityId);
    await local.authority.provisionRecovery(b.recovery);
    nonceHandler=createNonceAuthorityHandler({authority:local.authority,verifyDevice:token=>authority.verifyCurrentDevice(token)});
    console.log('ok');
  }
  else if(b.stop){await new Promise(resolve=>server.close(resolve));api.close();authority.close();await local?.close();console.log('stopped');break;}
}
