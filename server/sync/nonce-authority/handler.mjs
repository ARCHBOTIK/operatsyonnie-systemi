// Mount only on the separately trusted HTTPS authority origin. The deployment
// terminates verified TLS and supplies the same verified enrollment identities.
// No public provision/reset/restore route. No background deployment is performed.
export function createNonceAuthorityHandler({authority,verifyDevice,now=Date.now}) {
  if(!authority||typeof verifyDevice!=='function')throw new TypeError('Explicit nonce authority and verifier required');
  const budgets=new Map();
  return async(req,res)=>{
    const reply=(status,value)=>{res.writeHead(status,{'Content-Type':'application/json','Cache-Control':'private, no-store',
      'X-Content-Type-Options':'nosniff'});res.end(JSON.stringify(value));};
    if(!/^\/writers\/(register|advance)$/.test(req.url??''))return false;
    try {
      const version=/^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}$/.exec(req.headers['x-securepassword-client-version']??'');
      const [major,minor]=version?version[0].split('.').map(Number):[0,0];
      if(req.method!=='POST'||major<1||(major===1&&minor<2)||
        req.headers['content-type']?.split(';')[0]!=='application/json'||req.headers['content-encoding'])throw Error();
      const peer=req.socket.remoteAddress??'unknown',minute=Math.floor(now()/60_000);
      for(const [key,value]of budgets)if(value.minute!==minute)budgets.delete(key);
      if(!budgets.has(peer)){if(budgets.size>=4096)throw Error();budgets.set(peer,{minute,n:0});}
      if(++budgets.get(peer).n>600)throw Error();
      const authHeader=req.headers.authorization;
      if(typeof authHeader!=='string'||!/^Bearer [A-Za-z0-9_-]{43}$/.test(authHeader))throw Error();
      const auth=await verifyDevice(authHeader.slice(7));
      if(!auth||auth.expiresAt<=now()||!auth.rights?.includes('write'))throw Error();
      let total=0;const chunks=[];
      for await(const chunk of req){total+=chunk.length;if(total>2048)throw Error();chunks.push(chunk);}
      const b=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks)));
      const advance=req.url.endsWith('/advance');
      const expected=['vault','epoch','keyId','budget',...(advance?['writer','expectedCounter']:['requestId'])];
      if(!b||Object.keys(b).length!==expected.length||expected.some(k=>!Object.hasOwn(b,k))||
        b.vault!==auth.vault||b.epoch!==auth.keyEpoch||b.keyId!==auth.keyId||b.budget!==auth.keyBudget)throw Error();
      // Recheck identity after reading the body, immediately before reservation.
      const current=await verifyDevice(authHeader.slice(7));
      if(!current||current.device!==auth.device||current.vault!==auth.vault||current.keyEpoch!==auth.keyEpoch||
        current.keyId!==auth.keyId||current.keyBudget!==auth.keyBudget||current.expiresAt<=now()||!current.rights?.includes('write'))throw Error();
      if(advance) {
        const {expectedCounter,...binding}=b;
        reply(200,await authority.advance(binding,auth.device,expectedCounter));
      } else {
        const {requestId,...binding}=b;
        const writer=await authority.registerWriter(binding,auth.device,requestId);
        reply(200,{authorityId:authority.authorityId,...binding,writer});
      }
    } catch {reply(503,{code:'nonce_reservation_unavailable'});}
    return true;
  };
}
