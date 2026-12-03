import {createServer} from 'node:http';
import {randomBytes,timingSafeEqual} from 'node:crypto';
import {readFile} from 'node:fs/promises';
import {once} from 'node:events';

export async function makeFixture(dist){
 const makeToken=()=>randomBytes(32).toString('base64url');
 const manager=makeToken(), reader=makeToken();
 const fixedMatch=(given,want)=>typeof given==='string' && given.length===want.length &&
   Buffer.byteLength(given)===want.length && timingSafeEqual(Buffer.from(given),Buffer.from(want));
 let broken=false;
 const devices=Array.from({length:7},(_,i)=>({id:'LAB-'+String(i+1).padStart(3,'0'),
   platform:i%2?'android':'windows',status:i===2?'revoked':'active'}));
 const summary={health:'available',protocol:'v1',used:41*1024*1024,quota:128*1024*1024,jobs:'warning',queued:3,backup:'missing'};
 const server=createServer(async(req,res)=>{
  res.setHeader('Cache-Control','no-store');
  res.setHeader('X-Content-Type-Options','nosniff');
  res.setHeader('Referrer-Policy','no-referrer');
  res.setHeader('Cross-Origin-Resource-Policy','same-origin');
  res.setHeader('Content-Security-Policy',"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
  const reply=(status,data)=>{res.writeHead(status,{'Content-Type':'application/json'});res.end(data===undefined?undefined:JSON.stringify(data));};
  const url=new URL(req.url,'http://fixture.invalid');
  if(url.pathname.startsWith('/ops-preview/')){
   const credential=req.headers.authorization;
   const role=fixedMatch(credential,'Bearer '+manager)?'manager':fixedMatch(credential,'Bearer '+reader)?'reader':null;
   if(!role)return reply(401,{code:'unauthorized'});
   if(broken)return reply(503,{code:'fixture_unavailable'});
   if(url.pathname==='/ops-preview/dashboard'&&req.method==='GET'){
    const page=Number(url.searchParams.get('page')), pages=2;
    if(!Number.isInteger(page)||page<1||page>pages)return reply(400,{code:'invalid_page'});
    const items=devices.slice((page-1)*4,page*4);
    return reply(200,{items,summary,role,page,pages});
   }
   if(req.method==='DELETE'){
    const match=/^\/ops-preview\/devices\/(LAB-[0-9]{3})$/.exec(url.pathname);
    if(!match)return reply(404,{code:'not_found'});
    if(role!=='manager')return reply(403,{code:'forbidden'});
    const row=devices.find(item=>item.id===match[1]);
    if(!row)return reply(404,{code:'not_found'});
    row.status='revoked';return reply(204);
   }
   return reply(404,{code:'not_found'});
  }
  if(req.method!=='GET'||!(url.pathname==='/'||/^\/assets\/[A-Za-z0-9_.-]+\.(js|css)$/.test(url.pathname)))
    return reply(404,{code:'not_found'});
  const relative=url.pathname==='/'?'index.html':url.pathname.slice(1);
  try{
   const data=await readFile(new URL(relative,dist));
   res.writeHead(200,{'Content-Type':relative.endsWith('.js')?'text/javascript':
     relative.endsWith('.css')?'text/css':'text/html;charset=utf-8'});
   res.end(data);
  }catch{return reply(404,{code:'not_found'});}
 });
 server.listen(0,'127.0.0.1');
 await once(server,'listening');
 return {manager,reader,origin:'http://127.0.0.1:'+server.address().port,setBroken:x=>{broken=x;},
   close:()=>new Promise(resolve=>server.close(resolve))};
}
