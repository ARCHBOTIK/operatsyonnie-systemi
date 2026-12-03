import {createServer} from 'node:http';
import {createSyncHandler} from '../handler.mjs';

// Test process only: disposable SQLite, synthetic identity, loopback socket.
const [database,fault='normal']=process.argv.slice(2);
if(!process.send || !database || !['normal','before-push','after-commit','partial-pull','low-free'].includes(fault))
  process.exit(2);
const id=n=>'00000000-0000-4000-8000-'+n.toString(16).padStart(12,'0');
const vault=id(1), device=id(2);
const runtime=createSyncHandler({enabled:true,database,verifyDevice:token=>token==='fixture'?
  {vault,device,keyEpoch:1,expiresAt:9_000_000_000_000,rights:['read','write','ack']}:null,
  ...(fault==='low-free'?{getFreeBytes:()=>0}:{})});
const listener=createServer(async(req,res)=>{
  if(fault==='before-push'&&req.method==='POST') process.exit(78);
  if(fault==='after-commit'&&req.method==='POST') res.end=(buffer)=>{
    if(res.statusCode===200 && Buffer.isBuffer(buffer)) process.exit(79); // Commit completed; receipt not sent.
    return res.destroy();
  };
  if(fault==='partial-pull'&&req.method==='GET'){
    const originalEnd=res.end.bind(res);
    res.end=(buffer)=>{
      if(res.statusCode!==200 || !Buffer.isBuffer(buffer)) return originalEnd(buffer);
      res.write(buffer.subarray(0,Math.floor(buffer.length/2)));
      setTimeout(()=>res.destroy(),40);
      return res;
    };
  }
  if(!await runtime.handle(req,res)){res.writeHead(404);res.end();}
});
listener.listen(0,'127.0.0.1',()=>process.send({port:listener.address().port}));
process.on('message',message=>{
  if(message!=='stop')return;
  listener.close(()=>{runtime.close();process.exit(0);});
});
