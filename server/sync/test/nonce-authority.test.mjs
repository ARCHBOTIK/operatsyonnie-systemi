import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { createServer } from 'node:http';
import { createDynamoNonceAuthority } from '../nonce-authority/dynamodb.mjs';
import { createNonceAuthorityHandler } from '../nonce-authority/handler.mjs';

// SDK-boundary unit double. Passing these tests does not establish AWS durability,
// consistency, IAM or anti-restore guarantees; a real cloud acceptance is required.
class DynamoDouble {
  tableId=randomUUID(); rows=new Map(); loseReply=false; replaceAfterWrite=false;
  arn='arn:aws:dynamodb:eu-central-1:123456789012:table/synthetic-nonce';
  async send(command) {
    const b=command.input;
    assert.equal(b.TableName,this.arn);
    if(command.constructor.name==='DescribeTableCommand')return {Table:{TableId:this.tableId,TableArn:this.arn,
      TableStatus:'ACTIVE',DeletionProtectionEnabled:true,KeySchema:[{AttributeName:'id',KeyType:'HASH'}]}};
    if(command.constructor.name==='GetCommand') {
      assert.equal(b.ConsistentRead,true);
      return {Item:structuredClone(this.rows.get(b.Key.id))};
    }
    assert.equal(command.constructor.name,'PutCommand');
    const previous=this.rows.get(b.Item.id);
    const condition=b.ConditionExpression==='attribute_not_exists(id)' ? !previous :
      previous?.version===b.ExpressionAttributeValues[':previous']&&previous?.tableId===b.ExpressionAttributeValues[':pin'];
    if(!condition)throw Object.assign(new Error('synthetic CAS conflict'),{name:'ConditionalCheckFailedException'});
    this.rows.set(b.Item.id,structuredClone(b.Item));
    if(this.replaceAfterWrite){this.replaceAfterWrite=false;this.tableId=randomUUID();}
    if(this.loseReply){this.loseReply=false;throw new Error('synthetic lost response after commit');}
    return {};
  }
}
async function setup(budget=8) {
  const service=new DynamoDouble();
  const a=createDynamoNonceAuthority({region:'eu-central-1',tableArn:service.arn,tableId:service.tableId,
    client:service,documentClient:service});
  const binding={vault:randomUUID(),epoch:1,keyId:'a'.repeat(64),budget};
  await a.provisionKey(binding);
  return {a,service,binding,device:randomUUID()};
}
test('writer registration CAS gives concurrent requests distinct slots; exact retry keeps its slot',async()=>{
  const f=await setup(),requests=Array.from({length:6},randomUUID);
  const slots=await Promise.all(requests.map(r=>f.a.registerWriter(f.binding,f.device,r)));
  assert.equal(new Set(slots).size,6);
  assert.equal(await f.a.registerWriter(f.binding,f.device,requests[0]),slots[0]);
  await assert.rejects(f.a.registerWriter(f.binding,randomUUID(),requests[0]));
});
test('profile N exhausts 256 slots without recycling a revoked writer',async()=>{
  const {a,binding,device}=await setup(),second=randomUUID(),last=randomUUID();
  assert.equal(await a.registerWriter(binding,device,randomUUID()),1);
  await a.advance({...binding,writer:1},device,0);
  await a.revokeDevice(binding,device);
  for(let i=2;i<256;i++)assert.equal(await a.registerWriter(binding,second,randomUUID()),i);
  assert.equal(await a.registerWriter(binding,second,last),256);
  for(const writer of [0,257])await assert.rejects(a.advance({...binding,writer},second,0));
  await a.advance({...binding,writer:256},second,0);
  await assert.rejects(a.registerWriter(binding,second,randomUUID()));
  assert.equal(await a.registerWriter(binding,second,last),256);
  await assert.rejects(a.advance({...binding,writer:256},second,0));
  await a.advance({...binding,writer:256},second,1);
});
test('cloned writers and concurrent reservations cannot both advance the same counter',async()=>{
  const f=await setup(),writer=await f.a.registerWriter(f.binding,f.device,randomUUID());
  const binding={...f.binding,writer};
  const results=await Promise.allSettled([f.a.advance(binding,f.device,0),f.a.advance(binding,f.device,0)]);
  assert.equal(results.filter(r=>r.status==='fulfilled').length,1);
  assert.equal(f.service.rows.get(`key:${binding.keyId}`).used,1);
  await assert.rejects(f.a.advance(binding,f.device,0));
  assert.equal((await f.a.advance(binding,f.device,1)).counter,2);
});
test('lost authority response burns a reservation; retry never guesses or releases the number',async()=>{
  const f=await setup(),writer=await f.a.registerWriter(f.binding,f.device,randomUUID());
  f.service.loseReply=true;
  await assert.rejects(f.a.advance({...f.binding,writer},f.device,0));
  await assert.rejects(f.a.advance({...f.binding,writer},f.device,0));
  assert.equal(f.service.rows.get(`key:${f.binding.keyId}`).used,1);
});
test('restored/replaced table pin is checked both before and after the conditional write',async()=>{
  const f=await setup(),writer=await f.a.registerWriter(f.binding,f.device,randomUUID());
  f.service.replaceAfterWrite=true;
  await assert.rejects(f.a.advance({...f.binding,writer},f.device,0));
  await assert.rejects(f.a.advance({...f.binding,writer},f.device,1));
});
test('aggregate budget, revocation and retired key deny new reservations and registrations',async()=>{
  const f=await setup(2),writer=await f.a.registerWriter(f.binding,f.device,randomUUID());
  const secondDevice=randomUUID(),other=await f.a.registerWriter(f.binding,secondDevice,randomUUID());
  await f.a.advance({...f.binding,writer},f.device,0);
  await f.a.advance({...f.binding,writer:other},secondDevice,0);
  await assert.rejects(f.a.advance({...f.binding,writer},f.device,1));
  await f.a.revokeDevice(f.binding,f.device);
  await assert.rejects(f.a.registerWriter(f.binding,f.device,randomUUID()));
  await f.a.retireKey(f.binding);
  await assert.rejects(f.a.advance({...f.binding,writer:other},secondDevice,1));
});
test('changing epoch while keeping the actual key commitment cannot reset the authority',async()=>{
  const f=await setup();
  await assert.rejects(f.a.provisionKey({...f.binding,epoch:2}));
  await assert.rejects(f.a.registerWriter({...f.binding,epoch:2},f.device,randomUUID()));
  await assert.rejects(f.a.provisionKey({...f.binding,epoch:2,keyId:'b'.repeat(64)}));
  const next={...f.binding,epoch:2,keyId:'b'.repeat(64)},operation=randomUUID();
  await f.a.prepareRotation(f.binding,next,operation,[f.device]);
  await assert.rejects(f.a.registerWriter(next,f.device,randomUUID()));
  await f.a.activateRotation(next,operation);
  await f.a.registerWriter(next,f.device,randomUUID());
});
test('external successor CAS survives partial rotation and prevents competing/replayed activations',async()=>{
  const f=await setup(),next={...f.binding,epoch:2,keyId:'c'.repeat(64)},operation=randomUUID();
  f.service.loseReply=true;
  await assert.rejects(f.a.prepareRotation(f.binding,next,operation,[f.device]));
  await assert.rejects(f.a.authorize(f.binding,f.device));
  await f.a.prepareRotation(f.binding,next,operation,[f.device]);
  await f.a.prepareRotation(f.binding,next,operation,[f.device]);
  await assert.rejects(f.a.prepareRotation(f.binding,{...next,keyId:'d'.repeat(64)},randomUUID(),[f.device]));
  await f.a.activateRotation(next,operation);
  await f.a.authorize(next,f.device);
  await assert.rejects(f.a.authorize(next,randomUUID()));
  await f.a.revokeDevice(next,f.device);
  await f.a.revokeDevice(next,f.device);
  await assert.rejects(f.a.authorize(next,f.device));
  await f.a.retireKey(next);await f.a.retireKey(next);
  await assert.rejects(f.a.activateRotation(next,operation));
});
test('out-of-band pin recovery only installs an immutable retired predecessor on the correct new table',async()=>{
  const f=await setup(),previous={...f.binding,epoch:5,keyId:'e'.repeat(64)};
  const next={...previous,epoch:6,keyId:'f'.repeat(64)},operation=randomUUID();
  const plan={previousAuthorityId:randomUUID(),authorityId:f.a.authorityId,previous,next,operation,devices:[f.device]};
  await assert.rejects(f.a.provisionRecovery({...plan,authorityId:randomUUID()}));
  await assert.rejects(f.a.provisionRecovery({...plan,previousAuthorityId:plan.authorityId}));
  await assert.rejects(f.a.provisionRecovery({...plan,next:{...next,keyId:previous.keyId}}));
  f.service.loseReply=true;
  await assert.rejects(f.a.provisionRecovery(plan));
  await f.a.provisionRecovery(plan);
  await assert.rejects(f.a.provisionRecovery({...plan,operation:randomUUID()}));
  await assert.rejects(f.a.authorize(previous,f.device));
  await assert.rejects(f.a.registerWriter(previous,f.device,randomUUID()));
  await assert.rejects(f.a.authorize(next,f.device));
  await assert.rejects(f.a.prepareRotation(previous,next,operation,[randomUUID()]));
  await f.a.prepareRotation(previous,next,operation,plan.devices);
  await assert.rejects(f.a.authorize(next,f.device));
  await f.a.activateRotation(next,operation);
  await f.a.authorize(next,f.device);
  await assert.rejects(f.a.authorize(previous,f.device));
});
test('nonce HTTP adapter rechecks write scope and returns only exact committed binding',async()=>{
  const f=await setup();let allow=true;
  const bearer=Buffer.alloc(32,7).toString('base64url');
  const handle=createNonceAuthorityHandler({authority:f.a,verifyDevice:()=>allow?{vault:f.binding.vault,device:f.device,
    keyEpoch:1,keyId:f.binding.keyId,keyBudget:f.binding.budget,rights:['write'],expiresAt:Date.now()+60_000}:null});
  const server=createServer(async(req,res)=>{if(!await handle(req,res)){res.writeHead(404);res.end();}});
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  const url=`http://127.0.0.1:${server.address().port}`;
  const post=(path,b)=>fetch(url+path,{method:'POST',headers:{'Content-Type':'application/json',
    'X-SecurePassword-Client-Version':'1.2.0',Authorization:`Bearer ${bearer}`},body:JSON.stringify(b)});
  try {
    const response=await post('/writers/register',{...f.binding,requestId:randomUUID()});
    assert.equal(response.status,200);const registered=await response.json();
    const request={...f.binding,writer:registered.writer,expectedCounter:0};
    const first=await post('/writers/advance',request);assert.equal(first.status,200);
    assert.deepEqual(await first.json(),{authorityId:f.a.authorityId,...f.binding,writer:registered.writer,counter:1});
    assert.equal((await post('/writers/advance',request)).status,503);
    allow=false;
    assert.equal((await post('/writers/advance',{...request,expectedCounter:1})).status,503);
    assert.equal(f.service.rows.get(`key:${f.binding.keyId}`).used,1);
    allow=true;
    assert.equal((await post('/writers/register',{...f.binding,keyId:'9'.repeat(64),requestId:randomUUID()})).status,503);
  }finally{await new Promise(resolve=>server.close(resolve));}
});
