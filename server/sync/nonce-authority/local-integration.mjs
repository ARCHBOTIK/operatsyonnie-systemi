// Explicit opt-in local emulator test, never a cloud acceptance test.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { DynamoDBClient,CreateTableCommand,DeleteTableCommand,DescribeTableCommand } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient } from '@aws-sdk/lib-dynamodb';
import { createDynamoNonceAuthority } from './dynamodb.mjs';

const endpoint=process.env.SP056_DYNAMODB_LOCAL;
if(!/^http:\/\/127\.0\.0\.1:[0-9]{2,5}$/.test(endpoint??''))throw Error('Explicit loopback emulator endpoint required');
const name='sp056-synthetic-'+randomUUID(),region='eu-central-1';
const raw=new DynamoDBClient({endpoint,region,maxAttempts:1,credentials:{accessKeyId:'synthetic',secretAccessKey:'synthetic'}});
const doc=DynamoDBDocumentClient.from(raw);
let lose=false;const tableId=randomUUID();
const {TableDescription}=await raw.send(new CreateTableCommand({TableName:name,
  AttributeDefinitions:[{AttributeName:'id',AttributeType:'S'}],KeySchema:[{AttributeName:'id',KeyType:'HASH'}],BillingMode:'PAY_PER_REQUEST'}));
const arn=`arn:aws:dynamodb:${region}:123456789012:table/${name}`;
// Local omits AWS TableId/deletion protection. ONLY this test supplies those
// identity metadata fields. Production pin checks remain unchanged. Actual
// Get/Put, conditions, consistency and concurrent CAS use the real Java engine.
const metadata={send:async(command,options)=>{
  assert.equal(command.constructor,DescribeTableCommand);
  assert.equal(command.input.TableName,arn);
  const response=await raw.send(new DescribeTableCommand({...command.input,TableName:name}),options);
  return {Table:{...response.Table,TableArn:arn,TableId:tableId,DeletionProtectionEnabled:true}};
}};
const data={send:async(command,options)=>{
  assert.equal(command.input.TableName,arn);
  const reply=await doc.send(new command.constructor({...command.input,TableName:name}),options);
  if(lose&&command.constructor.name==='PutCommand'){lose=false;throw Error('Synthetic loss AFTER real DynamoDB commit');}
  return reply;
}};
const a=createDynamoNonceAuthority({region,tableArn:arn,tableId,client:metadata,documentClient:data});
try {
  const binding={vault:randomUUID(),epoch:1,keyId:'e'.repeat(64),budget:8},device=randomUUID();
  await a.provisionKey(binding);
  const ids=Array.from({length:6},randomUUID);
  const slots=await Promise.all(ids.map(r=>a.registerWriter(binding,device,r)));
  assert.equal(new Set(slots).size,6);
  assert.equal(await a.registerWriter(binding,device,ids[0]),slots[0]);
  const writer={...binding,writer:slots[0]};
  const parallel=await Promise.allSettled([a.advance(writer,device,0),a.advance(writer,device,0)]);
  assert.equal(parallel.filter(x=>x.status==='fulfilled').length,1);
  lose=true;await assert.rejects(a.advance(writer,device,1));
  await assert.rejects(a.advance(writer,device,1));
  const next={...binding,epoch:2,keyId:'f'.repeat(64)},operation=randomUUID();
  lose=true;await assert.rejects(a.prepareRotation(binding,next,operation,[device]));
  await assert.rejects(a.authorize(binding,device));
  await a.prepareRotation(binding,next,operation,[device]);
  await a.activateRotation(next,operation);
  const fresh=await a.registerWriter(next,device,randomUUID());
  await a.advance({...next,writer:fresh},device,0);
  await a.revokeDevice(next,device);
  await assert.rejects(a.advance({...next,writer:fresh},device,1));
  await a.retireKey(next);await assert.rejects(a.activateRotation(next,operation));
  console.log('PASS DynamoDB Local 3.3.2 real conditional writes: concurrency, clone, lost response, partial rotation, revoke, retirement');
  console.log('NOT VERIFIED: AWS TableId, deletion protection, IAM, durability, backup/restore or network policy');
}finally{await raw.send(new DeleteTableCommand({TableName:name}));raw.destroy();}
