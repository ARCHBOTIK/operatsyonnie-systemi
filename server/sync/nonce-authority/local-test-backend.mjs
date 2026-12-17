// SYNTHETIC TESTS ONLY. No AWS credentials, production imports or endpoints.
import { randomUUID } from 'node:crypto';
import { DynamoDBClient,CreateTableCommand,DeleteTableCommand,DescribeTableCommand } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient } from '@aws-sdk/lib-dynamodb';
import { createDynamoNonceAuthority } from './dynamodb.mjs';
export async function openLocalTestBackend(endpoint,pin=randomUUID()) {
  if(!/^http:\/\/127\.0\.0\.1:[0-9]{2,5}$/.test(endpoint??''))throw Error('Explicit local emulator required');
  if(!/^[a-f0-9-]{36}$/.test(pin))throw Error('Synthetic UUID pin required');
  const region='eu-central-1',tableId=pin,name='sp056-client-'+randomUUID();
  const raw=new DynamoDBClient({endpoint,region,maxAttempts:1,credentials:{accessKeyId:'synthetic',secretAccessKey:'synthetic'}});
  const doc=DynamoDBDocumentClient.from(raw),arn=`arn:aws:dynamodb:${region}:123456789012:table/${name}`;
  await raw.send(new CreateTableCommand({TableName:name,AttributeDefinitions:[{AttributeName:'id',AttributeType:'S'}],
    KeySchema:[{AttributeName:'id',KeyType:'HASH'}],BillingMode:'PAY_PER_REQUEST'}));
  const client={send:async(c,o)=>{if(c.constructor!==DescribeTableCommand||c.input.TableName!==arn)throw Error();
    const r=await raw.send(new DescribeTableCommand({...c.input,TableName:name}),o);
    // Emulator lacks this AWS metadata. Only this test adapter synthesizes it.
    return {Table:{...r.Table,TableArn:arn,TableId:tableId,DeletionProtectionEnabled:true}};}};
  let observe;
  const documentClient={send:async(c,o)=>{
    if(c.input.TableName!==arn)throw Error();
    const reply=await doc.send(new c.constructor({...c.input,TableName:name}),o);
    if(c.constructor.name==='GetCommand'&&c.input.ConsistentRead)observe?.(reply.Item);
    return reply;
  }};
  const authority=createDynamoNonceAuthority({region,tableArn:arn,tableId,client,documentClient});
  return {authority,observeReads(callback){observe=callback;},
    async close(){try{await raw.send(new DeleteTableCommand({TableName:name}));}finally{raw.destroy();}}};
}
