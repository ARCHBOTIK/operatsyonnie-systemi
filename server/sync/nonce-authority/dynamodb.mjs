import { DynamoDBClient, DescribeTableCommand } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient, GetCommand, PutCommand } from '@aws-sdk/lib-dynamodb';

const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const hex=/^[0-9a-f]{64}$/;
const uint=n=>Number.isSafeInteger(n)&&n>=1&&n<=0xffffffff;
export class NonceAuthorityUnavailable extends Error {
  constructor(){super('Safe nonce reservation unavailable');}
}
const requireSafe=value=>{if(!value)throw new NonceAuthorityUnavailable();};

// Operates only on an ALREADY independently provisioned single-region table.
// No CreateTable, restore, reset, auto-enrollment or fallback database exists.
export function createDynamoNonceAuthority({region,tableArn,tableId,client,documentClient}={}) {
  requireSafe(typeof region==='string' && /^[a-z]{2}(?:-gov)?-[a-z]+-\d$/.test(region) &&
    typeof tableArn==='string' && tableArn.startsWith(`arn:aws:dynamodb:${region}:`) &&
    /^arn:aws:dynamodb:[a-z0-9-]+:\d{12}:table\/[A-Za-z0-9_.-]+$/.test(tableArn) && uuid.test(tableId??''));
  const owned=!client;
  client ??= new DynamoDBClient({region,maxAttempts:1});
  const doc=documentClient ?? DynamoDBDocumentClient.from(client);
  const send=(target,command)=>target.send(command,{abortSignal:AbortSignal.timeout(10_000)});
  async function pin() {
    const {Table:t}=await send(client,new DescribeTableCommand({TableName:tableArn}));
    requireSafe(t?.TableArn===tableArn && t.TableId===tableId && t.TableStatus==='ACTIVE' &&
      t.DeletionProtectionEnabled===true && !t.Replicas?.length && !t.GlobalTableVersion &&
      t.KeySchema?.length===1 && t.KeySchema[0].AttributeName==='id' && t.KeySchema[0].KeyType==='HASH');
  }
  function binding(value) {
    requireSafe(value && uuid.test(value.vault??'') && uint(value.epoch) && value.epoch<=0x7fffffff &&
      hex.test(value.keyId??'') && uint(value.budget) &&
      Object.keys(value).every(k=>['vault','epoch','keyId','budget','writer'].includes(k)));
  }
  async function read(keyId) {
    const {Item}=await send(doc,new GetCommand({TableName:tableArn,Key:{id:`key:${keyId}`},ConsistentRead:true}));
    requireSafe(Item && Item.tableId===tableId && Number.isSafeInteger(Item.version) && Item.version>=1 &&
      uint(Item.budget) && Number.isSafeInteger(Item.used) && Item.used>=0 && Item.used<=Item.budget &&
      Number.isInteger(Item.nextWriter) && Item.nextWriter>=1 && Item.nextWriter<=257 &&
      Item.writers && typeof Item.writers==='object' && Array.isArray(Item.revokedDevices));
    return Item;
  }
  async function mutate(value,work,{inactive=false}={}) {
    binding(value);
    try {
      await pin();
      for(let attempt=0;attempt<8;attempt++) {
        const row=await read(value.keyId);
        requireSafe(row.vault===value.vault && row.epoch===value.epoch && row.budget===value.budget && (row.active||inactive));
        const next=structuredClone(row);
        const result=work(next);
        next.version++;
        requireSafe(Number.isSafeInteger(next.version));
        try {
          await send(doc,new PutCommand({TableName:tableArn,Item:next,
            ConditionExpression:'#v = :previous AND tableId = :pin',
            ExpressionAttributeNames:{'#v':'version'},ExpressionAttributeValues:{':previous':row.version,':pin':tableId}}));
          // A replacement during the CAS cannot release a nonce either.
          await pin();
          return result;
        } catch(error) {
          if(error.name!=='ConditionalCheckFailedException')throw error;
        }
      }
      throw new NonceAuthorityUnavailable();
    } catch {throw new NonceAuthorityUnavailable();}
  }
  return {
    authorityId:tableId,
    close(){if(owned)client.destroy();},
    // Trusted provisioning after owner/epoch verification, never from a caller's
    // self-asserted hash. Actual keyId is global: reusing a key in another epoch fails.
    async provisionKey(value) {
      binding(value);
      requireSafe(value.epoch===1);
      try {
        await pin();
        const {vault,epoch,keyId,budget}=value;
        await send(doc,new PutCommand({TableName:tableArn,Item:{id:`key:${value.keyId}`,tableId,
          vault,epoch,keyId,budget,version:1,used:0,nextWriter:1,writers:{},revokedDevices:[],active:true},
          ConditionExpression:'attribute_not_exists(id)'}));
        await pin();
      } catch {throw new NonceAuthorityUnavailable();}
    },
    // Offline trusted provisioning only, never mounted on HTTP. The old
    // authority must be isolated and the owner/ACL independently verified.
    // Install ONLY a tombstone on the newly pinned table, never copy counters,
    // authorize a device, or make the successor active here. Normal rotation
    // still has to publish envelopes and collect all authenticated receipts.
    async provisionRecovery({previousAuthorityId,authorityId,previous,next,operation,devices}) {
      binding(previous);binding(next);
      requireSafe(uuid.test(previousAuthorityId??'')&&previousAuthorityId!==tableId&&authorityId===tableId&&
        !('writer' in previous)&&!('writer' in next)&&previous.vault===next.vault&&next.epoch===previous.epoch+1&&
        next.budget===previous.budget&&next.keyId!==previous.keyId&&uuid.test(operation??'')&&
        Array.isArray(devices)&&devices.length>0&&devices.length<=256&&new Set(devices).size===devices.length&&
        devices.every(d=>uuid.test(d)));
      const successor={...next,operation,devices:[...devices].sort()};
      const item={id:`key:${previous.keyId}`,tableId,...previous,version:1,used:previous.budget,nextWriter:257,
        writers:{},revokedDevices:[],active:false,retired:true,previousAuthorityId,successor};
      try {
        await pin();
        try {
          await send(doc,new PutCommand({TableName:tableArn,Item:item,ConditionExpression:'attribute_not_exists(id)'}));
        }catch(error){
          if(error.name!=='ConditionalCheckFailedException')throw error;
          const row=await read(previous.keyId);
          requireSafe(row.retired&&!row.active&&row.previousAuthorityId===previousAuthorityId&&
            ['vault','epoch','keyId','budget'].every(k=>row[k]===previous[k])&&
            ['vault','epoch','keyId','budget','operation'].every(k=>row.successor?.[k]===successor[k])&&
            JSON.stringify(row.successor.devices)===JSON.stringify(successor.devices));
        }
        await pin();
      }catch{throw new NonceAuthorityUnavailable();}
    },
    async registerWriter(value,device,requestId) {
      requireSafe(uuid.test(device??'')&&uuid.test(requestId??''));
      return mutate(value,row=>{
        requireSafe(!row.revokedDevices.includes(device)&&(!row.allowedDevices||row.allowedDevices.includes(device)));
        const existing=Object.entries(row.writers).find(([,w])=>w.requestId===requestId);
        if(existing) {requireSafe(existing[1].device===device&&!existing[1].revoked);return Number(existing[0].slice(1));}
        requireSafe(row.nextWriter<=256);
        const slot=row.nextWriter++;
        row.writers[`w${slot}`]={device,requestId,counter:0,revoked:false};
        return slot;
      });
    },
    async advance(value,device,expectedCounter) {
      requireSafe(uuid.test(device??'')&&uint(value.writer)&&value.writer<=256&&Number.isInteger(expectedCounter)&&expectedCounter>=0&&expectedCounter<0xffffffff);
      return mutate(value,row=>{
        const writer=row.writers[`w${value.writer}`];
        requireSafe(writer && writer.device===device && !writer.revoked && !row.revokedDevices.includes(device) &&
          (!row.allowedDevices||row.allowedDevices.includes(device)) &&
          writer.counter===expectedCounter && row.used<row.budget);
        writer.counter++;
        row.used++;
        return {authorityId:tableId,...value,counter:writer.counter};
      });
    },
    async revokeDevice(value,device) {
      requireSafe(uuid.test(device??''));
      return mutate(value,row=>{
        if(!row.revokedDevices.includes(device))row.revokedDevices.push(device);
        for(const writer of Object.values(row.writers))if(writer.device===device)writer.revoked=true;
      },{inactive:true});
    },
    async allowDevice(value,device) {
      requireSafe(uuid.test(device??''));
      return mutate(value,row=>{
        requireSafe(!row.revokedDevices.includes(device));
        if(row.allowedDevices&&!row.allowedDevices.includes(device)) {
          requireSafe(row.allowedDevices.length<256);row.allowedDevices.push(device);row.allowedDevices.sort();
        }
      });
    },
    async retireKey(value) {return mutate(value,row=>{row.active=false;row.retired=true;},{inactive:true});},
    async authorize(value,device) {
      binding(value);requireSafe(uuid.test(device??''));
      try {
        await pin();const row=await read(value.keyId);
        requireSafe(row.active&&row.vault===value.vault&&row.epoch===value.epoch&&row.budget===value.budget&&
          !row.revokedDevices.includes(device)&&(!row.allowedDevices||row.allowedDevices.includes(device)));
        await pin();return true;
      }catch{throw new NonceAuthorityUnavailable();}
    },
    // The old key CAS permanently chooses ONE successor and exact recipient set.
    // A crash between old-key retirement and successor creation is recoverable;
    // it never restores the old key or resets any counters.
    async prepareRotation(previous,next,operation,devices) {
      binding(previous);binding(next);
      requireSafe(uuid.test(operation??'')&&previous.vault===next.vault&&next.epoch===previous.epoch+1&&
        next.keyId!==previous.keyId&&Array.isArray(devices)&&devices.length>0&&devices.length<=256&&
        new Set(devices).size===devices.length&&devices.every(d=>uuid.test(d)));
      const successor={...next,operation,devices:[...devices].sort()};
      await mutate(previous,row=>{
        if(row.successor)requireSafe(['vault','epoch','keyId','budget','operation'].every(k=>row.successor[k]===successor[k])&&
          JSON.stringify(row.successor.devices)===JSON.stringify(successor.devices));
        else {requireSafe(row.active);row.successor=successor;}
        row.active=false;row.retired=true;
      },{inactive:true});
      try {
        await pin();
        try {
          await send(doc,new PutCommand({TableName:tableArn,Item:{id:`key:${next.keyId}`,tableId,...next,
            version:1,used:0,nextWriter:1,writers:{},revokedDevices:[],active:false,
            predecessor:previous.keyId,operation,allowedDevices:successor.devices},ConditionExpression:'attribute_not_exists(id)'}));
        }catch(error){
          if(error.name!=='ConditionalCheckFailedException')throw error;
          const row=await read(next.keyId);
          requireSafe(row.predecessor===previous.keyId&&row.operation===operation&&row.vault===next.vault&&
            row.epoch===next.epoch&&row.budget===next.budget&&JSON.stringify(row.allowedDevices)===JSON.stringify(successor.devices));
        }
        await pin();
      }catch{throw new NonceAuthorityUnavailable();}
    },
    async activateRotation(value,operation) {
      requireSafe(uuid.test(operation??''));
      return mutate(value,row=>{requireSafe(row.operation===operation&&!row.successor&&!row.retired);row.active=true;},{inactive:true});
    },
  };
}
