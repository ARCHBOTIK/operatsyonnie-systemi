import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { openProviderProfile } from '../provider-profile.mjs';
import { openVerifiedEnrollment, receiptTranscript } from '../test-fixtures/verified-enrollment.mjs';

const origin='https://localhost:38443';
const signing=()=>generateKeyPairSync('ec',{namedCurve:'prime256v1'});
const spki=key=>key.export({type:'spki',format:'der'}).toString('base64url');
const hash=bytes=>createHash('sha256').update(bytes).digest('base64url');
const signature=(key,text)=>sign('sha256',text,{key,dsaEncoding:'ieee-p1363'}).toString('base64url');

function prepare(t) {
  const root=mkdtempSync(join(tmpdir(),'sp-preview-grant-'));
  const database=join(root,'self-hosted','grant','authority.sqlite');
  const ownerKey=signing(), receiver=signing();
  const owner={vault:randomUUID(),device:randomUUID(),publicKey:spki(ownerKey.publicKey),epoch:2};
  const escrowKey=randomBytes(32);
  const secret=randomBytes(32);
  let time=2_000_000;
  const now=()=>time;
  const profileOptions={root,provider:'self-hosted',tenant:'grant',now,pairing:{origin,owners:[owner]}};
  const grantOptions={database,owner,origin,key:escrowKey,now};
  let profile=openProviderProfile(profileOptions);
  let grants=openVerifiedEnrollment(grantOptions);
  t.after(()=>{
    grants.close();profile.close();secret.fill(0);escrowKey.fill(0);
    rmSync(root,{recursive:true,force:true});
  });

  profile.authority.registerVerifiedDevice(owner.vault,owner.device,{rights:['write','read'],keyEpoch:owner.epoch});
  const ownerToken=profile.authority.mintForVerifiedDevice(owner.vault,owner.device,{rights:['write']});
  const scope={version:2,origin,vault:owner.vault,requestId:randomUUID()};
  const publicKey=spki(receiver.publicKey);
  const recipientKey=generateKeyPairSync('x25519').publicKey.export({format:'jwk'}).x;
  const challenge=profile.authority.pair('challenge',{...scope,publicKey,recipientKey});
  function signed(purpose,device='') {
    return Buffer.from(['SecurePassword device pairing',purpose,'2',origin,scope.vault,scope.requestId,publicKey,
      recipientKey,challenge.challenge,String(challenge.expiresAt),device].join('\n'),'ascii');
  }
  profile.authority.pair('proof',{...scope,signature:signature(receiver.privateKey,signed('receiver-proof'))});
  const fingerprint=createHash('sha256').update(`SecurePassword pairing keys v2\n${publicKey}\n${recipientKey}`).digest('hex');
  const approval={...scope,fingerprint,decision:'approve',signature:signature(ownerKey.privateKey,signed('owner-approve',owner.device))};
  const staged={requestId:scope.requestId,token:ownerToken,commitment:hash(secret),packet:randomBytes(112).toString('base64url'),epoch:owner.epoch};
  function proof(nonce=secret,signer=receiver.privateKey) {
    const body={origin,vault:scope.vault,requestId:scope.requestId,epoch:owner.epoch,secret:nonce.toString('base64url')};
    return {...body,signature:signature(signer,receiptTranscript(body))};
  }
  return {
    database,owner,staged,proof,ownerKey:ownerKey.privateKey,
    approve:()=>profile.authority.pair('decision',approval,ownerToken),
    get authority(){return profile.authority;}, get grants(){return grants;},
    tick:ms=>time+=ms,
    reopen(key=escrowKey) {
      grants.close();profile.close();
      profile=openProviderProfile(profileOptions);
      grants=openVerifiedEnrollment({...grantOptions,key});
    },
  };
}

test('approved delivery needs both the receipt secret and the bound signature; exact retries survive restart',t=>{
  const f=prepare(t);
  assert.throws(()=>f.grants.stage(f.staged),{status:403});
  f.approve();
  f.grants.stage(f.staged);
  f.grants.stage(f.staged);
  assert.throws(()=>f.grants.stage({...f.staged,commitment:hash(randomBytes(32))}),{status:409});
  assert.throws(()=>f.grants.claim(f.proof(randomBytes(32))),{status:403});
  assert.throws(()=>f.grants.claim(f.proof(undefined,f.ownerKey)),{status:403});
  assert.throws(()=>f.grants.claim({...f.proof(),epoch:3}),{status:403});
  assert.equal(f.grants.issuedDevices().length,0);

  const first=f.grants.claim(f.proof());
  assert.deepEqual(first.rights,['read']);
  assert.notEqual(first.device,f.owner.device);
  assert.deepEqual(f.authority.verifyDevice(first.token),{vault:first.vault,device:first.device,keyEpoch:2,
    rights:['read'],expiresAt:first.expiresAt});
  f.reopen();
  assert.deepEqual(f.grants.claim(f.proof()),first);
  assert.deepEqual(f.grants.issuedDevices(),[first.device]);
  const db=new DatabaseSync(f.database,{readOnly:true});
  try {
    assert.equal(db.prepare('SELECT COUNT(*) AS n FROM device_credentials WHERE device=?').get(first.device).n,1);
  } finally {db.close();}

  f.reopen(randomBytes(32));
  assert.throws(()=>f.grants.claim(f.proof()),{status:403});
  f.reopen();
  assert.equal(f.authority.revokeDevice(first.vault,first.device),true);
  assert.equal(f.authority.verifyDevice(first.token),null);
  assert.throws(()=>f.grants.claim(f.proof()),{status:403});
});

test('a failure before committing the receipt rolls back the scope and credential together',t=>{
  const f=prepare(t);
  f.approve();f.grants.stage(f.staged);
  const db=new DatabaseSync(f.database);
  try {
    db.exec(`CREATE TRIGGER reject_preview_receipt BEFORE UPDATE ON preview_enrollments
      BEGIN SELECT RAISE(ABORT,'receipt fault'); END;`);
    assert.throws(()=>f.grants.claim(f.proof()),/receipt fault/);
    assert.equal(db.prepare('SELECT COUNT(*) AS n FROM scopes').get().n,1);
    assert.equal(db.prepare('SELECT COUNT(*) AS n FROM device_credentials').get().n,1);
    assert.equal(f.grants.issuedDevices().length,0);
    db.exec('DROP TRIGGER reject_preview_receipt');
    const granted=f.grants.claim(f.proof());
    assert.deepEqual(f.grants.issuedDevices(),[granted.device]);
    f.tick(120_000);
    assert.equal(f.authority.verifyDevice(granted.token),null);
    assert.throws(()=>f.grants.claim(f.proof()),{status:403});
  } finally {db.close();}
});
