import assert from 'node:assert/strict';
import {test} from 'node:test';
import {randomBytes} from 'node:crypto';
import {openSecurityAudit} from '../security-audit.mjs';

const id=n=>'00000000-0000-4000-8000-'+n.toString(16).padStart(12,'0');
const vault=id(1), other=id(2), owner={subject:id(3),device:id(4)}, outsider={subject:id(5),device:id(6)};
const DAY=86_400_000;
let base=1_000_000_000;
function setup(t,opts={}) {
  let clock=base,ownerActive=true;
  const audit=openSecurityAudit({key:randomBytes(32),retentionMs:DAY,now:()=>clock, maxEvents:10,
    canReview:(actor,scope)=>ownerActive&&actor.subject===owner.subject&&actor.device===owner.device&&[vault,other].includes(scope),...opts});
  t.after(()=>audit.close());
  return {audit,tick:delta=>clock+=delta,disable:()=>ownerActive=false};
}
const event=(scope=vault)=>({vault:scope,action:'invite_issued',outcome:'accepted',...owner});
test('allowlist strips secrets and raw IDs, even if caller supplies extra request material',t=>{
  const {audit}=setup(t);
  const secret='fixture__secret__token';
  audit.append({...event(),authorization:secret,ip:'192.0.2.1',name:'private-name',body:{secret}});
  const rows=audit.read(owner,vault);
  assert.deepEqual(Object.keys(rows[0]),['ts','action','outcome','actor','device']);
  const encoded=JSON.stringify(rows);
  for(const field of [secret,'192.0.2.1','private-name',owner.subject,owner.device,vault]) assert.ok(!encoded.includes(field));
  assert.throws(()=>audit.append({...event(),action:secret}),/unsupported/);
  audit.append({...event(),subject:secret,device:null,outcome:'denied'});
  assert.equal(audit.read(owner,vault)[0].actor,null);
});
test('only current reviewer sees records, pseudonyms differ across vaults',t=>{
  const {audit,disable}=setup(t);
  audit.append(event());
  audit.append(event(other));
  assert.notEqual(audit.read(owner,vault)[0].actor,audit.read(owner,other)[0].actor);
  assert.throws(()=>audit.read(outsider,vault),/access_denied/);
  assert.throws(()=>audit.read(owner,id(8)),/access_denied/);
  disable();
  assert.throws(()=>audit.read(owner,vault),/access_denied/);
});
test('bounded write retention and physical prune command enforce expiry at equality',t=>{
  const {audit,tick}=setup(t,{maxEvents:2});
  for(let n=0;n<3;n++) {audit.append(event());tick(1);}
  assert.deepEqual(audit.read(owner,vault).map(x=>x.ts),[base+2,base+1]);
  tick(DAY);
  assert.deepEqual(audit.read(owner,vault),[]);
  assert.equal(audit.prune(),2);
  assert.equal(audit.prune(),0);
});
