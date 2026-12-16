import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {generateKeyPairSync,sign,webcrypto} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {exactPrivate6PNPlan,FIXED_6PN_PEER_MUTATION,FIXED_6PN_PEER_REMOVE_MUTATION} from './zephyr-v3-fly-6pn-private-contract.mjs';
import {executeExactOriginalRunPeerAdd,executeExactOriginalRunPeerRemove,createResearchOnlyPrivateFloorPeerOrchestration,createResearchOnlyPrivateWanFloorLauncher,createResearchOnlyPrivateWanFloorCleanup,createResearchOnlyPrivateWanFloorOperatorRecovery,createResearchOnlyPrivateWanFloorOperatorIdentity,createResearchOnlyPrivateWanFloorIncidentInspection,createResearchOnlyPrivateWanEmptyIncidentCleanup,handleZephyrV3FlyBroker} from './zephyr-v3-shared-fly-broker.mjs';
import {reserveOriginalRunPeerLease,createOriginalRunPeerLeaseAuthority} from './zephyr-v3-fly-wg-lease-adapter.mjs';
import {wanFloorMaterialDigest,exactWanFloorMachinePayload} from './zephyr-v3-wan-floor-machine-contract.mjs';
const here=fileURLToPath(new URL('.',import.meta.url));
const bridge=`
import sys,json,sqlite3,pathlib
p=json.load(sys.stdin)
with sqlite3.connect(p['file'],timeout=5) as db:
 db.execute('PRAGMA foreign_keys=ON')
 if p.get('init'):
  for f in ['zephyr-v3-fly-d1.sql','zephyr-v3-fly-wg-peer-lease-d1.sql','zephyr-v3-fly-wan-role-d1.sql']:
   db.executescript((pathlib.Path(p['here'])/f).read_text())
  result=None
 else:
  c=db.execute(p['sql'],p['args'])
  result=c.fetchall() if p.get('read') else {'success':True,'meta':{'changes':c.rowcount}}
print(json.dumps(result))
`;
function fixture(t,role='wan-floor'){
 const dir=mkdtempSync(join(tmpdir(),'zephyr-lease-'));
 t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const file=join(dir,'leases.sqlite');
 function call(p){
  const result=spawnSync('python3',['-c',bridge],{input:JSON.stringify({file,here,...p}),encoding:'utf8'});
  if(result.status!==0)throw Error('sqlite refused');
  return JSON.parse(result.stdout);
 }
 call({init:true});
 let clock=1000100,lost=false;
 const db={prepare(sql){return {bind(...args){return {async first(){
  const rows=call({sql,args,read:true});
  return rows.length?{lab_role:rows[0][0],state:rows[0][1],machine_id:rows[0][2],client_pubkey:rows[0][3]}:null;
 },async run(){
  const result=call({sql,args});
  if(lost){lost=false;throw Error('lost acknowledgement');}
  return result;
 }}}}}};
 const context={sourceSHA:'a'.repeat(40),runID:'701',runAttempt:'1',nonce:'b'.repeat(32)};
 const plan=exactPrivate6PNPlan(context);
 const i={...context,appName:plan.appName,network:plan.network,peerName:plan.peerName,clientPublicKey:Buffer.alloc(32,7).toString('base64')};
 const id='701-1-'+context.nonce.slice(0,16);
 const gateway=Buffer.alloc(32,9).toString('base64');
 if(role!==null)call({sql:"INSERT INTO zephyr_v3_fly_jobs (id,source_sha,run_id,attempt,nonce,app_name,state,created_ms,deadline_ms,lab_role,create_app_http,create_machine_http,machine_id) VALUES (?,?,?,?,?,?,'RUNNING',?,?,?,201,201,'1234567890abcdef')",
 args:[id,i.sourceSHA,i.runID,i.runAttempt,i.nonce,i.appName,1000000,1500000,role]});
 const opts={clock:()=>clock};
 return {i,id,gateway,db,opts,call,advance(n){clock=n;},lose(){lost=true;},
  reserve:()=>reserveOriginalRunPeerLease(db,i,opts),authority:()=>createOriginalRunPeerLeaseAuthority(db,i,opts),
  state:()=>call({sql:'SELECT state,revision FROM zephyr_v3_fly_wg_peer_leases',args:[],read:true}),
  cleanup:()=>call({sql:"UPDATE zephyr_v3_fly_jobs SET state='CLEANED' WHERE id=?",args:[id]})};
}
test('real SQLite one-shot claims, exact scope and expired active revocation',async t=>{
 const f=fixture(t);
 assert.equal(await f.reserve(),true);
 const a=f.authority(),b=f.authority();
 assert.equal(await a.confirmActive(f.i,f.gateway),false);
 assert.equal(await a.claimAdd({...f.i,clientPublicKey:Buffer.alloc(32,8).toString('base64')}),false);
 const results=await Promise.all([a.claimAdd(f.i),b.claimAdd(f.i)]);
 assert.deepEqual(results,[true,false]);
 assert.deepEqual(f.state(),[['ADD_UNCERTAIN',2]]);
 assert.equal(await b.confirmActive(f.i,f.gateway),false);
 assert.equal(await a.confirmActive(f.i,f.gateway),true);
 assert.throws(f.cleanup);
 f.advance(1900000);
 const c=f.authority();
 assert.equal(await c.claimActiveRevoke(f.i),true);
 assert.throws(f.cleanup);
 assert.equal(await b.confirmRevoked(f.i),false);
 assert.equal(await c.confirmRevoked(f.i),true);
 assert.deepEqual(f.state(),[['REVOKED',5]]);
 f.cleanup();
 assert.equal(await f.reserve(),false);
});
test('lost committed add claim is not resumable, and blocks cleanup',async t=>{
 const f=fixture(t);await f.reserve();
 const a=f.authority();f.lose();
 await assert.rejects(()=>a.claimAdd(f.i));
 assert.equal(await a.claimAdd(f.i),false);
 assert.equal(await f.authority().claimAdd(f.i),false);
 assert.equal(await a.confirmActive(f.i,f.gateway),false);
 assert.equal(await f.authority().claimActiveRevoke(f.i),false);
 assert.deepEqual(f.state(),[['ADD_UNCERTAIN',2]]);
 assert.equal(await f.authority().inspectActiveRevocation(f.i),false);
 assert.equal(await f.authority().confirmReconciledActiveRevocation(f.i),false);
 assert.throws(f.cleanup);
});
test('lost activation or remove acknowledgement cannot authorize replay',async t=>{
 const f=fixture(t);await f.reserve();
 const a=f.authority();await a.claimAdd(f.i);f.lose();
 await assert.rejects(()=>a.confirmActive(f.i,f.gateway));
 assert.deepEqual(f.state(),[['ACTIVE',3]]);
 assert.equal(await a.confirmActive(f.i,f.gateway),false);
 const b=f.authority();assert.equal(await b.claimActiveRevoke(f.i),true);f.lose();
 await assert.rejects(()=>b.confirmRevoked(f.i));
 assert.deepEqual(f.state(),[['REVOKED',5]]);
 assert.equal(await b.confirmRevoked(f.i),false);
});
test('expired reservation cannot claim add; no parent mismatch or implicit reservation',async t=>{
 const f=fixture(t);
 assert.equal(await f.authority().claimAdd(f.i),false);
 await f.reserve();f.advance(1500001);
 assert.equal(await f.authority().claimAdd(f.i),false);
 assert.deepEqual(f.state(),[['RESERVED',1]]);
 assert.throws(f.cleanup);
});

test('provider adapter with real SQL lease: exact one-shot add and remove; lost claim issues no mutation',async t=>{
 for(const lostClaim of [false,true]){
  const f=fixture(t);
  await f.reserve();
  let present=false,adds=0,removes=0;
  const org='Organization_PrivateFixture';
  const reply=(x)=>new Response(JSON.stringify(x),{status:200});
  const fetcher=async(url,opt)=>{
   if(url==='https://api.machines.dev/v1/apps?org_slug=personal')
    return reply({total_apps:1,apps:[{name:f.i.appName,network:f.i.network}]});
   assert.equal(url,'https://api.fly.io/graphql');
   const b=JSON.parse(opt.body);
   if(b.query==='query { organization(slug: "personal") { id slug paidPlan } }')
    return reply({data:{organization:{id:org,slug:'personal',paidPlan:false}}});
   if(b.query==='query { organization(slug: "personal") { id slug wireGuardPeers { totalCount nodes { name network pubkey } } } }'){
    const nodes=present?[{name:f.i.peerName,network:f.i.network,pubkey:f.i.clientPublicKey}]:[];
    return reply({data:{organization:{id:org,slug:'personal',wireGuardPeers:{totalCount:nodes.length,nodes}}}});
   }
   if(b.query===FIXED_6PN_PEER_MUTATION){
    assert.deepEqual(f.state(),[['ADD_UNCERTAIN',2]]);
    adds++;present=true;
    return reply({data:{addWireGuardPeer:{network:f.i.network,peerip:'fdaa:0:28a6:a7b:ce2:0:a:402',endpointip:'iad1.gateway.6pn.dev',pubkey:f.gateway}}});
   }
   if(b.query===FIXED_6PN_PEER_REMOVE_MUTATION){
    assert.deepEqual(f.state(),[['REVOKE_PENDING',4]]);
    removes++;present=false;
    return reply({data:{removeWireGuardPeer:{organization:{id:org,slug:'personal'}}}});
   }
   throw Error('unexpected request');
  };
  const ctx={sha:f.i.sourceSHA,run:f.i.runID,attempt:f.i.runAttempt,direct:false,networkReadOnly:false};
  const token='fixture-only';
  if(lostClaim)f.lose();
  const add=await executeExactOriginalRunPeerAdd(token,fetcher,ctx,f.i.nonce,f.i.clientPublicKey,f.authority());
  if(lostClaim){
   assert.equal(add.state,'PEER_ADD_UNCERTAIN');assert.equal(adds,0);
   assert.equal(add.parameters,undefined);assert.throws(f.cleanup);
   assert.notEqual((await executeExactOriginalRunPeerAdd(token,fetcher,ctx,f.i.nonce,f.i.clientPublicKey,f.authority())).state,'PEER_ACTIVE_CONFIRMED');
   assert.equal(adds,0);
   continue;
  }
  assert.equal(add.state,'PEER_ACTIVE_CONFIRMED');assert.equal(adds,1);
  assert.deepEqual(f.state(),[['ACTIVE',3]]);assert.throws(f.cleanup);
  const remove=await executeExactOriginalRunPeerRemove(token,fetcher,ctx,f.i.nonce,f.i.clientPublicKey,f.authority());
  assert.equal(remove.state,'PEER_REVOKED_CONFIRMED');assert.equal(removes,1);
  assert.deepEqual(f.state(),[['REVOKED',5]]);f.cleanup();
 }
});

test('private orchestration authenticates distinct signed WAN identity, uses real lease, and stays off HTTP',async t=>{
 await privateOrchestrationFixture(t,false);
});
test('read-only reconciliation of lost ACTIVE-origin removal acknowledgement never repeats mutation',async t=>{
 await privateOrchestrationFixture(t,true);
});
async function privateOrchestrationFixture(t,loseRemove){
 if(!globalThis.crypto)globalThis.crypto=webcrypto;
 const f=fixture(t);
 const pair=generateKeyPairSync('rsa',{modulusLength:2048});
 const jwk={...pair.publicKey.export({format:'jwk'}),kid:'wan-test',use:'sig',alg:'RS256'};
 const repo='the-code-learner/Zephyr-Chain',org='Organization_PrivateFixture';
 const claims={iss:'https://token.actions.githubusercontent.com',aud:'zephyr-v3-fly-floor-peer-v1',
  repository:repo,repository_id:'1014484821',repository_owner_id:'142033899',repository_visibility:'public',
  runner_environment:'github-hosted',workflow_ref:repo+'/.github/workflows/v3-fly-floor-wan.yml@refs/heads/main',
  ref:'refs/heads/main',event_name:'workflow_dispatch',sub:'repo:'+repo+':ref:refs/heads/main',
  sha:f.i.sourceSHA,run_id:f.i.runID,run_attempt:f.i.runAttempt,iat:1000,nbf:999,exp:1400};
 const b64=o=>Buffer.from(JSON.stringify(o)).toString('base64url');
 function auth(overrides={}){
  const payload=b64({alg:'RS256',kid:jwk.kid})+'.'+b64({...claims,...overrides});
  return 'Bearer '+payload+'.'+sign('RSA-SHA256',Buffer.from(payload),pair.privateKey).toString('base64url');
 }
 const body={sourceSHA:f.i.sourceSHA,runID:f.i.runID,runAttempt:f.i.runAttempt,nonce:f.i.nonce,
  client_pubkey:f.i.clientPublicKey,operation:'add'};
 const token='FlyV1 fm2_'+'a'.repeat(60);
 let present=false,adds=0,removes=0,reads=0;
 const reply=x=>new Response(JSON.stringify(x),{status:200});
 const fetcher=async(url,opt)=>{
  if(url==='https://token.actions.githubusercontent.com/.well-known/jwks')return reply({keys:[jwk]});
  reads++;
  assert.equal(opt.headers.Authorization,token);
  if(url==='https://api.machines.dev/v1/apps?org_slug=personal')
    return reply({total_apps:1,apps:[{name:f.i.appName,network:f.i.network}]});
  assert.equal(url,'https://api.fly.io/graphql');
  const q=JSON.parse(opt.body);
  if(q.query==='query { organization(slug: "personal") { id slug paidPlan } }')
    return reply({data:{organization:{id:org,slug:'personal',paidPlan:false}}});
  if(q.query==='query { organization(slug: "personal") { id slug wireGuardPeers { totalCount nodes { name network pubkey } } } }'){
    const nodes=present?[{name:f.i.peerName,network:f.i.network,pubkey:f.i.clientPublicKey}]:[];
    return reply({data:{organization:{id:org,slug:'personal',wireGuardPeers:{totalCount:nodes.length,nodes}}}});
  }
  if(q.query===FIXED_6PN_PEER_MUTATION){
    assert.deepEqual(f.state(),[['ADD_UNCERTAIN',2]]);adds++;present=true;
    return reply({data:{addWireGuardPeer:{network:f.i.network,peerip:'fdaa:0:28a6:a7b:ce2:0:a:402',endpointip:'iad1.gateway.6pn.dev',pubkey:f.gateway}}});
  }
  if(q.query===FIXED_6PN_PEER_REMOVE_MUTATION){
    assert.deepEqual(f.state(),[['REVOKE_PENDING',4]]);removes++;
    if(loseRemove)throw Error('uncertain provider removal');
    present=false;
    return reply({data:{removeWireGuardPeer:{organization:{id:org,slug:'personal'}}}});
  }
  throw Error('unexpected provider operation');
 };
 const manage=createResearchOnlyPrivateFloorPeerOrchestration({db:f.db,token,independentlyReviewedSource:f.i.sourceSHA,fetcher,...f.opts});
 for(const override of [{aud:'zephyr-v3-fly-source-smoke-v1'},{workflow_ref:repo+'/.github/workflows/v3-fly-machine-source.yml@refs/heads/main'},
    {event_name:'pull_request'},{sha:'c'.repeat(40)},{run_attempt:'2'},{exp:1000}]){
  assert.equal((await manage(auth(override),body)).state,'PEER_RPC_REFUSED');
 }
 assert.equal((await manage(auth(),{...body,network:'default'})).state,'PEER_RPC_REFUSED');
 assert.deepEqual(f.state(),[]);assert.equal(reads,0);
 const oldRoute=new Request('https://private.invalid/_zephyr/v3/fly/v1/capabilities',{
  method:'POST',headers:{authorization:auth(),'content-type':'application/json'},
  body:JSON.stringify({sourceSHA:body.sourceSHA,runID:body.runID,runAttempt:body.runAttempt,nonce:body.nonce})});
 assert.equal((await handleZephyrV3FlyBroker(oldRoute,{FLY_READONLY_TOKEN:token},{fetcher,now:f.opts.clock()})).status,401);
 const result=await manage(auth(),body);
 assert.equal(result.state,'PEER_ACTIVE_CONFIRMED');assert.equal(adds,1);
 assert.deepEqual(f.state(),[['ACTIVE',3]]);assert.throws(f.cleanup);
 assert.notEqual((await manage(auth(),body)).state,'PEER_ACTIVE_CONFIRMED');assert.equal(adds,1);
 const before=reads;
 assert.equal((await manage(auth(),{...body,operation:'reconcile-remove'})).state,'PEER_RECONCILIATION_REFUSED');
 assert.equal(reads,before);
 const remove=await manage(auth(),{...body,operation:'remove'});
 assert.equal(removes,1);
 if(loseRemove){
   assert.equal(remove.state,'PEER_REVOKE_PENDING');
   assert.deepEqual(f.state(),[['REVOKE_PENDING',4]]);
   assert.throws(f.cleanup);
   assert.equal((await manage(auth(),{...body,operation:'reconcile-remove'})).state,'PEER_REVOKE_PENDING');
   assert.throws(f.cleanup);
   // Independent inventory now shows the delayed removal completed.
   present=false;
   const result=await manage(auth(),{...body,operation:'reconcile-remove'});
   assert.equal(result.state,'PEER_REVOKED_CONFIRMED');
   assert.equal(result.reconciledReadOnly,true);
   assert.equal(removes,1);
   assert.equal((await manage(auth(),{...body,operation:'reconcile-remove'})).state,'PEER_RECONCILIATION_REFUSED');
 }else assert.equal(remove.state,'PEER_REVOKED_CONFIRMED');
 assert.deepEqual(f.state(),[['REVOKED',5]]);f.cleanup();
}

test('role is immutable; legacy parent cannot acquire a WAN peer lease',async t=>{
 const f=fixture(t,'legacy-source');
 assert.equal(await f.reserve(),false);
 assert.throws(()=>f.call({sql:"UPDATE zephyr_v3_fly_jobs SET lab_role='wan-floor' WHERE id=?",args:[f.id]}));
 const w=fixture(t);
 assert.throws(()=>w.call({sql:"UPDATE zephyr_v3_fly_jobs SET lab_role='legacy-source' WHERE id=?",args:[w.id]}));
 assert.throws(()=>w.call({sql:"DELETE FROM zephyr_v3_fly_jobs WHERE id=?",args:[w.id]}));
 assert.equal(await w.reserve(),true);
});
test('signed legacy broker cannot delete WAN parent or bypass role fence with missing DB',async t=>{
 if(!globalThis.crypto)globalThis.crypto=webcrypto;
 const pair=generateKeyPairSync('rsa',{modulusLength:2048});
 const jwk={...pair.publicKey.export({format:'jwk'}),kid:'legacy-test',use:'sig',alg:'RS256'};
 const repo='the-code-learner/Zephyr-Chain';
 for(const role of ['legacy-source','wan-floor']){
  const f=fixture(t,role);
  const claims={iss:'https://token.actions.githubusercontent.com',aud:'zephyr-v3-fly-source-smoke-v1',
   repository:repo,repository_id:'1014484821',repository_owner_id:'142033899',repository_visibility:'public',
   runner_environment:'github-hosted',workflow_ref:repo+'/.github/workflows/v3-fly-machine-source.yml@refs/heads/main',
   ref:'refs/heads/main',event_name:'workflow_dispatch',sub:'repo:'+repo+':ref:refs/heads/main',
   sha:f.i.sourceSHA,run_id:f.i.runID,run_attempt:f.i.runAttempt,iat:1000,nbf:999,exp:1400};
  const b64=o=>Buffer.from(JSON.stringify(o)).toString('base64url');
  const payload=b64({alg:'RS256',kid:jwk.kid})+'.'+b64(claims);
  const auth='Bearer '+payload+'.'+sign('RSA-SHA256',Buffer.from(payload),pair.privateKey).toString('base64url');
  const request=()=>new Request('https://private.invalid/_zephyr/v3/fly/v1/execute',{
   method:'POST',headers:{authorization:auth,'content-type':'application/json'},
   body:JSON.stringify({sourceSHA:f.i.sourceSHA,runID:f.i.runID,runAttempt:f.i.runAttempt,nonce:f.i.nonce,
     method:'DELETE',path:'/'+f.i.appName+'?force=true',body:null})});
  let deletes=0;
  const fetcher=async(url,opt)=>{
   if(url==='https://token.actions.githubusercontent.com/.well-known/jwks')
    return new Response(JSON.stringify({keys:[jwk]}),{status:200});
   assert.equal(opt.method,'DELETE');deletes++;
   return new Response('{}',{status:202});
  };
  const env={FLY_READONLY_TOKEN:'FlyV1 fm2_'+'a'.repeat(60),FLY_V3_DB:f.db,
   ZEPHYR_V3_FLOOR_PEER_RPC_ENABLED:'reviewed-source-only-v1'};
  const invoke=e=>handleZephyrV3FlyBroker(request(),e,{fetcher,now:f.opts.clock()});
  assert.equal((await invoke(env)).status,403); // RUNNING, not cleanup.
  assert.equal((await invoke({...env,FLY_V3_DB:undefined})).status,403);
  f.call({sql:"UPDATE zephyr_v3_fly_jobs SET state='CLEANUP_PENDING' WHERE id=?",args:[f.id]});
  assert.equal((await invoke(env)).status,role==='legacy-source'?200:403);
  assert.equal(deletes,role==='legacy-source'?1:0);
 }
});

test('private launch uses actual SQL exclusive parent and exact Machine readback; uncertainty burns claim',async t=>{
 if(!globalThis.crypto)globalThis.crypto=webcrypto;
 const pair=generateKeyPairSync('rsa',{modulusLength:2048});
 const jwk={...pair.publicKey.export({format:'jwk'}),kid:'wan-launch',use:'sig',alg:'RS256'};
 const repo='the-code-learner/Zephyr-Chain',org='Organization_PrivateFixture';
 for(const fault of ['none','lost-claim','lost-app','wrong-config','lost-machine','old-name-only',
   'wrong-receipt-id','opaque-receipt-id','opaque-receipt-mismatch','opaque-receipt-missing','opaque-receipt-wrong-org','opaque-receipt-wrong-network','missing-created-at','wrong-created-at','numeric-created-at-invalid','contradictory-name','http-create','shape-create','wrong-app-readback','wrong-org-readback','wrong-network-readback','absent-app-readback','missing-org-readback','missing-org-wrong-global-id','missing-org-graphql-errors','personal-alias-readback','personal-alias-wrong-id']){
  const f=fixture(t,null);
  const context={sourceSHA:f.i.sourceSHA,runID:f.i.runID,runAttempt:f.i.runAttempt,nonce:f.i.nonce};
  const material={initialB64:Buffer.from('public fixture').toString('base64'),
   historyB64:Buffer.from('{}').toString('base64'),clientPublicB64:Buffer.alloc(1952,7).toString('base64')};
  const digest=await wanFloorMaterialDigest(context,material);
  const expected=await exactWanFloorMachinePayload(context,material,{sourceSHA:context.sourceSHA,materialDigest:digest});
  const claims={iss:'https://token.actions.githubusercontent.com',aud:'zephyr-v3-fly-floor-peer-v1',
   repository:repo,repository_id:'1014484821',repository_owner_id:'142033899',repository_visibility:'public',
   runner_environment:'github-hosted',workflow_ref:repo+'/.github/workflows/v3-fly-floor-wan.yml@refs/heads/main',
   ref:'refs/heads/main',event_name:'workflow_dispatch',sub:'repo:'+repo+':ref:refs/heads/main',
   sha:context.sourceSHA,run_id:context.runID,run_attempt:context.runAttempt,iat:1000,nbf:999,exp:1400};
  const b64=o=>Buffer.from(JSON.stringify(o)).toString('base64url');
  function auth(overrides={}){
   const p=b64({alg:'RS256',kid:jwk.kid})+'.'+b64({...claims,...overrides});
   return 'Bearer '+p+'.'+sign('RSA-SHA256',Buffer.from(p),pair.privateKey).toString('base64url');
  }
  const token='FlyV1 fm2_'+'a'.repeat(60),mid='1234567890abcdef';
  let present=false,appPosts=0,machinePosts=0,providerReads=0,orgProofReads=0,aliasReads=0;
  const parent=()=>f.call({sql:'SELECT state,lab_role FROM zephyr_v3_fly_jobs',args:[],read:true});
  const reply=(x,status=200)=>new Response(JSON.stringify(x),{status});
  const fetcher=async(url,opt)=>{
   if(url==='https://token.actions.githubusercontent.com/.well-known/jwks')return reply({keys:[jwk]});
   providerReads++;assert.equal(opt.headers.Authorization,token);assert.equal(opt.redirect,'manual');
   if(url==='https://api.machines.dev/v1/apps?org_slug=personal')
    return reply({total_apps:present?1:0,apps:present?[{name:f.i.appName,network:f.i.network}]:[]});
   if(url==='https://api.fly.io/graphql'){
    const q=JSON.parse(opt.body).query;
    if(q==='query { organization(slug: "personal") { id slug paidPlan } }')
     return reply({data:{organization:{id:org,slug:'personal',paidPlan:false}}});
    if(q==='query($name: String!) { app(name: $name) { name organization { id slug } } }'){
     orgProofReads++;assert.deepEqual(JSON.parse(opt.body).variables,{name:f.i.appName});
     const data={app:{name:f.i.appName,organization:{id:fault==='missing-org-wrong-global-id'?'Organization_Other':org,slug:'personal'}}};
     return reply(fault==='missing-org-graphql-errors'?{data,errors:[{message:'private'}]}:{data});
    }
    if(q==='query($name: String!) { organization(slug: "personal") { id slug rawSlug type internalNumericId } app(name: $name) { name organization { id slug rawSlug type internalNumericId } } }'){
     aliasReads++;assert.deepEqual(JSON.parse(opt.body).variables,{name:f.i.appName});
     const personal={id:org,slug:'personal',rawSlug:'fixture-owner',type:'PERSONAL',internalNumericId:'123'};
     return reply({data:{organization:personal,app:{name:f.i.appName,organization:{...personal,id:fault==='personal-alias-wrong-id'?'Organization_Other':org}}}});
    }
    assert.equal(q,'query { organization(slug: "personal") { id slug wireGuardPeers { totalCount nodes { name network pubkey } } } }');
    return reply({data:{organization:{id:org,slug:'personal',wireGuardPeers:{totalCount:0,nodes:[]}}}});
   }
   if(url==='https://api.machines.dev/v1/apps'&&opt.method==='POST'){
    assert.deepEqual(parent(),[['CREATING_APP','wan-floor']]);appPosts++;present=true;
    assert.deepEqual(JSON.parse(opt.body),{name:f.i.appName,org_slug:'personal',network:f.i.network});
    if(fault==='lost-app')throw Error('lost app response');
    const receipt={id:f.i.appName,created_at:1000100};
    if(fault==='old-name-only')return reply({name:f.i.appName},201);
    if(fault==='http-create')return reply({message:'private'},403);
    if(fault==='shape-create')return reply([],201);
    if(fault==='numeric-created-at-invalid')receipt.created_at=0;
    if(fault==='wrong-receipt-id')receipt.id='another-app';
    if(fault.startsWith('opaque-receipt'))receipt.id='z4k69dxd8r31p5mx';
    if(fault==='missing-created-at')delete receipt.created_at;
    if(fault==='wrong-created-at')receipt.created_at='1000100';
    if(fault==='contradictory-name')receipt.name='another-app';
    return reply(receipt,201);
   }
   if(url==='https://api.machines.dev/v1/apps/'+f.i.appName&&opt.method==='GET'){
    assert.deepEqual(parent(),[['CREATING_APP','wan-floor']]);
    if(fault==='absent-app-readback')return reply({},404);
    return reply({name:fault==='wrong-app-readback'?'another-app':f.i.appName,
      ...(fault.startsWith('opaque-receipt')&&fault!=='opaque-receipt-missing'?{id:fault==='opaque-receipt-mismatch'?'jlyv9r5d56v18xrg':'z4k69dxd8r31p5mx'}:{}),
      ...(fault.startsWith('missing-org')?{}:{organization:{slug:['wrong-org-readback','opaque-receipt-wrong-org'].includes(fault)?'another-org':fault.startsWith('personal-alias')?'fixture-owner':'personal'}}),
      network:['wrong-network-readback','opaque-receipt-wrong-network'].includes(fault)?'default':f.i.network});
   }
   const base='https://api.machines.dev/v1/apps/'+f.i.appName+'/machines';
   if(url===base&&opt.method==='POST'){
    assert.deepEqual(parent(),[['APP_CREATED','wan-floor']]);machinePosts++;
    assert.deepEqual(JSON.parse(opt.body),expected);
    if(fault==='lost-machine')throw Error('lost machine response');
    return reply({id:mid},201);
   }
   assert.equal(url,base+'/'+mid);assert.equal(opt.method,'GET');
   const config=structuredClone(expected.config);
   if(fault==='wrong-config')config.services=[{protocol:'tcp',internal_port:19473}];
   return reply({id:mid,name:expected.name,region:expected.region,state:'started',config});
  };
  const launch=createResearchOnlyPrivateWanFloorLauncher({db:f.db,token,independentlyReviewedSource:context.sourceSHA,
   independentlyReviewedMaterialDigest:digest,fetcher,...f.opts});
  const body={...context,material};
  assert.equal((await launch(auth({aud:'zephyr-v3-fly-source-smoke-v1'}),body)).state,'WAN_LAUNCH_REFUSED');
  assert.equal((await launch(auth(),{...body,material:{...material,historyB64:'YQ=='}})).state,'WAN_LAUNCH_REFUSED');
  assert.equal(providerReads,0);assert.deepEqual(parent(),[]);
  if(fault==='lost-claim')f.lose();
  const result=await launch(auth(),body);
  const good=['none','missing-org-readback','personal-alias-readback','opaque-receipt-id'].includes(fault);
  assert.equal(result.state,good?'WAN_MACHINE_CONFIG_CONFIRMED':'WAN_LAUNCH_UNCERTAIN');
  const expectedReason={
   'lost-claim':'CLAIM_UNVERIFIED','lost-app':'APP_CREATE_REQUEST_UNVERIFIED',
   'old-name-only':'APP_CREATE_ID_MISSING','wrong-receipt-id':'APP_CREATE_ID_OTHER',
   'opaque-receipt-mismatch':'APP_READBACK_UNVERIFIED','opaque-receipt-missing':'APP_READBACK_UNVERIFIED',
   'opaque-receipt-wrong-org':'APP_ORG_UNVERIFIED','opaque-receipt-wrong-network':'APP_NETWORK_UNVERIFIED',
   'missing-created-at':'APP_CREATE_TIMESTAMP_MISSING','wrong-created-at':'APP_CREATE_TIMESTAMP_STRING',
   'numeric-created-at-invalid':'APP_CREATE_TIMESTAMP_OTHER','contradictory-name':'APP_CREATE_NAME_CONFLICT',
   'http-create':'APP_CREATE_HTTP_UNVERIFIED','shape-create':'APP_CREATE_RECEIPT_SHAPE',
   'wrong-app-readback':'APP_READBACK_UNVERIFIED','absent-app-readback':'APP_READBACK_UNVERIFIED',
   'wrong-org-readback':'APP_ORG_UNVERIFIED','missing-org-wrong-global-id':'APP_ORG_UNVERIFIED',
   'missing-org-graphql-errors':'APP_ORG_UNVERIFIED','personal-alias-wrong-id':'APP_ORG_UNVERIFIED',
   'wrong-network-readback':'APP_NETWORK_UNVERIFIED','lost-machine':'MACHINE_CREATE_UNVERIFIED',
   'wrong-config':'MACHINE_READBACK_UNVERIFIED'};
  assert.equal(result.reason,expectedReason[fault],fault);
  assert.equal(appPosts,fault==='lost-claim'?0:1);
  assert.equal(machinePosts,good||['wrong-config','lost-machine'].includes(fault)?1:0);
  assert.deepEqual(parent(),[[good?'RUNNING':['wrong-config','lost-machine'].includes(fault)?'APP_CREATED':'CREATING_APP','wan-floor']]);
  assert.equal(result.actualTunnelVerified,false);
  assert.equal(result.executedBFTFinalityVerified,false);
  assert.equal(orgProofReads,fault.startsWith('missing-org')||fault.startsWith('personal-alias')||['wrong-org-readback','opaque-receipt-wrong-org'].includes(fault)?1:0);
  assert.equal(aliasReads,fault.startsWith('personal-alias')||['wrong-org-readback','opaque-receipt-wrong-org'].includes(fault)?1:0);
  assert.equal(await f.reserve(),good);
  const counts=[appPosts,machinePosts];
  assert.notEqual((await launch(auth(),body)).state,'WAN_MACHINE_CONFIG_CONFIRMED');
  assert.deepEqual([appPosts,machinePosts],counts);
 }
});

test('WAN cleanup is one-shot, exact original app only; uncertain deletion reconciles read-only',async t=>{
 if(!globalThis.crypto)globalThis.crypto=webcrypto;
 const pair=generateKeyPairSync('rsa',{modulusLength:2048});
 const jwk={...pair.publicKey.export({format:'jwk'}),kid:'wan-cleanup',use:'sig',alg:'RS256'};
 const repo='the-code-learner/Zephyr-Chain',org='Organization_PrivateFixture';
 for(const fault of ['none','lost-delete','lost-claim','foreign-machine','active-peer','uncertain-launch','reserve-race','completed-lease-race']){
  const f=fixture(t);
  const claims={iss:'https://token.actions.githubusercontent.com',aud:'zephyr-v3-fly-floor-peer-v1',
   repository:repo,repository_id:'1014484821',repository_owner_id:'142033899',repository_visibility:'public',
   runner_environment:'github-hosted',workflow_ref:repo+'/.github/workflows/v3-fly-floor-wan.yml@refs/heads/main',
   ref:'refs/heads/main',event_name:'workflow_dispatch',sub:'repo:'+repo+':ref:refs/heads/main',
   sha:f.i.sourceSHA,run_id:f.i.runID,run_attempt:f.i.runAttempt,iat:1000,nbf:999,exp:1400};
  const b64=o=>Buffer.from(JSON.stringify(o)).toString('base64url');
  function auth(overrides={}){
   const p=b64({alg:'RS256',kid:jwk.kid})+'.'+b64({...claims,...overrides});
   return 'Bearer '+p+'.'+sign('RSA-SHA256',Buffer.from(p),pair.privateKey).toString('base64url');
  }
  const body={sourceSHA:f.i.sourceSHA,runID:f.i.runID,runAttempt:f.i.runAttempt,nonce:f.i.nonce,operation:'cleanup'};
  const token='FlyV1 fm2_'+'a'.repeat(60),mid='1234567890abcdef';
  const base='https://api.machines.dev/v1/apps/'+f.i.appName;
  let present=true,deletes=0,reads=0;
  const parent=()=>f.call({sql:'SELECT state,lab_role FROM zephyr_v3_fly_jobs',args:[],read:true});
  if(fault==='active-peer'||fault==='none'||fault==='lost-delete'){
   await f.reserve();const a=f.authority();await a.claimAdd(f.i);await a.confirmActive(f.i,f.gateway);
   if(fault!=='active-peer'){await a.claimActiveRevoke(f.i);await a.confirmRevoked(f.i);}
  }
  if(fault==='uncertain-launch')f.call({sql:"UPDATE zephyr_v3_fly_jobs SET state='APP_CREATED' WHERE id=?",args:[f.id]});
  const reply=(x,status=200)=>new Response(JSON.stringify(x),{status});
  const fetcher=async(url,opt)=>{
   if(url==='https://token.actions.githubusercontent.com/.well-known/jwks')return reply({keys:[jwk]});
   reads++;assert.equal(opt.headers.Authorization,token);assert.equal(opt.redirect,'manual');
   if(url==='https://api.machines.dev/v1/apps?org_slug=personal')
    return reply({total_apps:present?1:0,apps:present?[{name:f.i.appName,network:f.i.network}]:[]});
   if(url==='https://api.fly.io/graphql'){
    const q=JSON.parse(opt.body).query;
    if(q==='query { organization(slug: "personal") { id slug paidPlan } }')
     return reply({data:{organization:{id:org,slug:'personal',paidPlan:false}}});
    assert.equal(q,'query { organization(slug: "personal") { id slug wireGuardPeers { totalCount nodes { name network pubkey } } } }');
    return reply({data:{organization:{id:org,slug:'personal',wireGuardPeers:{totalCount:0,nodes:[]}}}});
   }
   if(url===base+'/machines'){
    assert.equal(opt.method,'GET');
    if(fault==='reserve-race'||fault==='completed-lease-race'){
      assert.equal(await f.reserve(),true);
      if(fault==='completed-lease-race'){
        const a=f.authority();
        assert.equal(await a.claimAdd(f.i),true);
        assert.equal(await a.confirmActive(f.i,f.gateway),true);
        assert.equal(await a.claimActiveRevoke(f.i),true);
        assert.equal(await a.confirmRevoked(f.i),true);
      }
    }
    return reply(fault==='foreign-machine'?[{id:mid},{id:'abcdef1234567890'}]:[{id:mid}]);
   }
   if(url===base+'?force=true'){
    assert.equal(opt.method,'DELETE');assert.deepEqual(parent(),[['CLEANUP_PENDING','wan-floor']]);
    assert.equal(await f.reserve(),false);deletes++;
    if(fault==='lost-delete')throw Error('uncertain deletion');
    present=false;return new Response(null,{status:204});
   }
   assert.equal(url,base);assert.equal(opt.method,'GET');
   return reply(present?{name:f.i.appName}:{},present?200:404);
  };
  const clean=createResearchOnlyPrivateWanFloorCleanup({db:f.db,token,independentlyReviewedSource:f.i.sourceSHA,fetcher,...f.opts});
  assert.equal((await clean(auth({aud:'zephyr-v3-fly-source-smoke-v1'}),body)).state,'WAN_CLEANUP_REFUSED');
  assert.equal(reads,0);
  assert.equal((await clean(auth(),{...body,operation:'reconcile-cleanup'})).state,'WAN_CLEANUP_REFUSED');
  if(fault==='lost-claim')f.lose();
  const result=await clean(auth(),body);
  if(fault==='none'){
    assert.equal(result.state,'WAN_CLEANED_CONFIRMED');assert.equal(deletes,1);
    assert.deepEqual(parent(),[['CLEANED','wan-floor']]);
  }else if(['lost-delete','lost-claim'].includes(fault)){
    assert.equal(result.state,'WAN_CLEANUP_PENDING');
    assert.equal(deletes,fault==='lost-delete'?1:0);
    assert.deepEqual(parent(),[['CLEANUP_PENDING','wan-floor']]);
    assert.equal((await clean(auth(),body)).state,'WAN_CLEANUP_REFUSED');
    assert.equal((await clean(auth(),{...body,operation:'reconcile-cleanup'})).state,'WAN_CLEANUP_PENDING');
    if(fault==='lost-delete'){
      present=false;
      assert.equal((await clean(auth(),{...body,operation:'reconcile-cleanup'})).state,'WAN_CLEANED_CONFIRMED');
      assert.deepEqual(parent(),[['CLEANED','wan-floor']]);assert.equal(deletes,1);
    }
  }else{
    assert.equal(result.state,['reserve-race','completed-lease-race'].includes(fault)?'WAN_CLEANUP_PENDING':'WAN_CLEANUP_REFUSED');
    assert.equal(deletes,0);
    assert.deepEqual(parent(),[[fault==='uncertain-launch'?'APP_CREATED':'RUNNING','wan-floor']]);
  }
 }
});

test('operator recovery is pinned to one expired run; only prior positive cleanup fence releases',async t=>{
 for(const mode of ['pending','creating','uncertain','app-created','running','live','legacy','wrong-pin',
   'active-peer','revoked-key-present','present','wrong-network','partial-apps','partial-peers',
   'changed-state','lost-cas','caller-target','invalid-pin']){
  const f=fixture(t,mode==='legacy'?'legacy-source':'wan-floor');
  const initial=mode==='creating'?'CREATING_APP':mode==='uncertain'?'CREATE_APP_UNCERTAIN':
    mode==='app-created'?'APP_CREATED':mode==='running'||mode==='active-peer'||mode==='revoked-key-present'?'RUNNING':'CLEANUP_PENDING';
  if(mode==='active-peer'||mode==='revoked-key-present'){
   await f.reserve();const a=f.authority();await a.claimAdd(f.i);await a.confirmActive(f.i,f.gateway);
   if(mode==='revoked-key-present'){await a.claimActiveRevoke(f.i);await a.confirmRevoked(f.i);}
  }
  if(['CREATING_APP','CREATE_APP_UNCERTAIN','APP_CREATED'].includes(initial)){
   f.call({sql:"UPDATE zephyr_v3_fly_jobs SET state=?,create_app_http=?,create_machine_http=NULL,machine_id=NULL WHERE id=?",
    args:[initial,initial==='APP_CREATED'?201:null,f.id]});
  }else if(initial!=='RUNNING')f.call({sql:"UPDATE zephyr_v3_fly_jobs SET state=? WHERE id=?",args:[initial,f.id]});
  if(mode!=='live')f.advance(1900000);
  const pin={sourceSHA:f.i.sourceSHA,runID:f.i.runID,runAttempt:f.i.runAttempt,nonce:f.i.nonce};
  if(mode==='wrong-pin')pin.nonce='c'.repeat(32);
  if(mode==='invalid-pin')pin.sourceSHA='0'.repeat(40);
  const token='FlyV1 fm2_'+'a'.repeat(60),org='Organization_PrivateFixture';
  const base='https://api.machines.dev/v1/apps/'+f.i.appName;
  let reads=0;
  const reply=(x,status=200)=>new Response(JSON.stringify(x),{status});
  const fetcher=async(url,opt)=>{
   reads++;assert.equal(opt.headers.Authorization,token);assert.equal(opt.redirect,'manual');
   if(url==='https://api.fly.io/graphql'){
    assert.equal(opt.method,'POST');
    const q=JSON.parse(opt.body).query;
    if(q==='query { organization(slug: "personal") { id slug paidPlan } }')
      return reply({data:{organization:{id:org,slug:'personal',paidPlan:false}}});
    assert.equal(q,'query { organization(slug: "personal") { id slug wireGuardPeers { totalCount nodes { name network pubkey } } } }');
    if(mode==='changed-state')f.call({sql:"UPDATE zephyr_v3_fly_jobs SET state='CLEANED' WHERE id=?",args:[f.id]});
    const nodes=mode==='revoked-key-present'?[{name:'renamed-peer',network:'foreign-net',pubkey:f.i.clientPublicKey}]:[];
    return reply({data:{organization:{id:org,slug:'personal',wireGuardPeers:{totalCount:mode==='partial-peers'?1:nodes.length,nodes}}}});
   }
   assert.equal(opt.method,'GET');
   if(url==='https://api.machines.dev/v1/apps?org_slug=personal'){
    const apps=mode==='present'?[{name:f.i.appName,network:f.i.network}]:
      mode==='wrong-network'?[{name:f.i.appName,network:'default'}]:[];
    return reply({total_apps:mode==='partial-apps'?1:apps.length,apps});
   }
   assert.equal(url,base);
   return reply(mode==='present'?{name:f.i.appName}:{},mode==='present'?200:404);
  };
  const make=()=>createResearchOnlyPrivateWanFloorOperatorRecovery({db:f.db,token,independentlyPinnedContext:pin,fetcher,...f.opts});
  if(mode==='invalid-pin'){assert.throws(make);assert.equal(reads,0);continue;}
  const recover=make();
  if(mode==='lost-cas')f.lose();
  const result=await (mode==='caller-target'?recover({nonce:f.i.nonce}):recover());
  const noReads=['live','legacy','wrong-pin','active-peer','caller-target'];
  const expected=noReads.includes(mode)?'WAN_OPERATOR_REFUSED':mode==='pending'?'WAN_OPERATOR_CLEANED_CONFIRMED':
    ['creating','uncertain','app-created','running'].includes(mode)?'WAN_OPERATOR_ABSENCE_UNRESOLVED':
    mode==='present'?'WAN_OPERATOR_APP_PRESENT_UNRESOLVED':'WAN_OPERATOR_UNVERIFIED';
  assert.equal(result.state,expected,mode);
  assert.equal(result.actualTunnelVerified,false);
  assert.equal(result.executedBFTFinalityVerified,false);
  assert.equal(result.mainnetAuthorized,false);
  assert.equal('machine_id' in result,false);
  assert.equal('appName' in result,false);
  if(noReads.includes(mode))assert.equal(reads,0);
  const cleaned=['pending','lost-cas','changed-state'].includes(mode);
  assert.deepEqual(f.call({sql:'SELECT state FROM zephyr_v3_fly_jobs',args:[],read:true}),[[cleaned?'CLEANED':initial]],mode);
  if(['pending','lost-cas'].includes(mode))assert.equal((await recover()).state,'WAN_OPERATOR_REFUSED');
 }
});

test('operator public identity exact machine, fixed public exec and fail-closed readback',async t=>{
 if(!globalThis.crypto)globalThis.crypto=webcrypto;
 const org='Organization_PrivateFixture',mid='1234567890abcdef',ip='fdaa:1:2::3';
 for(const fault of ['none','wrong-ip','extra-field','duplicate-field','bad-exit','wrong-instance','wrong-config','foreign-machine','expired','peer','extra-arg','lost-exec']){
  const f=fixture(t);
  const context={sourceSHA:f.i.sourceSHA,runID:f.i.runID,runAttempt:f.i.runAttempt,nonce:f.i.nonce};
  const material={initialB64:'YQ==',historyB64:'e30=',clientPublicB64:Buffer.alloc(1952,7).toString('base64')};
  const digest=await wanFloorMaterialDigest(context,material);
  const expected=await exactWanFloorMachinePayload(context,material,{sourceSHA:context.sourceSHA,materialDigest:digest});
  const token='FlyV1 fm2_'+'a'.repeat(60),base='https://api.machines.dev/v1/apps/'+f.i.appName+'/machines';
  const pem='-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n';
  const identity={address:'['+ip+']:19473',responderPublicB64:Buffer.alloc(1952,9).toString('base64'),certificatePEMB64:Buffer.from(pem).toString('base64')};
  let execs=0,gets=0;
  if(fault==='expired')f.advance(1600000);
  if(fault==='peer')assert.equal(await f.reserve(),true);
  const reply=(obj,status=200)=>new Response(JSON.stringify(obj),{status});
  const fetcher=async(url,opt)=>{
   assert.equal(opt.headers.Authorization,token);
   if(url==='https://api.machines.dev/v1/apps?org_slug=personal')return reply({total_apps:1,apps:[{name:f.i.appName,network:f.i.network}]});
   if(url==='https://api.fly.io/graphql'){
    const q=JSON.parse(opt.body).query;
    if(q==='query { organization(slug: "personal") { id slug paidPlan } }')return reply({data:{organization:{id:org,slug:'personal',paidPlan:false}}});
    return reply({data:{organization:{id:org,slug:'personal',wireGuardPeers:{totalCount:0,nodes:[]}}}});
   }
   if(url===base&&opt.method==='GET')return reply(fault==='foreign-machine'?[{id:mid},{id:'deadbeef12345678'}]:[{id:mid}]);
   if(url===base+'/'+mid&&opt.method==='GET'){
    gets++;
    const config=structuredClone(expected.config);
    if(fault==='wrong-config')config.services=[{protocol:'tcp'}];
    return reply({id:mid,name:expected.name,region:expected.region,state:'started',config,private_ip:ip,
     instance_id:fault==='wrong-instance'&&gets===2?'B'.repeat(26):'A'.repeat(26)});
   }
   assert.equal(url,base+'/'+mid+'/exec');assert.equal(opt.method,'POST');execs++;
   assert.deepEqual(JSON.parse(opt.body),{command:['/bin/cat','/tmp/zephyr-floor-state/public-enrollment.json'],timeout:6});
   if(fault==='lost-exec')throw Error('lost exec response');
   const data={...identity};
   if(fault==='wrong-ip')data.address='[fdaa:1:2::4]:19473';
   if(fault==='extra-field')data.seed='must not escape';
   const canonical=JSON.stringify(data);
   const stdout=(fault==='duplicate-field'?'{"address":"bad",'+canonical.slice(1):canonical)+'\n';
   return reply({stdout,stderr:'',exit_code:fault==='bad-exit'?1:0,exit_signal:0});
  };
  const observe=createResearchOnlyPrivateWanFloorOperatorIdentity({db:f.db,token,independentlyPinnedContext:context,
   independentlyReviewedMaterialDigest:digest,fetcher,clock:f.opts.clock});
  const result=await observe(...(fault==='extra-arg'?[{path:'/etc/passwd'}]:[]));
  if(fault==='none'){
   assert.equal(result.state,'WAN_OPERATOR_PUBLIC_IDENTITY_OBSERVED');
   assert.equal(result.scope.Address,identity.address);assert.equal(result.responderPublicB64,identity.responderPublicB64);
   assert.equal(result.certificatePEMB64,identity.certificatePEMB64);assert.equal(result.guestReadyVerified,false);
  }else{
   assert.notEqual(result.state,'WAN_OPERATOR_PUBLIC_IDENTITY_OBSERVED');
   assert.equal(result.responderPublicB64,undefined);assert.equal(result.scope,undefined);
  }
  assert.equal(execs,['expired','peer','extra-arg','wrong-config','foreign-machine'].includes(fault)?0:1,fault);
  assert.equal(result.mainnetAuthorized,false);
 }
});

test('operator incident inspection is exact read-only, before or after expiry, never releases uncertain creation',async t=>{
 for(const mode of ['absent','present-empty','present-machine','wrong-network','partial','changed','extra-arg','wrong-pin','peer']){
  const f=fixture(t);
  if(mode==='peer')assert.equal(await f.reserve(),true);
  else f.call({sql:"UPDATE zephyr_v3_fly_jobs SET state='CREATING_APP',create_app_http=NULL,create_machine_http=NULL,machine_id=NULL WHERE id=?",args:[f.id]});
  const context={sourceSHA:f.i.sourceSHA,runID:f.i.runID,runAttempt:f.i.runAttempt,nonce:mode==='wrong-pin'?'c'.repeat(32):f.i.nonce};
  const token='FlyV1 fm2_'+'a'.repeat(60),org='Organization_PrivateFixture',base='https://api.machines.dev/v1/apps/'+f.i.appName;
  let reads=0,appReads=0;
  const present=mode.startsWith('present')||mode==='wrong-network'||mode==='changed';
  const reply=(x,status=200)=>new Response(JSON.stringify(x),{status});
  const fetcher=async(url,opt)=>{
   reads++;assert.equal(opt.headers.Authorization,token);assert.equal(opt.redirect,'manual');
   if(url==='https://api.fly.io/graphql'){
    assert.equal(opt.method,'POST');
    const q=JSON.parse(opt.body).query;
    if(q==='query { organization(slug: "personal") { id slug paidPlan } }')
      return reply({data:{organization:{id:org,slug:'personal',paidPlan:false}}});
    assert.equal(q,'query { organization(slug: "personal") { id slug wireGuardPeers { totalCount nodes { name network pubkey } } } }');
    return reply({data:{organization:{id:org,slug:'personal',wireGuardPeers:{totalCount:0,nodes:[]}}}});
   }
   assert.equal(opt.method,'GET');
   if(url==='https://api.machines.dev/v1/apps?org_slug=personal'){
    const apps=present?[{name:f.i.appName,network:mode==='wrong-network'?'default':f.i.network}]:[];
    return reply({total_apps:mode==='partial'?1:apps.length,apps});
   }
   if(url===base+'/machines')return reply(mode==='present-machine'?[{id:'1234567890abcdef',config:{secret:'do not expose'}}]:[]);
   assert.equal(url,base);appReads++;
   return reply(present&&!(mode==='changed'&&appReads===2)?{name:f.i.appName}:{},present&&!(mode==='changed'&&appReads===2)?200:404);
  };
  const before=f.call({sql:'SELECT state,create_app_http,create_machine_http,machine_id FROM zephyr_v3_fly_jobs',args:[],read:true});
  const inspect=createResearchOnlyPrivateWanFloorIncidentInspection({db:f.db,token,independentlyPinnedContext:context,fetcher,...f.opts});
  const result=await inspect(...(mode==='extra-arg'?[{appName:f.i.appName}]:[]));
  const ok=['absent','present-empty','present-machine'].includes(mode);
  assert.equal(result.state,ok?(mode==='absent'?'WAN_INCIDENT_APP_ABSENT_SNAPSHOT':'WAN_INCIDENT_APP_PRESENT_SNAPSHOT'):
    ['extra-arg','wrong-pin','peer'].includes(mode)?'WAN_INCIDENT_INSPECTION_REFUSED':'WAN_INCIDENT_INSPECTION_UNVERIFIED',mode);
  if(ok){assert.equal(result.machineCount,mode==='present-machine'?1:0);assert.equal(result.cleanupVerified,false);assert.equal(result.administrativeFenceRetained,true);}
  if(['extra-arg','wrong-pin','peer'].includes(mode))assert.equal(reads,0);
  assert.equal(result.mainnetAuthorized,false);
  assert.equal(JSON.stringify(result).includes('secret'),false);
  assert.deepEqual(f.call({sql:'SELECT state,create_app_http,create_machine_http,machine_id FROM zephyr_v3_fly_jobs',args:[],read:true}),before);
 }
});

test('expired empty incident cleanup never force deletes or retries; exact app, empty inventories and CAS required',async t=>{
 for(const mode of ['none','live','wrong-pin','extra-arg','wrong-org','wrong-network','machine','volume','pagination','peer','absent','lost-claim','lost-delete','delayed-delete','absent-before-claim',
  'missing-org','empty-org','null-org','malformed-org','missing-org-wrong-id','missing-org-wrong-name','missing-org-wrong-slug','missing-org-errors','missing-org-http','string-org','wrong-org-volume','wrong-org-network','alias-ok','alias-numeric-ok','alias-wrong-id',
  'alias-wrong-type','alias-wrong-raw','alias-wrong-numeric','alias-rest-numeric','alias-wrong-name','alias-errors','alias-http']){
  const f=fixture(t);
  if(mode==='peer')assert.equal(await f.reserve(),true);
  else f.call({sql:"UPDATE zephyr_v3_fly_jobs SET state='CREATING_APP',create_app_http=NULL,create_machine_http=NULL,machine_id=NULL,machine_state=NULL,checked_ms=NULL WHERE id=?",args:[f.id]});
  if(mode!=='live')f.advance(1900000);
  const context={sourceSHA:f.i.sourceSHA,runID:f.i.runID,runAttempt:f.i.runAttempt,nonce:mode==='wrong-pin'?'c'.repeat(32):f.i.nonce};
  const token='FlyV1 fm2_'+'a'.repeat(60),org='Organization_PrivateFixture',base='https://api.machines.dev/v1/apps/'+f.i.appName;
  let present=!['absent','absent-before-claim'].includes(mode),deletes=0,reads=0,orgProofReads=0,aliasReads=0;
  const parent=()=>f.call({sql:'SELECT state,create_app_http,create_machine_http,machine_id,cleanup_http FROM zephyr_v3_fly_jobs',args:[],read:true});
  const reply=(x,status=200,headers={})=>new Response(JSON.stringify(x),{status,headers});
  const fetcher=async(url,opt)=>{
   reads++;assert.equal(opt.headers.Authorization,token);assert.equal(opt.redirect,'manual');
   if(url==='https://api.fly.io/graphql'){
    assert.equal(opt.method,'POST');const q=JSON.parse(opt.body).query;
    if(q==='query { organization(slug: "personal") { id slug paidPlan } }')return reply({data:{organization:{id:org,slug:'personal',paidPlan:false}}});
    if(q==='query($name: String!) { app(name: $name) { name organization { id slug } } }'){
      orgProofReads++;assert.deepEqual(JSON.parse(opt.body).variables,{name:f.i.appName});
      const data={app:{name:mode==='missing-org-wrong-name'?'other':f.i.appName,
        organization:{id:mode==='missing-org-wrong-id'?'Organization_Other':org,slug:mode==='missing-org-wrong-slug'?'other':'personal'}}};
      return reply(mode==='missing-org-errors'?{data,errors:[{message:'private'}]}:{data},mode==='missing-org-http'?403:200);
    }
    if(q==='query($name: String!) { organization(slug: "personal") { id slug rawSlug type internalNumericId } app(name: $name) { name organization { id slug rawSlug type internalNumericId } } }'){
      aliasReads++;assert.deepEqual(JSON.parse(opt.body).variables,{name:f.i.appName});
      const personal={id:org,slug:'personal',rawSlug:'fixture-owner',type:'PERSONAL',internalNumericId:'123'};
      const owner={...personal,id:mode==='alias-wrong-id'?'Organization_Other':org,
        type:mode==='alias-wrong-type'?'SHARED':'PERSONAL',rawSlug:mode==='alias-wrong-raw'?'different':'fixture-owner',
        internalNumericId:mode==='alias-wrong-numeric'?'456':'123'};
      const data={organization:personal,app:{name:mode==='alias-wrong-name'?'other':f.i.appName,organization:owner}};
      return reply(mode==='alias-errors'?{data,errors:[{message:'private'}]}:{data},mode==='alias-http'?403:200);
    }
    assert.equal(q,'query { organization(slug: "personal") { id slug wireGuardPeers { totalCount nodes { name network pubkey } } } }');
    return reply({data:{organization:{id:org,slug:'personal',wireGuardPeers:{totalCount:0,nodes:[]}}}});
   }
   if(opt.method==='DELETE'){
    assert.equal(url,base);assert.equal(opt.body,undefined);
    assert.deepEqual(parent(),[['CLEANUP_PENDING',null,null,null,null]]);
    deletes++;
    if(mode==='lost-delete')throw Error('lost provider acknowledgement');
    if(mode!=='delayed-delete')present=false;
    return new Response(null,{status:202});
   }
   assert.equal(opt.method,'GET');
   if(url==='https://api.machines.dev/v1/apps?org_slug=personal'){
    const apps=present?[{name:f.i.appName,network:mode==='wrong-org-network'?'default':f.i.network}]:[];
    return reply({total_apps:apps.length,apps});
   }
   if(url===base+'/machines')return reply(mode==='machine'?[{id:'1234567890abcdef'}]:[]);
   if(url===base+'/volumes')return reply(['volume','wrong-org-volume'].includes(mode)?[{id:'vol_fixture'}]:[],200,mode==='pagination'?{'fly-next-cursor':'more'}:{});
   assert.equal(url,base);
   const owner=mode.startsWith('missing-org')?{}:mode==='empty-org'?{organization:{slug:''}}:
     mode==='null-org'?{organization:null}:mode==='string-org'?{organization:'personal'}:mode==='malformed-org'?{organization:42}:
     {organization:{slug:mode.startsWith('wrong-org')?'other':mode.startsWith('alias-')?'fixture-owner':'personal',
       ...(mode==='alias-numeric-ok'?{internal_numeric_id:123}:mode==='alias-rest-numeric'?{internal_numeric_id:456}:{})}};
   return reply(present?{name:f.i.appName,...owner,network:mode==='wrong-network'?'default':f.i.network}:{},present?200:404);
  };
  const make=reconcile=>createResearchOnlyPrivateWanEmptyIncidentCleanup({db:f.db,token,independentlyPinnedContext:context,reconcile,fetcher,...f.opts});
  const original=parent();
  assert.equal((await make(true)()).state,'WAN_EMPTY_INCIDENT_CLEANUP_REFUSED');
  assert.equal(reads,0);
  const inspect=createResearchOnlyPrivateWanEmptyIncidentCleanup({db:f.db,token,independentlyPinnedContext:context,inspectOnly:true,fetcher,...f.opts});
  const diagnostic=await inspect(...(mode==='extra-arg'?[{appName:f.i.appName}]:[]));
  const reasons={live:'ROW_NOT_ELIGIBLE','wrong-pin':'ROW_NOT_ELIGIBLE','extra-arg':'INPUT_INVALID',
    'wrong-org':'APP_ORG_UNVERIFIED','wrong-network':'APP_NETWORK_UNVERIFIED',machine:'MACHINE_LIST_NONEMPTY',
    volume:'VOLUME_LIST_NONEMPTY',pagination:'VOLUME_PAGINATION_UNVERIFIED',peer:'ROW_NOT_ELIGIBLE',
    absent:'APP_READ_UNVERIFIED','absent-before-claim':'APP_READ_UNVERIFIED',
    'malformed-org':'APP_ORG_UNVERIFIED','missing-org-wrong-id':'APP_ORG_UNVERIFIED',
    'missing-org-wrong-name':'APP_ORG_UNVERIFIED','missing-org-wrong-slug':'APP_ORG_UNVERIFIED',
    'missing-org-errors':'APP_ORG_UNVERIFIED','missing-org-http':'APP_ORG_UNVERIFIED',
    'string-org':'APP_ORG_UNVERIFIED','wrong-org-volume':'APP_ORG_UNVERIFIED','wrong-org-network':'APP_ORG_UNVERIFIED',
    ...Object.fromEntries(['alias-wrong-id','alias-wrong-type','alias-wrong-raw','alias-wrong-numeric','alias-rest-numeric','alias-wrong-name','alias-errors','alias-http'].map(x=>[x,'APP_ORG_UNVERIFIED']))};
  assert.equal(diagnostic.state,reasons[mode]?'WAN_EMPTY_INCIDENT_PREFLIGHT_REFUSED':'WAN_EMPTY_INCIDENT_PREFLIGHT_READY',mode);
  assert.equal(diagnostic.reason,reasons[mode],mode);
  assert.equal(diagnostic.cleanupVerified,false);
  assert.equal(diagnostic.administrativeFenceRetained,true);
  assert.deepEqual(parent(),original);assert.equal(deletes,0);
  const orgFailed=reasons[mode]==='APP_ORG_UNVERIFIED';
  const aliasGood=['alias-ok','alias-numeric-ok'].includes(mode);
  assert.equal(orgProofReads,orgFailed?1:['missing-org','empty-org','null-org'].includes(mode)||aliasGood?2:0);
  assert.equal(aliasReads,aliasGood?2:mode.startsWith('alias-')||mode.startsWith('wrong-org')?1:0);
  if(orgFailed){
    const graph={'missing-org-wrong-id':'ID_MISMATCH','missing-org-wrong-name':'APP_MISMATCH',
      'missing-org-wrong-slug':'SLUG_MISMATCH','missing-org-errors':'GRAPHQL_ERRORS','missing-org-http':'HTTP_UNVERIFIED'};
    assert.deepEqual(diagnostic.orgEvidence,{rest:mode.startsWith('missing-org')?'ORG_MISSING':
      mode==='string-org'?'ORG_STRING_MATCH':mode==='malformed-org'?'ORG_MALFORMED':'SLUG_OTHER',
      graphql:graph[mode]||'MATCH',alias:({
        'alias-wrong-id':'ID_MISMATCH','alias-wrong-type':'PERSONAL_UNVERIFIED','alias-wrong-raw':'RAW_SLUG_MISMATCH',
        'alias-wrong-numeric':'NUMERIC_ID_MISMATCH','alias-rest-numeric':'NUMERIC_ID_MISMATCH',
        'alias-wrong-name':'APP_MISMATCH','alias-errors':'GRAPHQL_ERRORS','alias-http':'HTTP_UNVERIFIED'
      })[mode]||(mode.startsWith('wrong-org')?'RAW_SLUG_MISMATCH':'NOT_APPLICABLE'),
      network:'MATCH',apps:mode==='wrong-org-network'?'UNVERIFIED':'VERIFIED',
      peers:'VERIFIED',machines:mode==='wrong-org-network'?'NOT_CHECKED':'EMPTY',
      volumes:mode==='wrong-org-network'?'NOT_CHECKED':mode==='wrong-org-volume'?'NONEMPTY':'EMPTY'});
  }else assert.equal(diagnostic.orgEvidence,undefined);
  if(mode==='lost-claim')f.lose();
  const r=await make(false)(...(mode==='extra-arg'?[{appName:f.i.appName}]:[]));
  if(['none','missing-org','empty-org','null-org'].includes(mode)||aliasGood){
    assert.equal(r.state,'WAN_EMPTY_INCIDENT_CLEANED_CONFIRMED');assert.equal(deletes,1);
    assert.deepEqual(parent(),[['CLEANED',null,null,null,404]]);
  }else if(['lost-claim','lost-delete','delayed-delete'].includes(mode)){
    assert.equal(r.state,'WAN_EMPTY_INCIDENT_CLEANUP_PENDING');assert.equal(deletes,mode==='lost-claim'?0:1);
    assert.deepEqual(parent(),[['CLEANUP_PENDING',null,null,null,null]]);
    assert.equal((await make(false)()).state,'WAN_EMPTY_INCIDENT_CLEANUP_REFUSED');
    assert.equal((await make(true)()).state,'WAN_EMPTY_INCIDENT_CLEANUP_PENDING');
    // Later separately observed absence, never repeat DELETE.
    present=false;
    assert.equal((await make(true)()).state,'WAN_EMPTY_INCIDENT_CLEANED_CONFIRMED');
    assert.deepEqual(parent(),[['CLEANED',null,null,null,404]]);
    assert.equal(deletes,mode==='lost-claim'?0:1);
  }else{
    assert.equal(r.state,'WAN_EMPTY_INCIDENT_CLEANUP_REFUSED',mode);
    assert.equal(deletes,0);assert.deepEqual(parent(),original);
    // Diagnostic GRAPHQL success must not override explicit REST conflict.
    if(mode.startsWith('wrong-org')||mode.startsWith('alias-'))assert.equal(orgProofReads,2);
    if(['string-org','malformed-org'].includes(mode))assert.equal(orgProofReads,1);
  }
  assert.equal(r.mainnetAuthorized,false);
 }
});
