import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,webcrypto} from 'node:crypto';
import {handleZephyrV3FlyBroker,executeExactOriginalRunPeerAdd,executeExactOriginalRunPeerRemove}
  from './zephyr-v3-shared-fly-broker.mjs';
import {exactPrivate6PNPlan,FIXED_6PN_PEER_MUTATION,FIXED_6PN_PEER_REMOVE_MUTATION}
  from './zephyr-v3-fly-6pn-private-contract.mjs';
import {appName,machinePayload,exactRunPrivateNetwork} from './zephyr-v3-fly-controller.mjs';
if(!globalThis.crypto)globalThis.crypto=webcrypto;
const pair=generateKeyPairSync('rsa',{modulusLength:2048});
const pub=pair.publicKey.export({format:'jwk'});
const key={...pub,kid:'broker-rsa-key-1',use:'sig',alg:'RS256'};
const ts=Math.floor(Date.now()/1000),sha='b'.repeat(40),nonce='e'.repeat(32);
const repo='the-code-learner/Zephyr-Chain';
const c={iss:'https://token.actions.githubusercontent.com',
 aud:'zephyr-v3-fly-source-smoke-v1',repository:repo,repository_id:'1014484821',
 repository_owner_id:'142033899',repository_visibility:'public',runner_environment:'github-hosted',
 workflow_ref:repo+'/.github/workflows/v3-fly-machine-source.yml@refs/heads/main',
 ref:'refs/heads/main',event_name:'workflow_dispatch',
 sub:'repo:'+repo+':ref:refs/heads/main',sha,run_id:'4567891',run_attempt:'1',
 iat:ts,nbf:ts-1,exp:ts+600};
const context={sourceSHA:sha,runID:c.run_id,runAttempt:c.run_attempt,nonce};
const b64=o=>Buffer.from(JSON.stringify(o)).toString('base64url');
function jwt(claims=c,priv=pair.privateKey){
 const payload=b64({alg:'RS256',kid:key.kid})+'.'+b64(claims);
 return payload+'.'+sign('RSA-SHA256',Buffer.from(payload),priv).toString('base64url');
}
const base='https://postmaster-private.invalid/_zephyr/v3/fly/v1/';
const reply=(obj,status=200)=>new Response(JSON.stringify(obj),{status,headers:{'content-type':'application/json'}});
function request(path,obj=context,auth=jwt()){
 return new Request(base+path,{method:'POST',
  headers:{authorization:'Bearer '+auth,'content-type':'application/json'},body:JSON.stringify(obj)});
}
function backend({readApp=false,wrongNetwork=false,wrongOrg=false}={}){
 const calls=[];
 const fetcher=async(url,init)=>{
  if(url==='https://token.actions.githubusercontent.com/.well-known/jwks')return reply({keys:[key]});
  calls.push({url,method:init.method,headers:init.headers,
    data:init.body?JSON.parse(init.body):null});
  if(url==='https://api.machines.dev/v1/apps'&&init.method==='POST')return reply({},201);
  if(url.endsWith('/machines')&&init.method==='POST')return reply({id:'1234567890abcdef'},201);
  if(url.endsWith('/machines/1234567890abcdef')&&init.method==='GET'){
   const vm=machinePayload(sha);
   return reply({id:'1234567890abcdef',name:vm.name,region:vm.region,
    state:'stopped',config:vm.config,
    events:[{request:{exit_event:{exit_code:0}}}],
    exposedFlyInternalSecret:'must-not-cross-worker'},200);
  }
  if(url.endsWith('?force=true')&&init.method==='DELETE')return reply({},202);
  if(readApp&&init.method==='GET'&&url.endsWith('/'+appName({run:c.run_id},nonce))){
    return reply({name:appName({run:c.run_id},nonce),
      network:wrongNetwork?'default':
        exactRunPrivateNetwork({sha,run:c.run_id,attempt:c.run_attempt},nonce),
      organization:{slug:wrongOrg?'unrelated-cortex':'personal'},
      rawCortexInventory:'sensitive-foreign-organization-data',
      private_ip:'fdaa:xxxx:do-not-leak',tokens:{fly:'secret'}},200);
  }
  return reply({},404);
 };
 return {fetcher,calls};
}
const token='FlyV1 fm2_'+'a'.repeat(60);

test('unrelated CORTEX routes remain completely outside the broker',async()=>{
 const b=backend();
 const result=await handleZephyrV3FlyBroker(new Request('https://cortex.invalid/api/mail/health'),
   {FLY_READONLY_TOKEN:token},{fetcher:b.fetcher});
 assert.equal(result,null);
 assert.equal(b.calls.length,0);
});
test('independent verified GitHub OIDC required, V2 workflow and unrelated claims rejected',async()=>{
 const b=backend(),env={FLY_READONLY_TOKEN:token};
 for(const altered of [
  {aud:'zephyr-v2-fly-mixed-worker-v1'},
  {workflow_ref:repo+'/.github/workflows/v2-mixed-gh-fly-live.yml@refs/heads/main'},
  {repository_id:'0'},{ref:'refs/heads/v2'},{event_name:'pull_request'},{exp:ts-5}
 ]){
  const res=await handleZephyrV3FlyBroker(request('capabilities',context,jwt({...c,...altered})),
    env,{fetcher:b.fetcher});
  assert.equal(res.status,401);
 }
 const otherPriv=generateKeyPairSync('rsa',{modulusLength:2048}).privateKey;
 const forged=await handleZephyrV3FlyBroker(request('capabilities',context,jwt(c,otherPriv)),
   env,{fetcher:b.fetcher});
 assert.equal(forged.status,401);
 assert.equal(b.calls.length,0);
});
test('existing secret stays only in Postmaster; V3 capability is run-bound',async()=>{
 const b=backend(),env={FLY_READONLY_TOKEN:token};
 const r=await handleZephyrV3FlyBroker(request('capabilities'),env,{fetcher:b.fetcher});
 assert.equal(r.status,200);
 const result=await r.json();
 assert.equal(result.kind,'zephyr-v3-fly-existing-token-broker-v1');
 assert.equal(result.sourceSHA,sha);
 assert.equal(result.runID,'4567891');
 assert.equal(result.v3_source_smoke,true);
 assert.equal(result.fly_api_proxy_ready,true);
 assert.equal(result.fly_6pn_source_contract_v1_ready,true);
 assert.equal(result.mainnetAuthorized,false);
 assert.equal(JSON.stringify(result).includes(token),false);
 assert.equal(b.calls.length,0);
 const missing=await handleZephyrV3FlyBroker(request('capabilities'),{}, {fetcher:b.fetcher});
 assert.equal(missing.status,503);
 assert.equal(b.calls.length,0);
});
test('exact source-only V3 Fly actions forward to existing credential without leaking token',async()=>{
 const b=backend(),env={FLY_READONLY_TOKEN:token},name=appName({run:c.run_id},nonce);
 const network=exactRunPrivateNetwork({sha,run:c.run_id,attempt:c.run_attempt},nonce);
 const command={...context,method:'POST',path:'',body:{name,org_slug:'personal',network}};
 const a=await handleZephyrV3FlyBroker(request('execute',command),env,{fetcher:b.fetcher});
 assert.equal(a.status,200);
 let p=await a.json();
 assert.equal(p.kind,'zephyr-v3-fly-existing-token-broker-result-v1');
 assert.equal(p.fly_http_status,201);
 const vm=machinePayload(sha);
 const machine=await handleZephyrV3FlyBroker(request('execute',
  {...context,method:'POST',path:'/'+name+'/machines',body:vm}),env,{fetcher:b.fetcher});
 p=await machine.json();
 assert.equal(p.fly_result.id,'1234567890abcdef');
 const status=await handleZephyrV3FlyBroker(request('execute',
  {...context,method:'GET',path:'/'+name+'/machines/1234567890abcdef',body:null}),
   env,{fetcher:b.fetcher});
 p=await status.json();
 assert.equal(p.fly_http_status,200);
 assert.equal(p.fly_result.state,'stopped');
 assert.equal(p.fly_result.events[0].request.exit_event.exit_code,0);
 assert.equal(JSON.stringify(p).includes('exposedFlyInternalSecret'),false);
 const cleanup=await handleZephyrV3FlyBroker(request('execute',
  {...context,method:'DELETE',path:'/'+name+'?force=true',body:null}),env,{fetcher:b.fetcher});
 assert.equal((await cleanup.json()).fly_http_status,202);
 const absent=await handleZephyrV3FlyBroker(request('execute',
  {...context,method:'GET',path:'/'+name,body:null}),env,{fetcher:b.fetcher});
 assert.equal((await absent.json()).fly_http_status,404);
 assert.equal(b.calls.length,5);
 assert.equal(b.calls[0].headers.Authorization,token);
 assert.deepEqual(b.calls[0].data,{name,org_slug:'personal',network});
 assert.notEqual(b.calls[0].data.network,'default');
});
test('private Fly broker reads EXACT original app network and returns only bounded evidence, never CORTEX fields',async()=>{
 const name=appName({run:c.run_id},nonce),expected=
   exactRunPrivateNetwork({sha,run:c.run_id,attempt:c.run_attempt},nonce);
 for(const opts of [{},{wrongNetwork:true},{wrongOrg:true}]){
   const b=backend({...opts,readApp:true}),env={FLY_READONLY_TOKEN:token};
   const result=await handleZephyrV3FlyBroker(request('execute',{
     ...context,method:'GET',path:'/'+name,body:null
   }),env,{fetcher:b.fetcher});
   assert.equal(result.status,200);
   const p=await result.json();
   assert.equal(p.fly_http_status,200);
   assert.deepEqual(p.fly_result,{name,network:opts.wrongNetwork?'default':expected,
     organization_slug:opts.wrongOrg?null:'personal'});
   for(const forbidden of ['sensitive-foreign','private_ip','fdaa:','tokens','secret']){
     assert.equal(JSON.stringify(p).includes(forbidden),false);
   }
   assert.deepEqual(b.calls.map(q=>q.method),['GET']);
   assert.equal(b.calls[0].headers.Authorization,token);
 }
});
test('forged app, V2 app, arbitrary API, changed VM image/command/public service all fail closed',async()=>{
 const b=backend(),env={FLY_READONLY_TOKEN:token},name=appName({run:c.run_id},nonce);
 const vm=machinePayload(sha);
 const isolated=exactRunPrivateNetwork({sha,run:c.run_id,attempt:c.run_attempt},nonce);
 const forbidden=[
  {...context,method:'POST',path:'',body:{name,org_slug:'personal'}},
  {...context,method:'POST',path:'',body:{name,org_slug:'personal',network:'default'}},
  {...context,method:'POST',path:'',body:{name,org_slug:'personal',network:'cortex-production'}},
  {...context,method:'POST',path:'',body:{name,org_slug:'personal',network:isolated+'-wrong'}},
  {...context,method:'POST',path:'',body:{name,org_slug:'personal',network:isolated,extra:'x'}},
  {...context,method:'POST',path:'',body:{name:'cortex-production',org_slug:'personal'}},
  {...context,method:'POST',path:'',body:{name:'zephyr-v2-mixed-123456',org_slug:'personal'}},
  {...context,method:'DELETE',path:'/cortex-app?force=true',body:null},
  {...context,method:'GET',path:'/cortex-app',body:null},
  {...context,method:'POST',path:'/'+name+'/machines',body:{...vm,config:{...vm.config,image:'golang:latest'}}},
  {...context,method:'POST',path:'/'+name+'/machines',body:{...vm,config:{...vm.config,services:[{internal_port:8080}]}}},
  {...context,method:'POST',path:'/'+name+'/machines',body:{...vm,config:{...vm.config,init:{exec:['/bin/sh','-c','whoami']}}}},
  {...context,method:'POST',path:'/'+name+'/secrets',body:{}},
  {...context,method:'PUT',path:'/'+name+'/machines',body:vm},
  {...context,method:'POST',path:'/'+name+'/machines',body:{...vm,unexpected:true}},
 ];
 for(const item of forbidden){
  const r=await handleZephyrV3FlyBroker(request('execute',item),env,{fetcher:b.fetcher});
  assert.equal(r.status,403,JSON.stringify(item).slice(0,200));
 }
 assert.equal(b.calls.length,0);
});
test('broker returns no capability on OIDC-bound but tampered run/nonce, and never invokes provider',async()=>{
 const b=backend(),env={FLY_READONLY_TOKEN:token};
 for(const altered of [{sourceSHA:'c'.repeat(40)},{runID:'500'}, {nonce:'bad'},
  {unexpected:'x'}]){
  const r=await handleZephyrV3FlyBroker(request('execute',
   {...context,...altered,method:'POST',path:'',body:{name:'x',org_slug:'personal'}}),
   env,{fetcher:b.fetcher});
  assert.ok([403,400].includes(r.status));
 }
 assert.equal(b.calls.length,0);
});


test('private broker exact-run network-inspect independently verifies complete app+peer inventories without write',async()=>{
 const app=appName({run:c.run_id},nonce);
 const network=exactRunPrivateNetwork({sha,run:c.run_id,attempt:c.run_attempt},nonce);
 const pubkey=Buffer.alloc(32,7).toString('base64');
 const cases=[
   {phase:'before-create',status:200,own:0},
   {phase:'after-create',status:200,own:1},
   {phase:'before-create',foreignApp:true,status:503},
   {phase:'after-create',foreignApp:true,status:503},
   {phase:'after-create',foreignPeer:true,status:503},
   {phase:'before-create',foreignPeer:true,status:503},
   {phase:'before-create',malformedApp:true,status:503},
   {phase:'after-create',malformedPeer:true,status:503},
   {phase:'before-create',wrongOrg:true,status:503}
 ];
 for(const item of cases){
   const calls=[];
   const fetcher=async(url,opt)=>{
     if(url==='https://token.actions.githubusercontent.com/.well-known/jwks')
       return reply({keys:[key]});
     calls.push({url,method:opt.method,data:opt.body?JSON.parse(opt.body):null});
     assert.equal(opt.headers.Authorization,token);
     assert.equal(opt.redirect,'manual');
     if(url==='https://api.machines.dev/v1/apps?org_slug=personal'){
       assert.equal(opt.method,'GET');
       const apps=[{name:'unrelated-cortex',network:'default'}];
       if(item.phase==='after-create')apps.push({name:app,network});
       if(item.foreignApp)apps.push({name:'unrelated-network-member',network});
       if(item.malformedApp)return reply({total_apps:apps.length+1,apps});
       return reply({total_apps:apps.length,apps});
     }
     assert.equal(url,'https://api.fly.io/graphql');
     assert.equal(opt.method,'POST');
     const gql=JSON.parse(opt.body);
     if(gql.query==='query { organization(slug: "personal") { id slug paidPlan } }')
       return reply({data:{organization:{
         id:'Organization_ZephyrPrivateNonNumericTest',
         slug:item.wrongOrg?'wrong':'personal',paidPlan:false}}});
     assert.equal(opt.body,JSON.stringify({query:'query { organization(slug: "personal") { id slug wireGuardPeers { totalCount nodes { name network pubkey } } } }'}));
     const peers=item.foreignPeer?[{name:'unrelated-cortex-peer',network,pubkey}]:[];
     if(item.malformedPeer)peers.push({name:'unverified',network:'',pubkey});
     return reply({data:{organization:{
       id:'Organization_ZephyrPrivateNonNumericTest',slug:'personal',
       wireGuardPeers:{totalCount:peers.length,nodes:peers}}}});
   };
   const result=await handleZephyrV3FlyBroker(
     request('network-inspect',{...context,phase:item.phase}),
     {FLY_READONLY_TOKEN:token},{fetcher});
   assert.equal(result.status,item.status,JSON.stringify(item));
   const output=await result.json();
   assert.equal(output.mainnetAuthorized,false);
   assert.equal(output.executedBFTFinalityVerified,false);
   assert.equal(output.sourceSHA===sha,item.status===200);
   for(const secret of ['unrelated-cortex','unrelated-network-member',
     pubkey,network,'wireGuardPeers','FLY_READONLY_TOKEN'])
     assert.equal(JSON.stringify(output).includes(secret),false);
   if(item.status===200){
     assert.equal(output.exact_owned_app_count,item.own);
     assert.equal(output.exact_network_foreign_apps_absent,true);
     assert.equal(output.exact_network_wireguard_peers_absent,true);
     assert.equal(output.fly_6pn_org_global_id_crosscheck_verified,true);
     assert.deepEqual(calls.map(x=>x.method),['POST','GET','POST']);
   }else assert.ok(calls.length>=1);
 }
});
test('private broker scoped 6PN inspection rejects phase or context injection BEFORE contacting provider',async()=>{
 const b=backend(),env={FLY_READONLY_TOKEN:token};
 for(const body of [
   {...context,phase:'both'},
   {...context,phase:'after-peer'},
   {...context,phase:'before-create',network:'default'},
   {...context,phase:'after-create',query:'mutation {addWireGuardPeer}'},
   {...context,phase:'before-create',sourceSHA:'c'.repeat(40)},
   {...context,phase:'before-create',runAttempt:'2'},
   {...context,phase:'before-create',nonce:'not-hex-nonce'}
 ]){
   const response=await handleZephyrV3FlyBroker(request('network-inspect',body),
     env,{fetcher:b.fetcher});
   assert.notEqual(response.status,200);
 }
 assert.equal(b.calls.length,0);
});

function scopedPeerFixture({foreign=false,loseAdd=false,wrongSaved=false,loseRemove=false,retainAfterRemove=false,loseClaim=false}={}){
 const ctx={sha,run:c.run_id,attempt:c.run_attempt,direct:false,networkReadOnly:false};
 const plan=exactPrivate6PNPlan(context);
 const client=Buffer.alloc(32,7).toString('base64');
 const gateway=Buffer.alloc(32,8).toString('base64');
 const org='Organization_ZephyrPrivateNonNumericTest';
 let state='RESERVED',stored=false,adds=0,removes=0;
 const calls=[];
 function checkIdentity(i){
   assert.deepEqual(i,{...context,clientPublicKey:client,appName:plan.appName,network:plan.network,peerName:plan.peerName});
 }
 const lease={
   async claimAdd(i){checkIdentity(i);if(state!=='RESERVED')return false;
     state='ADD_UNCERTAIN';if(loseClaim)throw Error('lost claim');return true;},
   async confirmActive(i,k){checkIdentity(i);assert.equal(k,gateway);
     if(state!=='ADD_UNCERTAIN')return false;state='ACTIVE';return true;},
   async claimActiveRevoke(i){checkIdentity(i);if(state!=='ACTIVE')return false;
     state='REVOKE_PENDING';return true;},
   async confirmRevoked(i){checkIdentity(i);if(state!=='REVOKE_PENDING')return false;
     state='REVOKED';return true;}
 };
 const fetcher=async(url,opt)=>{
   assert.equal(opt.headers.Authorization,token);
   assert.equal(opt.redirect,'manual');
   calls.push(url);
   if(url==='https://api.machines.dev/v1/apps?org_slug=personal'){
     const apps=[{name:plan.appName,network:plan.network},{name:'unrelated-cortex',network:'default'}];
     if(foreign)apps.push({name:'foreign-app',network:plan.network});
     return reply({apps,total_apps:apps.length});
   }
   assert.equal(url,'https://api.fly.io/graphql');
   const body=JSON.parse(opt.body);
   if(body.query==='query { organization(slug: "personal") { id slug paidPlan } }')
     return reply({data:{organization:{id:org,slug:'personal',paidPlan:false}}});
   if(body.query==='query { organization(slug: "personal") { id slug wireGuardPeers { totalCount nodes { name network pubkey } } } }'){
     const nodes=[{name:'unrelated-cortex-peer',network:'default',pubkey:Buffer.alloc(32,9).toString('base64')}];
     if(stored)nodes.push({name:plan.peerName,network:plan.network,pubkey:wrongSaved?gateway:client});
     return reply({data:{organization:{id:org,slug:'personal',wireGuardPeers:{totalCount:nodes.length,nodes}}}});
   }
   if(body.query===FIXED_6PN_PEER_MUTATION){
     assert.equal(state,'ADD_UNCERTAIN');
     assert.deepEqual(body.variables.input,{organizationId:org,name:plan.peerName,network:plan.network,
       pubkey:client,region:'iad',ephemeral:true});
     adds++;stored=true;
     if(loseAdd)throw Error('provider add response lost');
     return reply({data:{addWireGuardPeer:{network:plan.network,peerip:'fdaa:0:28a6:a7b:ce2:0:a:402',
       endpointip:'iad1.gateway.6pn.dev',pubkey:gateway}}});
   }
   if(body.query===FIXED_6PN_PEER_REMOVE_MUTATION){
     assert.equal(state,'REVOKE_PENDING');
     assert.deepEqual(body.variables.input,{organizationId:org,name:plan.peerName});
     removes++;if(!retainAfterRemove)stored=false;
     if(loseRemove)throw Error('provider remove response lost');
     return reply({data:{removeWireGuardPeer:{organization:{id:org,slug:'personal'}}}});
   }
   throw Error('unexpected provider operation');
 };
 return {ctx,client,gateway,lease,fetcher,calls,get state(){return state;},get adds(){return adds;},get removes(){return removes;}};
}
test('internal scoped peer adapter claims before add and independently confirms original client, then revokes',async()=>{
 const f=scopedPeerFixture();
 const add=await executeExactOriginalRunPeerAdd(token,f.fetcher,f.ctx,nonce,f.client,f.lease);
 assert.equal(add.state,'PEER_ACTIVE_CONFIRMED');assert.equal(f.state,'ACTIVE');assert.equal(f.adds,1);
 assert.equal(add.parameters.gatewayWireGuardPublicKey,f.gateway);
 assert.equal(add.parameters.independentPeerReadbackVerified,true);
 assert.equal(add.parameters.allowedIPs,'fdaa:0:28a6::/48');
 assert.equal(add.actualTunnelVerified,false);
 const removed=await executeExactOriginalRunPeerRemove(token,f.fetcher,f.ctx,nonce,f.client,f.lease);
 assert.equal(removed.state,'PEER_REVOKED_CONFIRMED');assert.equal(removed.exactPeerAbsent,true);
 assert.equal(f.state,'REVOKED');assert.equal(f.removes,1);
 const replay=await executeExactOriginalRunPeerAdd(token,f.fetcher,f.ctx,nonce,f.client,f.lease);
 assert.equal(replay.state,'PEER_LEASE_REFUSED');assert.equal(f.adds,1);
 for(const x of [add,removed])for(const secret of [token,'unrelated-cortex','Organization_ZephyrPrivateNonNumericTest'])
   assert.equal(JSON.stringify(x).includes(secret),false);
});
test('internal scoped peer adapter refuses foreign app, missing authority and lost durable claim before mutation',async()=>{
 for(const item of [{foreign:true},{loseClaim:true},{}]){
   const f=scopedPeerFixture(item);
   const result=await executeExactOriginalRunPeerAdd(token,f.fetcher,f.ctx,nonce,f.client,
     Object.keys(item).length?f.lease:null);
   assert.notEqual(result.state,'PEER_ACTIVE_CONFIRMED');
   assert.equal(f.adds,0);assert.equal(f.removes,0);
   if(item.loseClaim)assert.equal(f.state,'ADD_UNCERTAIN');
 }
});
test('lost add response or mismatched saved client never releases tunnel parameters or retries',async()=>{
 for(const item of [{loseAdd:true},{wrongSaved:true}]){
   const f=scopedPeerFixture(item);
   const result=await executeExactOriginalRunPeerAdd(token,f.fetcher,f.ctx,nonce,f.client,f.lease);
   assert.equal(result.state,'PEER_ADD_UNCERTAIN');assert.equal(result.parameters,undefined);
   assert.equal(f.state,'ADD_UNCERTAIN');assert.equal(f.adds,1);
   const replay=await executeExactOriginalRunPeerAdd(token,f.fetcher,f.ctx,nonce,f.client,f.lease);
   assert.notEqual(replay.state,'PEER_ACTIVE_CONFIRMED');assert.equal(f.adds,1);
   const remove=await executeExactOriginalRunPeerRemove(token,f.fetcher,f.ctx,nonce,f.client,f.lease);
   assert.notEqual(remove.state,'PEER_REVOKED_CONFIRMED');assert.equal(f.removes,0);
 }
});
test('lost remove response or surviving provider peer leaves lease pending, not cleanup proof',async()=>{
 for(const item of [{loseRemove:true},{retainAfterRemove:true}]){
   const f=scopedPeerFixture(item);
   assert.equal((await executeExactOriginalRunPeerAdd(token,f.fetcher,f.ctx,nonce,f.client,f.lease)).state,'PEER_ACTIVE_CONFIRMED');
   const result=await executeExactOriginalRunPeerRemove(token,f.fetcher,f.ctx,nonce,f.client,f.lease);
   assert.equal(result.state,'PEER_REVOKE_PENDING');assert.equal(result.exactPeerAbsent,undefined);
   assert.equal(f.state,'REVOKE_PENDING');assert.equal(f.removes,1);
   assert.notEqual((await executeExactOriginalRunPeerRemove(token,f.fetcher,f.ctx,nonce,f.client,f.lease)).state,'PEER_REVOKED_CONFIRMED');
   assert.equal(f.removes,1);
 }
});
test('new peer mutation helpers are not exposed by the private broker HTTP router',async()=>{
 const b=backend();
 for(const path of ['peer-add','peer-remove','peer-mutate']){
   const response=await handleZephyrV3FlyBroker(request(path,{...context,client_pubkey:Buffer.alloc(32,7).toString('base64')}),
     {FLY_READONLY_TOKEN:token},{fetcher:b.fetcher});
   assert.equal(response.status,404);
 }
 assert.equal(b.calls.length,0);
});
