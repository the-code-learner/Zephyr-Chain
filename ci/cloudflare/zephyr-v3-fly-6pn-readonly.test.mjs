import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,webcrypto} from 'node:crypto';
import {handle as controller,claimsAllowed,exactRunPrivateNetwork,appName} from './zephyr-v3-fly-controller.mjs';
import {handleZephyrV3FlyBroker} from './zephyr-v3-shared-fly-broker.mjs';
if(!globalThis.crypto)globalThis.crypto=webcrypto;

const repo='the-code-learner/Zephyr-Chain';
const workflow=repo+'/.github/workflows/v3-fly-6pn-readonly.yml@refs/heads/main';
const base='https://controller.example/_zephyr/v3/fly/v1/';
const shared='https://private-broker.invalid/_zephyr/v3/fly/v1/';
const jwks='https://token.actions.githubusercontent.com/.well-known/jwks';
const provider='https://api.fly.io/graphql';
const apps='https://api.machines.dev/v1/apps?org_slug=personal';
const query='query { organization(slug: "personal") { id slug paidPlan } }';
const peerQuery='query { organization(slug: "personal") { id slug wireGuardPeers { totalCount nodes { name network pubkey } } } }';
const sha='a'.repeat(40),nonce='5'.repeat(32),token='FlyV1 fm2_'+'k'.repeat(70);
const orgGlobalID='Organization_ZephyrPrivateNonNumericTest';
const kp=generateKeyPairSync('rsa',{modulusLength:2048});
const pub={...kp.publicKey.export({format:'jwk'}),kid:'read-only-test',use:'sig',alg:'RS256'};
const now=()=>Math.floor(Date.now()/1000);
const b64=x=>Buffer.from(JSON.stringify(x)).toString('base64url');
function claims(){return {
  iss:'https://token.actions.githubusercontent.com',aud:'zephyr-v3-fly-source-smoke-v1',
  repository:repo,repository_id:'1014484821',repository_owner_id:'142033899',
  repository_visibility:'public',runner_environment:'github-hosted',
  workflow_ref:workflow,ref:'refs/heads/main',event_name:'push',
  sub:'repo:'+repo+':ref:refs/heads/main',sha,
  run_id:'987654321',run_attempt:'1',iat:now(),nbf:now()-1,exp:now()+600
};}
function jwt(c=claims(),privateKey=kp.privateKey){
  const msg=b64({alg:'RS256',kid:pub.kid})+'.'+b64(c);
  return msg+'.'+sign('RSA-SHA256',Buffer.from(msg),privateKey).toString('base64url');
}
const context=()=>({mode:'6pn-readonly',sourceSHA:sha,runID:'987654321',runAttempt:'1',nonce});
function post(path,body=context(),auth=jwt()){
  return new Request(base+path,{method:'POST',
    headers:{authorization:'Bearer '+auth,'content-type':'application/json'},
    body:JSON.stringify(body)});
}
const json=(o,status=200)=>new Response(JSON.stringify(o),{status,headers:{'content-type':'application/json'}});
function mock({paidPlan=true,providerResponse=null,providerStatus=200,
  inventoryResponse=undefined,inventoryStatus=200,
  peerResponse=undefined,peerStatus=200,tokenPresent=true,
  scopeAppCollision=false,scopePeerCollision=false,
  planOrgID=orgGlobalID,peerOrgID=orgGlobalID}={}){
  const calls=[];
  const fly=async(url,opt)=>{
    if(url===jwks)return json({keys:[pub]});
    calls.push({url,method:opt.method,query:opt.body,headers:opt.headers});
    assert.equal(opt.redirect,'manual');
    assert.equal(opt.headers.Authorization,token);
    if(url===apps){
      assert.equal(opt.method,'GET');
      assert.equal(opt.body,undefined);
      assert.equal(opt.headers['Content-Type'],undefined);
      const collision=scopeAppCollision?[
        {name:'foreign-cortex',network:exactRunPrivateNetwork(
          {sha,run:'987654321',attempt:'1'},nonce)}]:[];
      const standard=[
        {name:'unrelated-cortex',network:'default'},
        {name:'unrelated-service',network:'old-other-network'},...collision];
      const body=inventoryResponse===undefined?{
        total_apps:standard.length,apps:standard}:inventoryResponse;
      return typeof body==='string'?new Response(body,{status:inventoryStatus}):json(body,inventoryStatus);
    }
    assert.equal(url,provider);
    assert.equal(opt.method,'POST');
    assert.equal(opt.headers['Content-Type'],'application/json');
    if(opt.body===JSON.stringify({query:peerQuery})){
      const peer=scopePeerCollision?[{
        name:'foreign-cortex',network:exactRunPrivateNetwork(
          {sha,run:'987654321',attempt:'1'},nonce),
        pubkey:Buffer.alloc(32,3).toString('base64')}]:[];
      const body=peerResponse===undefined?{data:{organization:{id:peerOrgID,slug:'personal',
        wireGuardPeers:{totalCount:peer.length,nodes:peer}}}}:peerResponse;
      return typeof body==='string'?new Response(body,{status:peerStatus}):json(body,peerStatus);
    }
    assert.equal(opt.body,JSON.stringify({query}));
    const body=providerResponse===null?{data:{organization:{id:planOrgID,slug:'personal',paidPlan}}}:providerResponse;
    return typeof body==='string'?new Response(body,{status:providerStatus}):json(body,providerStatus);
  };
  const sharedEnv={FLY_READONLY_TOKEN:tokenPresent?token:undefined};
  const env={FLY_SHARED_INTERNAL:{fetch:r=>handleZephyrV3FlyBroker(r,sharedEnv,{fetcher:fly})}};
  const run=r=>controller(r,env,{fetcher:fly});
  const broker=(action,body=context(),auth=jwt())=>
    handleZephyrV3FlyBroker(new Request(shared+action,{method:'POST',
      headers:{authorization:'Bearer '+auth,'content-type':'application/json'},
      body:JSON.stringify(body)}),sharedEnv,{fetcher:fly});
  return {calls,env,run,broker};
}

test('exact signed protected main push can read ONLY Fly personal paidPlan, never create resources',async()=>{
  for(const plan of [true,false]){
    const x=mock({paidPlan:plan});
    const response=await x.run(post('network-readonly'));
    assert.equal(response.status,200);
    const out=await response.json();
    assert.equal(out.state,'ZEPHYR_V3_FLY_6PN_ORG_READ_ONLY_VERIFIED');
    assert.equal(out.fly_paid_plan_flag,plan);
    assert.equal(out.fly_account_is_in_trial_verified,false);
    assert.equal(out.fly_6pn_app_inventory_shape_verified,true);
    assert.equal(out.fly_6pn_org_global_id_crosscheck_verified,true);
    assert.equal(out.fly_6pn_peer_inventory_shape_verified,true);
    assert.equal(out.fly_6pn_original_scope_vacant,true);
    assert.equal(out.fly_dedicated_ipv4_permission_verified,false);
    assert.equal(out.custom_6pn_permission_verified,false);
    assert.equal(out.fly_resources_created,false);
    assert.equal(out.mainnet_authorized,false);
    assert.equal(out.executed_bft_finality_verified,false);
    assert.deepEqual(x.calls.map(c=>c.method),['POST','GET','POST']);
    assert.equal(x.calls[0].query,JSON.stringify({query}));
    assert.equal(x.calls[1].url,apps);
    assert.equal(x.calls[1].query,undefined);
    assert.equal(x.calls[2].url,provider);
    assert.equal(x.calls[2].query,JSON.stringify({query:peerQuery}));
    for(const privateField of ['unrelated-cortex','old-other-network','total_apps','FLY_READONLY_TOKEN','wireGuardPeers','pubkey'])
      assert.equal(JSON.stringify(out).includes(privateField),false);
    assert.equal(JSON.stringify(out).includes('fm2_'),false);
    assert.equal(JSON.stringify(out).includes('organizationId'),false);
    assert.equal(JSON.stringify(out).includes(orgGlobalID),false);
  }
});
test('read-only OIDC identity cannot be upgraded to create/status/cleanup/capabilities',async()=>{
  const x=mock();
  for(const action of ['start','status','cleanup','backend-capability']){
    const r=await x.run(post(action));
    assert.equal(r.status,403,action);
    const p=await r.json();assert.equal(p.mainnet_authorized,false);
  }
  for(const action of ['execute','capabilities','network-inspect']){
    const r=await x.broker(action);
    assert.equal(r.status,403,action);
  }
  assert.equal(x.calls.length,0);
});
test('read-only OIDC refuses PR, other workflow, arbitrary refs, forged RSA, stale JWT',async()=>{
  const cases=[
    {event_name:'workflow_dispatch'}, {event_name:'pull_request'},
    {workflow_ref:repo+'/.github/workflows/v3-gh-fly-direct.yml@refs/heads/main'},
    {workflow_ref:repo+'/.github/workflows/v3-fly-machine-source.yml@refs/heads/main'},
    {workflow_ref:repo+'/.github/workflows/v3-fly-6pn-readonly.yml@refs/heads/evil'},
    {ref:'refs/heads/evil'}, {repository:'the-code-learner/CORTEX'},
    {repository_id:'x'}, {repository_owner_id:'x'}, {runner_environment:'self-hosted'},
    {exp:now()-1}, {sub:'repo:'+repo+':pull_request'}
  ];
  for(const bad of cases){
    const c={...claims(),...bad};
    if(bad.workflow_ref?.includes('gh-fly-direct')||bad.workflow_ref?.includes('machine-source')){
      assert.equal(claimsAllowed(c,now()),false);
    }
    const x=mock();
    assert.equal((await x.run(post('network-readonly',context(),jwt(c)))).status,401,JSON.stringify(bad));
    assert.equal(x.calls.length,0);
  }
  const x=mock();
  const evil=generateKeyPairSync('rsa',{modulusLength:2048}).privateKey;
  assert.equal((await x.run(post('network-readonly',context(),jwt(claims(),evil)))).status,401);
  assert.equal(x.calls.length,0);
});
test('no custom GraphQL input, arbitrary network, peer, mutation or extra context can reach Fly',async()=>{
  const x=mock();
  const cases=[
    {mode:'direct'},
    {mode:'6pn-readonly',query:'mutation {addWireGuardPeer}'},
    {mode:'6pn-readonly',network:'cortex-default'},
    {mode:'6pn-readonly',org_slug:'another'},
    {mode:'6pn-readonly',nonce:'bad'},
    {mode:'6pn-readonly',sourceSHA:'b'.repeat(40)},
    {mode:'6pn-readonly',runAttempt:'2'},
    {mode:'6pn-readonly',runID:'123'}
  ];
  for(const item of cases){
    const body={...context(),...item};
    assert.equal((await x.run(post('network-readonly',body))).status,400,JSON.stringify(item));
    assert.equal((await x.broker('network-readonly',body)).status,403,JSON.stringify(item));
  }
  assert.equal(x.calls.length,0);
});
test('provider refusal, errors, bad org, bad paidPlan and arbitrary response fail closed',async()=>{
  const cases=[
    {providerResponse:'BROKEN'},
    {providerResponse:{errors:[{message:'Billing account 1234 private token'}]}},
    {providerResponse:{data:{organization:{slug:'other',paidPlan:true}}}},
    {providerResponse:{data:{organization:{slug:'personal',paidPlan:'true'}}}},
    {providerResponse:{data:{organization:null}}},
    {providerResponse:{data:{organization:{slug:'personal'}}}},
    {providerResponse:{data:{organization:{slug:'personal',paidPlan:false}},errors:[{message:'private'}]}},
    {providerResponse:{data:{organization:{slug:'personal',paidPlan:true}}},providerStatus:401},
    {providerResponse:'x'.repeat(6000)}
  ];
  for(const cfg of cases){
    const x=mock(cfg);
    const response=await x.run(post('network-readonly'));
    assert.equal(response.status,503,JSON.stringify(cfg).slice(0,80));
    const out=JSON.stringify(await response.json());
    assert.equal(out.includes('Billing account'),false);
    assert.equal(out.includes('FlyV1'),false);
    assert.equal(out.includes('paidPlan'),false);
    assert.equal(x.calls.length,1);
  }
});
test('two actual fixed provider GraphQL queries MUST agree on original personal global organization ID without leaking it',async()=>{
  for(const id of [null,'','1234','personal','default','cortex',
    'cortex@another.invalid','Organization with spaces','x',
    'Organization_'.padEnd(270,'x')]){
    const x=mock({planOrgID:id});
    const result=await x.run(post('network-readonly'));
    assert.equal(result.status,503,JSON.stringify({id}));
    const output=JSON.stringify(await result.json());
    // Do not match one-letter malformed IDs against ordinary JSON field
    // names (e.g. "x" in "executed"); require that NO provider-specific
    // global identity, raw Fly token or error text crosses the broker.
    assert.equal(output.includes('Organization_'),false);
    assert.equal(output.includes('FlyV1'),false);
    assert.equal(output.includes(orgGlobalID),false);
    assert.deepEqual(x.calls.map(v=>v.method),['POST']);
  }
  for(const id of [null,'','1234','personal','default','cortex',
    'Organization_Mismatched', 'wrong/org','x', 'Organization_'.padEnd(270,'x')]){
    const x=mock({peerOrgID:id});
    const result=await x.run(post('network-readonly'));
    assert.equal(result.status,503,JSON.stringify({id}));
    const output=JSON.stringify(await result.json());
    assert.equal(output.includes(orgGlobalID),false);
    assert.deepEqual(x.calls.map(v=>v.method),['POST','GET','POST']);
  }
  // Distinct structurally valid but not equal IDs must be rejected.
  const x=mock({planOrgID:'Organization_another_valid_id',
    peerOrgID:'Organization_yet_another'});
  assert.equal((await x.run(post('network-readonly'))).status,503);
  assert.deepEqual(x.calls.map(v=>v.method),['POST','GET','POST']);
});
test('Fly REST app inventory shape must be exact and complete before sanctioned sanitized boolean',async()=>{
  const base={name:'unrelated-cortex',network:'default'};
  const foreign={name:'unrelated-other',network:'another-private-network'};
  const bad=[
    {total_apps:2,apps:[base]},
    {total_apps:1,apps:[base,foreign]},
    {total_apps:2,apps:[base,base]},
    {total_apps:2,apps:[base,{name:'unrelated-other'}]},
    {total_apps:2,apps:[base,{name:'unrelated-other',network:null}]},
    {total_apps:2,apps:[base,{name:'unrelated-other',network:''}]},
    {total_apps:2,apps:[base,{name:'unrelated-other',network:'other/default'}]},
    {total_apps:2,apps:[base,{name:'unrelated-other',network:'a'.repeat(64)}]},
    {total_apps:2,apps:[base,{name:'unrelated-other',network:'CORTEX'}]},
    {total_apps:2,apps:[base,null]},
    {total_apps:1,apps:[{name:'not valid',network:'default'}]},
    {total_apps:0,apps:[base]},
    {total_apps:-1,apps:[]},
    {total_apps:1.5,apps:[base]},
    {total_apps:201,apps:Array.from({length:201},(_,i)=>({name:'n'+i,network:'default'}))},
    {total_apps:1,apps:[base],page:2},
    {total_apps:1,apps:[base],errors:[{message:'private'}]},
    [],null,{},'provider secret billing', 'x'.repeat(66000)
  ];
  for(const entry of bad){
    const x=mock({inventoryResponse:entry});
    const response=await x.run(post('network-readonly'));
    assert.equal(response.status,503,JSON.stringify(entry).slice(0,80));
    assert.deepEqual(x.calls.map(c=>c.method),['POST','GET']);
    const output=JSON.stringify(await response.json());
    assert.equal(output.includes('unrelated-cortex'),false);
    assert.equal(output.includes('provider secret billing'),false);
    assert.equal(output.includes('fm2_'),false);
    assert.equal(output.includes('total_apps'),false);
  }
  for(const inventoryStatus of [201,301,401,403,404,429,503]){
    const x=mock({inventoryStatus});
    assert.equal((await x.run(post('network-readonly'))).status,503);
    assert.deepEqual(x.calls.map(c=>c.method),['POST','GET']);
  }
  const x=mock({inventoryResponse:{total_apps:0,apps:[]}});
  const result=await x.run(post('network-readonly'));
  assert.equal(result.status,200);
  assert.equal((await result.json()).fly_6pn_app_inventory_shape_verified,true);
});
test('live read-only source/run nonce vacancy proof rejects foreign app or WireGuard peer and leaks nothing',async()=>{
 for(const bad of [{scopeAppCollision:true},{scopePeerCollision:true}]){
   const x=mock(bad);
   const response=await x.run(post('network-readonly'));
   assert.equal(response.status,503,JSON.stringify(bad));
   const obj=JSON.stringify(await response.json());
   for(const secret of ['foreign-cortex','fdaa:', 'FlyV1','wireGuardPeers',
     'zephyr-v3-6pn-','pubkey','unrelated-cortex'])
     assert.equal(obj.includes(secret),false,secret);
   assert.equal(x.calls.filter(c=>c.method!=='GET'&&c.method!=='POST').length,0);
   assert.deepEqual(x.calls.map(c=>c.method),
     bad.scopeAppCollision?['POST','GET']:['POST','GET','POST']);
 }
});
test('original main-push read-only identity cannot become paid 6PN before/after-create guard',async()=>{
 const x=mock();
 for(const phase of ['before-create','after-create']){
   const response=await x.broker('network-inspect',{...context(),phase});
   assert.equal(response.status,403);
 }
 assert.equal(x.calls.length,0);
});
test('missing private Fly binding/credential cannot probe provider or return inferred paid flag',async()=>{
  const x=mock({tokenPresent:false});
  assert.equal((await x.run(post('network-readonly'))).status,503);
  assert.equal(x.calls.length,0);
  const y=mock();
  const noBinding=await controller(post('network-readonly'),{},{fetcher:async url=>{
    assert.equal(url,jwks);return json({keys:[pub]});
  }});
  assert.equal(noBinding.status,503);
});


test('provider live peer GraphQL shape accepts a complete mixed-network inventory but never exposes CORTEX or keys',async()=>{
  const foreign={name:'cortex-existing',network:'default',pubkey:Buffer.alloc(32,3).toString('base64')};
  const owned={name:'other-service',network:'other-6pn',pubkey:Buffer.alloc(32,4).toString('base64')};
  const x=mock({peerResponse:{data:{organization:{id:orgGlobalID,slug:'personal',
    wireGuardPeers:{totalCount:2,nodes:[foreign,owned]}}}}});
  const response=await x.run(post('network-readonly'));
  assert.equal(response.status,200);
  const out=await response.json();
  assert.equal(out.fly_6pn_peer_inventory_shape_verified,true);
  assert.deepEqual(x.calls.map(c=>c.method),['POST','GET','POST']);
  for(const secret of ['cortex-existing','other-service',foreign.pubkey,owned.pubkey,
    'wireGuardPeers','other-6pn','totalCount'])
    assert.equal(JSON.stringify(out).includes(secret),false);
  assert.equal(out.custom_6pn_permission_verified,false);
  assert.equal(out.fly_resources_created,false);
  assert.equal(out.mainnet_authorized,false);
});
test('Fly real peer GraphQL readback fails closed on truncated, unpinned, malformed and ambiguous inventories',async()=>{
  const key=Buffer.alloc(32,5).toString('base64');
  const foreign={name:'unrelated-CORTEX',network:'default',pubkey:key};
  const valid={data:{organization:{slug:'personal',wireGuardPeers:{
    totalCount:1,nodes:[foreign]}}}};
  const changePeer=props=>({data:{organization:{slug:'personal',wireGuardPeers:{
    totalCount:1,nodes:[{...foreign,...props}]}}}});
  const cases=[
    null,[],{},'BROKEN', 'x'.repeat(66000),
    {errors:[{message:'private CORTEX settings'}],data:valid.data},
    {...valid,extensions:{provider:'untrusted'}},
    {data:{organization:null}},
    {data:{organization:{slug:'CORTEX',wireGuardPeers:valid.data.organization.wireGuardPeers}}},
    {data:{organization:{slug:'personal',wireGuardPeers:null}}},
    {data:{organization:{slug:'personal',wireGuardPeers:{totalCount:1,nodes:[]}}}},
    {data:{organization:{slug:'personal',wireGuardPeers:{totalCount:0,nodes:[foreign]}}}},
    {data:{organization:{slug:'personal',wireGuardPeers:{totalCount:201,nodes:[]}}}},
    {data:{organization:{slug:'personal',wireGuardPeers:{totalCount:1.5,nodes:[foreign]}}}},
    {data:{organization:{slug:'personal',wireGuardPeers:{totalCount:1,nodes:[foreign],pageInfo:{hasNextPage:true}}}}},
    {data:{organization:{slug:'personal',wireGuardPeers:{totalCount:2,nodes:[foreign,foreign]}}}},
    changePeer({pubkey:Buffer.alloc(32).toString('base64')}),
    changePeer({pubkey:'bad'}),
    changePeer({name:''}),
    changePeer({name:'untrusted name'}),
    changePeer({network:null}),
    changePeer({network:''}),
    changePeer({network:'CORTEX'}),
    changePeer({network:'bad/network'}),
    changePeer({extra:'unverified'})
  ];
  for(const peerResponse of cases){
    const x=mock({peerResponse});
    const response=await x.run(post('network-readonly'));
    assert.equal(response.status,503,JSON.stringify(peerResponse)?.slice(0,100));
    const out=JSON.stringify(await response.json());
    assert.equal(out.includes(key),false);
    assert.equal(out.includes('CORTEX'),false);
    assert.equal(out.includes('FlyV1'),false);
    assert.equal(out.includes('wireGuardPeers'),false);
    assert.deepEqual(x.calls.map(c=>c.method),['POST','GET','POST']);
  }
  for(const peerStatus of [201,301,401,403,429,500,503]){
    const x=mock({peerStatus});
    assert.equal((await x.run(post('network-readonly'))).status,503);
    assert.deepEqual(x.calls.map(c=>c.method),['POST','GET','POST']);
  }
});
