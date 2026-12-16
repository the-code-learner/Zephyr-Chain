import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,webcrypto} from 'node:crypto';
import {handle,claimsAllowed,machinePayload,appName,exactRunPrivateNetwork,exitCode} from './zephyr-v3-fly-controller.mjs';
import {handleZephyrV3FlyBroker} from './zephyr-v3-shared-fly-broker.mjs';

if(!globalThis.crypto)globalThis.crypto=webcrypto;
const keys=generateKeyPairSync('rsa',{modulusLength:2048});
const pub=keys.publicKey.export({format:'jwk'});
const jwtKey={...pub,kid:'source-only-test-kid',use:'sig',alg:'RS256'};
const base='https://v3-fly.example/_zephyr/v3/fly/v1/';
const timestamp=()=>Math.floor(Date.now()/1000);
const sha='a'.repeat(40);
const context=()=>({
  iss:'https://token.actions.githubusercontent.com',
  aud:'zephyr-v3-fly-source-smoke-v1',
  repository:'the-code-learner/Zephyr-Chain',repository_id:'1014484821',
  repository_owner_id:'142033899',repository_visibility:'public',
  runner_environment:'github-hosted',
  workflow_ref:'the-code-learner/Zephyr-Chain/.github/workflows/v3-fly-machine-source.yml@refs/heads/main',
  ref:'refs/heads/main', event_name:'workflow_dispatch',
  sub:'repo:the-code-learner/Zephyr-Chain:ref:refs/heads/main',
  sha,run_id:'123456789',run_attempt:'1',
  iat:timestamp(),nbf:timestamp()-1,exp:timestamp()+600
});
const enc=o=>Buffer.from(JSON.stringify(o)).toString('base64url');
function jwt(claims=context(),privateKey=keys.privateKey){
  const payload=enc({alg:'RS256',kid:jwtKey.kid})+'.'+enc(claims);
  return payload+'.'+sign('RSA-SHA256',Buffer.from(payload),privateKey).toString('base64url');
}
const nonce='9'.repeat(32);
const input=(overrides={})=>({...{nonce,runID:'123456789',runAttempt:'1',sourceSHA:sha},...overrides});
function post(path,body=input(),token=jwt()){
  return new Request(base+path,{method:'POST',
    headers:{authorization:'Bearer '+token,'content-type':'application/json'},
    body:JSON.stringify(body)});
}
const json=(obj,status=200)=>new Response(JSON.stringify(obj),{status,headers:{'content-type':'application/json'}});
function db(){
  const records=new Map();
  return {records,prepare(sql){
    return {bind(...args){
      return {async first(){return records.get(args[0])||null;},
        async run(){
          if(sql.startsWith('INSERT INTO')){
            const [id,source_sha,run_id,attempt,nonceValue,app_name,created_ms,deadline_ms]=args;
            if(records.has(id)||[...records.values()].some(j=>j.state!=='CLEANED'))throw Error('D1 single-active conflict');
            records.set(id,{id,source_sha,run_id,attempt,nonce:nonceValue,app_name,created_ms,deadline_ms,state:'CREATING_APP'});
            return {meta:{changes:1}};
          }
          if(sql.startsWith('UPDATE ')){
            const fields=sql.slice(sql.indexOf(' SET ')+5,sql.indexOf(' WHERE ')).split(',').map(s=>s.trim().split('=')[0]);
            const id=args.at(-1),rec=records.get(id);
            if(!rec)return {meta:{changes:0}};
            fields.forEach((f,i)=>rec[f]=args[i]);
            return {meta:{changes:1}};
          }
          throw Error('unapproved SQL');
        }};
      }};
    }};
}
function mockFly({create=201,machine=201,machineId='abcdef01234567',getMachine=200,exit=0,appMissing=true,tamperedImage=false,omitServices=false,addPublicService=false,omitAutoDestroy=false,enableAutoDestroy=false,nullAutoDestroy=false,invalidAutoDestroy=false,
    appReadStatus=200,appReadWrongNetwork=false,appReadMissingNetwork=false,appReadWrongName=false,
    appReadWrongOrg=false,appReadMissingOrg=false,
    preForeignApp=false,postForeignApp=false,preForeignPeer=false,postForeignPeer=false,
    ownedInventoryWrongNetwork=false,postOwnedInvisibleReadCount=0,
    appInventoryMalformed=false,peerInventoryMalformed=false}={}){
  const calls=[],inspections=[];
  let deleted=false,created=false,postOwnedInventoryReads=0;
  const fetcher=async (url,options)=>{
    if(url==='https://token.actions.githubusercontent.com/.well-known/jwks'){
      return json({keys:[jwtKey]});
    }
    const method=options?.method;
    if(url==='https://api.machines.dev/v1/apps?org_slug=personal'&&method==='GET'){
      inspections.push({method,url});
      if(appInventoryMalformed)return json({total_apps:2,apps:[]});
      const network=exactRunPrivateNetwork({sha,run:'123456789',attempt:'1'},nonce);
      const apps=[{name:'unrelated-cortex',network:'default'}];
      // A foreign-org app may not appear in a complete PERSONAL-org list.
      if(created&&!appReadWrongOrg){
        postOwnedInventoryReads++;
        if(postOwnedInventoryReads>postOwnedInvisibleReadCount)
          apps.push({name:appName({run:'123456789'},nonce),
            network:ownedInventoryWrongNetwork?'default':network});
      }
      if(created?postForeignApp:preForeignApp)
        apps.push({name:'foreign-cortex',network});
      return json({total_apps:apps.length,apps});
    }
    if(url==='https://api.fly.io/graphql'&&method==='POST'){
      const input=JSON.parse(options.body);
      inspections.push({method,url,body:input});
      if(input.query==='query { organization(slug: "personal") { id slug paidPlan } }')
        return json({data:{organization:{
          id:'Organization_ZephyrPrivateNonNumericTest',slug:'personal',paidPlan:false}}});
      if(!input.query.includes('wireGuardPeers'))throw Error('UNEXPECTED_FLY_GRAPHQL_ORG_QUERY');
      if(peerInventoryMalformed)return json({data:{organization:{
        id:'Organization_ZephyrPrivateNonNumericTest',slug:'personal',
        wireGuardPeers:{totalCount:2,nodes:[]}}}});
      const network=exactRunPrivateNetwork({sha,run:'123456789',attempt:'1'},nonce);
      const peers=(created?postForeignPeer:preForeignPeer)?
        [{name:'foreign-cortex',network,pubkey:Buffer.alloc(32,3).toString('base64')}]:[];
      return json({data:{organization:{
        id:'Organization_ZephyrPrivateNonNumericTest',slug:'personal',
        wireGuardPeers:{totalCount:peers.length,nodes:peers}}}});
    }
    calls.push({url,method,body:options?.body?JSON.parse(options.body):null});
    if(url==='https://api.machines.dev/v1/apps'&&method==='POST'){
      created=create===201;
      return json({},create);
    }
    if(url.endsWith('/machines')&&method==='POST')
      return json({id:machineId},machine);
    if(url.includes('/machines/')&&method==='GET')
      {
      const config={...machinePayload(sha).config,
        image:tamperedImage?'registry-1.docker.io/library/golang:1.26.6-bookworm':machinePayload(sha).config.image};
      if(omitAutoDestroy)delete config.auto_destroy;
      if(enableAutoDestroy)config.auto_destroy=true;
      if(nullAutoDestroy)config.auto_destroy=null;
      if(invalidAutoDestroy)config.auto_destroy='false';
      if(omitServices)delete config.services;
      if(addPublicService)config.services=[{protocol:'tcp',internal_port:8080}];
      return json({id:machineId,name:machinePayload(sha).name,region:'iad',config,
        state:'stopped',events:[{request:{exit_event:{exit_code:exit}}}]},getMachine);
    }
    if(url.includes('?force=true')&&method==='DELETE'){deleted=true;return json({},202);}
    if(method==='GET'&&url.endsWith('/'+appName({run:'123456789'},nonce))){
      if(deleted)return json({},appMissing?404:200);
      const network=exactRunPrivateNetwork({sha,run:'123456789',attempt:'1'},nonce);
      const result={name:appReadWrongName?'unrelated-cortex':appName({run:'123456789'},nonce),
        network:appReadWrongNetwork?'default':network,
        organization:{slug:appReadWrongOrg?'unrelated-cortex':'personal'}};
      if(appReadMissingNetwork)delete result.network;
      if(appReadMissingOrg)delete result.organization;
      return json(result,appReadStatus);
    }
    if(method==='GET')return json({},appMissing?404:200);
    throw Error('unexpected Fly API URL '+url+' '+method);
  };
  return {fetcher,calls,inspections};
}
const token='FlyV1 fm2_'+'X'.repeat(60);
function environment(mock=mockFly()){
  return {FLY_V3_DB:db(),FLY_SHARED_INTERNAL:{
    fetch:async request=>{
      const response=await handleZephyrV3FlyBroker(request,
        {FLY_READONLY_TOKEN:token},{fetcher:mock.fetcher});
      return response||json({kind:'ZEPHYR_V3_BROKER_NO_ROUTE'},404);
    }
  }};
}

test('isolated 6PN per-run network derivation refuses malformed, forged and aliasing source',()=>{
 const p={sha,run:'123456789',attempt:'1'};
 const n=exactRunPrivateNetwork(p,nonce);
 assert.equal(n,'zephyr-v3-6pn-aaaaaaaaaaaa-123456789-1-9999999999999999');
 for(const c of [
   {...p,sha:'b'+sha.slice(1)},
   {...p,run:'123456788'},
   {...p,attempt:'2'}
 ])assert.notEqual(exactRunPrivateNetwork(c,nonce),n);
 assert.notEqual(exactRunPrivateNetwork(p,'8'+nonce.slice(1)),n);
 for(const [c,x] of [[{...p,sha:'short'},nonce],[{...p,attempt:'0'},nonce],
   [{...p,run:'123456789'},'bad'],[null,nonce]]){
   assert.throws(()=>exactRunPrivateNetwork(c,x),/V3_6PN_NO_GO_/);
 }
 assert.ok(n.length<=63);
 assert.notEqual(n,'default');
 assert.equal(n.includes('cortex'),false);
});
test('original signed protected source cannot create a paid app when provider 6PN inventory is occupied or malformed',async()=>{
  for(const opts of [{preForeignApp:true},{preForeignPeer:true},
    {appInventoryMalformed:true},{peerInventoryMalformed:true}]){
    const fly=mockFly(opts),environmentV3=environment(fly);
    const response=await handle(post('start'),environmentV3,{fetcher:fly.fetcher});
    assert.equal(response.status,503,JSON.stringify(opts));
    const result=await response.json();
    assert.equal(result.mainnet_authorized,false);
    assert.equal(JSON.stringify(result).includes('foreign-cortex'),false);
    assert.equal(fly.calls.length,0,'no Fly mutation, app GET or D1 write on pre-create failure');
    assert.equal(environmentV3.FLY_V3_DB.records.size,0);
    assert.ok(fly.inspections.length>0);
  }
});
test('post-create complete provider inventory rejects foreign app/peer and deletes only owned app before Machine',async()=>{
  for(const opts of [{postForeignApp:true},{postForeignPeer:true}]){
    const fly=mockFly(opts),environmentV3=environment(fly);
    const response=await handle(post('start'),environmentV3,{fetcher:fly.fetcher,pause:async()=>{}});
    assert.equal(response.status,503,JSON.stringify(opts));
    const result=await response.json();
    assert.equal(result.state,'ZEPHYR_V3_FLY_6PN_SCOPED_POSTCREATE_UNVERIFIED');
    assert.equal(result.app_cleanup_http_404_verified,true);
    assert.deepEqual(fly.calls.map(x=>x.method),['POST','GET','DELETE','GET']);
    assert.equal(fly.calls.some(x=>x.url.endsWith('/machines')),false);
    assert.ok(fly.inspections.length>=3);
  }
});
test('health and arbitrary routes reveal no CORTEX or Fly control',async()=>{
  let h=await (await handle(new Request(base+'health'))).json();
  assert.equal(h.fly_machine_launched,false);
  assert.equal(h.mainnet_authorized,false);
  assert.equal((await handle(new Request('https://v3-fly.example/_zephyr/mixed/v1/start'))).status,404);
  assert.equal((await handle(new Request(base+'start'))).status,404);
});
test('shared Worker binding advertised without copying a token and V2 endpoint still denied',async()=>{
  const mock=mockFly();
  const env={FLY_V3_DB:db(),FLY_SHARED_INTERNAL:{fetch:async()=>json({},404)}};
  const health=await (await handle(new Request(base+'health'),env)).json();
  assert.equal(health.shared_worker_service_binding_configured,true);
  assert.equal(health.shared_fly_broker_v3_verified,false);
  const out=await (await handle(post('start'),env,{fetcher:mock.fetcher})).json();
  assert.equal(out.state,'ZEPHYR_V3_FLY_SHARED_BROKER_ROUTE_UNAVAILABLE');
  assert.equal(mock.calls.length,0);
});
test('private V3-only capability probe forwards scoped OIDC, never token, and refuses absent backend',async()=>{
  const mock=mockFly();
  let called=0;
  const env={FLY_V3_DB:db(),FLY_SHARED_INTERNAL:{fetch:async(request)=>{
    called++;
    assert.equal(request.method,'POST');
    assert.equal(new URL(request.url).pathname,'/_zephyr/v3/fly/v1/capabilities');
    assert.ok(request.headers.get('authorization').startsWith('Bearer '));
    const data=await request.json();
    assert.equal(data.sourceSHA,sha);
    assert.deepEqual(Object.keys(data).sort(),['nonce','runAttempt','runID','sourceSHA']);
    return json({state:'ZEPHYR_V2_ONLY'},404);
  }}};
  const res=await handle(post('backend-capability'),env,{fetcher:mock.fetcher});
  assert.equal(res.status,503);
  assert.equal((await res.json()).state,'ZEPHYR_V3_FLY_SHARED_BROKER_ROUTE_UNAVAILABLE');
  assert.equal(called,1);
  assert.equal(mock.calls.length,0);
});
test('private broker capability response must match exact V3 kind, signed SHA and run',async()=>{
  const mock=mockFly();
  const baseCapability={
    kind:'zephyr-v3-fly-existing-token-broker-v1',
    v3_source_smoke:true,sourceSHA:sha,runID:'123456789',runAttempt:'1',
    fly_api_proxy_ready:true,fly_6pn_source_contract_v1_ready:true,
    mainnetAuthorized:false
  };
  for (const corrupted of [{sourceSHA:'b'.repeat(40)},
    {kind:'zephyr-v2-mixed-fly'},
    {mainnetAuthorized:true},{fly_api_proxy_ready:false},
    {fly_6pn_source_contract_v1_ready:false},
    {fly_6pn_source_contract_v1_ready:null}]){
    const env={FLY_SHARED_INTERNAL:{fetch:async()=>json({...baseCapability,...corrupted})}};
    const res=await handle(post('backend-capability'),env,{fetcher:mock.fetcher});
    assert.equal(res.status,503);
    assert.equal((await res.json()).state,'ZEPHYR_V3_FLY_SHARED_BROKER_INVALID_RESPONSE');
  }
  const env={FLY_SHARED_INTERNAL:{fetch:async()=>json(baseCapability)}};
  const res=await handle(post('backend-capability'),env,{fetcher:mock.fetcher});
  assert.equal(res.status,200);
  const p=await res.json();
  assert.equal(p.shared_fly_broker_v3_verified,true);
  assert.equal(p.fly_6pn_source_contract_v1_ready,true);
  assert.equal(p.fly_machine_launched,false);
  assert.equal(mock.calls.length,0);
});
test('capability probe is not public; forged OIDC never reaches shared Worker',async()=>{
  const mock=mockFly();let hits=0;
  const env={FLY_SHARED_INTERNAL:{fetch:async()=>{hits++;return json({})}}};
  const res=await handle(post('backend-capability',input(),jwt({...context(),aud:'wrong'})),
    env,{fetcher:mock.fetcher});
  assert.equal(res.status,401);
  assert.equal(hits,0);
  assert.equal(mock.calls.length,0);
});
test('source pin command has no public services, no V2/P256, Go 1.27 and real V3 tests',()=>{
  const vm=machinePayload(sha);
  assert.equal(vm.config.image,'registry-1.docker.io/library/golang:1.27.4-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34');
  assert.equal(vm.skip_service_registration,true);
  assert.deepEqual(vm.config.services,[]);
  assert.equal(vm.config.restart.policy,'no');
  assert.equal(vm.config.auto_destroy,false);
  const command=vm.config.init.exec.join(' ');
  for(const s of ['test "$(git rev-parse HEAD)"',sha,
    'go run ./cmd/zephyr-v3-sourceguard -root .',
    'RealMLDSATwoPhaseQuorumsAndCanonicalWire',
    'HybridTLSRealHandshakeAndExporterSymmetry',
    'HybridTLSClassicalOnlyServerNoFallback',
    'HybridTLSRefusesUnpinnedTrustAndUnsafeNegotiatedGroups',
    'TwoRealOSProcessMutualPeerIdentityWireAndReplayRefusal',
    'PeerLabRejectsPublicListeningAndInvalidUnconfiguredRequest'])
      assert.ok(command.includes(s),s);
  assert.ok(!/v2-lab|P-256|openssl|FLY_V3_TOKEN/.test(command));
  assert.throws(()=>machinePayload('x;rm -rf /'));
  assert.ok(/^zephyr-v3-fly-/.test(appName({run:'123456789'},nonce)));
  assert.equal(exitCode({events:[{request:{exit_event:{exit_code:0}}}]}),0);
});
test('real RSA JWT verified; wrong repo, workflow, ref, event, audience and signature rejected',async()=>{
  const t=timestamp();
  for(const modification of [
    {event_name:'pull_request'},{ref:'refs/heads/feature/bypass'},
    {workflow_ref:'the-code-learner/Zephyr-Chain/.github/workflows/v2-mixed-gh-fly-live.yml@refs/heads/main'},
    {aud:'zephyr-v2-fly-mixed-worker-v1'},{repository_id:'9999'},
    {exp:t-1},{nbf:t+120}
  ]){
    const c={...context(),...modification};
    assert.equal(claimsAllowed(c,t),false,JSON.stringify(modification));
    const {fetcher}=mockFly();
    const response=await handle(post('start',input(),jwt(c)),environment(),{fetcher});
    assert.equal(response.status,401);
  }
  const different=generateKeyPairSync('rsa',{modulusLength:2048}).privateKey;
  const {fetcher}=mockFly();
  assert.equal((await handle(post('start',input(),jwt(context(),different)),environment(),{fetcher})).status,401);
});
test('chunked oversized OIDC-authorized body is rejected before JSON decode and Fly API calls',async()=>{
  const mock=mockFly();
  const stream=new ReadableStream({start(controller){
    controller.enqueue(new TextEncoder().encode(' '.repeat(2048)));
    controller.close();
  }});
  const request=new Request(base+'start',{method:'POST',
    headers:{authorization:'Bearer '+jwt(),'content-type':'application/json'},
    body:stream,duplex:'half'});
  const response=await handle(request,environment(),{fetcher:mock.fetcher});
  assert.equal(response.status,413);
  assert.equal((await response.json()).state,'ZEPHYR_V3_FLY_BODY_TOO_LARGE');
  assert.equal(mock.calls.length,0);
});
test('oversized GitHub JWKS response fails authentication before any Fly request',async()=>{
  const mock=mockFly();
  const fetcher=async (url,options)=>{
    if(url.endsWith('/.well-known/jwks'))return new Response(' '.repeat(70000),{status:200});
    return mock.fetcher(url,options);
  };
  const response=await handle(post('start'),environment(),{fetcher});
  assert.equal(response.status,401);
  assert.equal(mock.calls.length,0);
});
test('missing dedicated Fly binding rejects valid OIDC and NEVER calls Fly or CORTEX',async()=>{
  const mock=mockFly();
  const response=await handle(post('start'),{}, {fetcher:mock.fetcher});
  assert.equal(response.status,503);
  assert.equal((await response.json()).state,'ZEPHYR_V3_FLY_DB_UNAVAILABLE');
  assert.equal(mock.calls.length,0);
});
test('source mismatch and arbitrary input fields fail without a Fly request',async()=>{
  const mock=mockFly();const env=environment(mock);
  for(const overrides of [{sourceSHA:'b'.repeat(40)},{runAttempt:'2'},
    {nonce:'bad'},{extra:'command'}]){
    const response=await handle(post('start',input(overrides)),env,{fetcher:mock.fetcher});
    assert.equal(response.status,400);
  }
  assert.equal(mock.calls.length,0);
});
test('one API-verified VM, no second paid VM, source-only exit 0 and exact-app 404 cleanup',async()=>{
  const mock=mockFly();const env=environment(mock);
  const create=await (await handle(post('start'),env,{fetcher:mock.fetcher})).json();
  assert.equal(create.state,'ZEPHYR_V3_FLY_MACHINE_CREATED_API');
  assert.equal(create.machine_created_verified,true);
  assert.equal(create.mainnet_authorized,false);
  assert.equal(mock.calls.length,3);
  assert.equal(mock.calls[0].method,'POST');
  const network=exactRunPrivateNetwork({sha,run:'123456789',attempt:'1'},nonce);
  assert.deepEqual(mock.calls[0].body,{name:appName({run:'123456789'},nonce),org_slug:'personal',network});
  assert.equal(network,'zephyr-v3-6pn-aaaaaaaaaaaa-123456789-1-9999999999999999');
  assert.equal(mock.calls[1].method,'GET');
  assert.equal(mock.calls[1].url,'https://api.machines.dev/v1/apps/'+appName({run:'123456789'},nonce));
  assert.equal(mock.calls[2].body.config.services.length,0);
  assert.equal((await handle(post('start'),env,{fetcher:mock.fetcher})).status,409);
  assert.equal((await handle(post('start',input({nonce:'8'.repeat(32)})),env,{fetcher:mock.fetcher})).status,409);
  assert.equal(mock.calls.length,3);
  const status=await (await handle(post('status'),env,{fetcher:mock.fetcher})).json();
  assert.equal(status.machine_api_verified,true);
  assert.equal(status.source_tests_exit_zero,true);
  assert.equal(status.executed_bft_finality_verified,false);
  const cleaned=await (await handle(post('cleanup'),env,{fetcher:mock.fetcher})).json();
  assert.equal(cleaned.app_deleted_verified,true);
  assert.equal(cleaned.state,'FLY_V3_APP_ABSENT_404_VERIFIED');
  assert.equal(mock.calls.at(-2).method,'DELETE');
  assert.ok(mock.calls.at(-2).url.includes('/zephyr-v3-fly-'));
  assert.ok(mock.calls.at(-2).url.endsWith('?force=true'));
  assert.equal(mock.calls.at(-1).method,'GET');
});
test('ambiguous app POST is NOT retried and cannot delete an unproven app',async()=>{
  const mock=mockFly({create:503});const env=environment(mock);
  const response=await (await handle(post('start'),env,{fetcher:mock.fetcher})).json();
  assert.equal(response.state,'ZEPHYR_V3_FLY_APP_CREATE_NOT_PROVEN');
  assert.equal(mock.calls.length,1);
  assert.equal((await handle(post('start'),env,{fetcher:mock.fetcher})).status,409);
  const cleanup=await handle(post('cleanup'),env,{fetcher:mock.fetcher});
  assert.equal(cleanup.status,409);
  assert.equal(mock.calls.length,1);
});
test('failed machine POST cleans ONLY app created with prior real HTTP 201',async()=>{
  const mock=mockFly({machine:503});const env=environment(mock);
  const result=await (await handle(post('start'),env,{fetcher:mock.fetcher})).json();
  assert.equal(result.state,'FLY_V3_APP_ABSENT_404_VERIFIED');
  assert.equal(mock.calls.length,5);
  assert.equal(mock.calls[3].method,'DELETE');
  assert.equal(mock.calls[4].method,'GET');
});
test('wrong provider-saved 6PN, app identity or org denies VM and dedicated IPv4, deletes exact app',async()=>{
  for(const options of [
    {appReadStatus:404},{appReadStatus:503},{appReadWrongNetwork:true},
    {appReadWrongName:true}
  ]){
    const mock=mockFly(options),env=environment(mock);
    const response=await handle(post('start'),env,{fetcher:mock.fetcher});
    assert.equal(response.status,503,JSON.stringify(options));
    const data=await response.json();
    assert.equal(data.state,'ZEPHYR_V3_FLY_APP_6PN_PROVIDER_READBACK_UNVERIFIED');
    const expectedClass=options.appReadStatus?
      'GET_HTTP_UNVERIFIED':options.appReadWrongNetwork?
      'GET_EXPLICIT_WRONG_6PN':options.appReadWrongName?
      'GET_EXACT_APP_NAME_UNVERIFIED':'GET_ORGANIZATION_SLUG_UNVERIFIED';
    assert.equal(data.app_readback_failure_class,expectedClass);
    assert.equal(data.app_get_http_status,options.appReadStatus||200);
    assert.equal(data.app_cleanup_http_404_verified,true);
    assert.equal(data.fly_machine_launched,false);
    assert.equal(data.mainnet_authorized,false);
    assert.deepEqual(mock.calls.map(c=>c.method),['POST','GET','DELETE','GET']);
    assert.equal(mock.calls.some(c=>c.url.endsWith('/machines')),false);
    assert.equal(JSON.stringify(data).includes('cortex'),false);
    assert.equal(JSON.stringify(data).includes('FlyV1'),false);
    assert.equal((await handle(post('start'),env,{fetcher:mock.fetcher})).status,409);
  }
});
test('Fly exact-app GET omitted 6PN; independent COMPLETE provider app+peer inventory MUST prove membership before VM',async()=>{
  const mock=mockFly({appReadMissingNetwork:true}),env=environment(mock);
  const started=await handle(post('start'),env,{fetcher:mock.fetcher});
  assert.equal(started.status,200);
  const data=await started.json();
  assert.equal(data.machine_created_verified,true);
  assert.equal(data.state,'ZEPHYR_V3_FLY_MACHINE_CREATED_API');
  assert.equal(data.executed_bft_finality_verified,false);
  assert.equal(mock.calls.some(x=>x.url.endsWith('/machines')&&x.method==='POST'),true);
  assert.ok(mock.inspections.filter(x=>x.url.endsWith('/apps?org_slug=personal')).length>=2,
    'complete list called independently BEFORE and AFTER app creation');
  assert.ok(mock.inspections.some(x=>x.url==='https://api.fly.io/graphql'),
    'complete provider peer inventory required before Machine');
  const cleaned=await handle(post('cleanup'),env,{fetcher:mock.fetcher});
  assert.equal(cleaned.status,200);
  assert.equal((await cleaned.json()).app_deleted_verified,true);
});
test('Fly exact-app GET omits 6PN but independent owned app inventory WRONG network: NO Machine',async()=>{
  const mock=mockFly({appReadMissingNetwork:true,ownedInventoryWrongNetwork:true}),env=environment(mock);
  const response=await handle(post('start'),env,{fetcher:mock.fetcher,pause:async()=>{}});
  assert.equal(response.status,503);
  const result=await response.json();
  assert.equal(result.state,'ZEPHYR_V3_FLY_6PN_SCOPED_POSTCREATE_UNVERIFIED');
  assert.equal(result.app_cleanup_http_404_verified,true);
  assert.equal(result.fly_machine_launched,false);
  assert.equal(mock.calls.some(x=>x.url.endsWith('/machines')),false);
  assert.equal(result.mainnet_authorized,false);
});
test('Fly exact-app GET omitted organization; separate COMPLETE personal-org app/peer inventory still proves original app and runs VM',async()=>{
  const mock=mockFly({appReadMissingOrg:true}),env=environment(mock);
  const started=await handle(post('start'),env,{fetcher:mock.fetcher});
  assert.equal(started.status,200);
  const data=await started.json();
  assert.equal(data.machine_created_verified,true);
  assert.equal(data.state,'ZEPHYR_V3_FLY_MACHINE_CREATED_API');
  assert.ok(mock.inspections.filter(x=>x.url==='https://api.machines.dev/v1/apps?org_slug=personal').length>=2);
  assert.ok(mock.inspections.some(x=>x.url==='https://api.fly.io/graphql'));
  const cleanup=await handle(post('cleanup'),env,{fetcher:mock.fetcher});
  assert.equal(cleanup.status,200);
  assert.equal((await cleanup.json()).app_deleted_verified,true);
});

test('6PN after-create eventual app listing visibility permits ONE machine only after complete real provider proof',async()=>{
 const fly=mockFly({postOwnedInvisibleReadCount:2}),env=environment(fly);
 const delays=[];
 const response=await handle(post('start'),env,{fetcher:fly.fetcher,
   pause:async ms=>{delays.push(ms);}});
 assert.equal(response.status,200,'bounded complete readbacks must permit legitimate eventual inventory visibility');
 const result=await response.json();
 assert.equal(result.machine_created_verified,true);
 assert.deepEqual(delays,[250,750]);
 const inventory=fly.inspections.filter(x=>x.url==='https://api.machines.dev/v1/apps?org_slug=personal');
 assert.equal(inventory.length,4,'one before-create and three independently revalidated after-create rosters');
 assert.deepEqual(fly.calls.map(x=>x.method).slice(0,3),['POST','GET','POST']);
 assert.equal(fly.calls.filter(x=>x.url==='https://api.machines.dev/v1/apps'&&x.method==='POST').length,1,
   'there must be NO repeated app creation during eventual consistency');
 const cleanup=await handle(post('cleanup'),env,{fetcher:fly.fetcher});
 assert.equal(cleanup.status,200);
 assert.equal((await cleanup.json()).app_deleted_verified,true);
});
test('unverified private 6PN after every bounded read-only retry refuses VM and proves exact cleanup 404',async()=>{
 const fly=mockFly({postOwnedInvisibleReadCount:100}),env=environment(fly);
 const delays=[];
 const response=await handle(post('start'),env,{fetcher:fly.fetcher,
   pause:async ms=>{delays.push(ms);}});
 assert.equal(response.status,503);
 const result=await response.json();
 assert.equal(result.state,'ZEPHYR_V3_FLY_6PN_SCOPED_POSTCREATE_UNVERIFIED');
 assert.equal(result.safe_6pn_failure_class,'ZEPHYR_V3_FLY_6PN_SCOPED_APP_COLLISION');
 assert.equal(result.scoped_read_attempts,4);
 assert.deepEqual(delays,[250,750,1750]);
 assert.equal(result.app_cleanup_http_404_verified,true);
 assert.equal(result.fly_machine_launched,false);
 assert.equal(result.mainnet_authorized,false);
 assert.deepEqual(fly.calls.map(x=>x.method),['POST','GET','DELETE','GET']);
 assert.equal(fly.calls.some(x=>x.url.endsWith('/machines')),false);
 assert.equal(JSON.stringify(result).includes('unrelated-cortex'),false);
 assert.equal(JSON.stringify(result).includes('FlyV1'),false);
 assert.equal((await handle(post('start'),env,{fetcher:fly.fetcher})).status,409,
   'ambiguous failed start cannot be replayed as a second paid app');
});
test('Fly GET organization absent but complete independent personal app inventory has no original app: NO Machine',async()=>{
  for(const opts of [{appReadWrongOrg:true},{appReadMissingOrg:true,ownedInventoryWrongNetwork:true}]){
    const mock=mockFly(opts),env=environment(mock);
    const response=await handle(post('start'),env,{fetcher:mock.fetcher,pause:async()=>{}});
    assert.equal(response.status,503,JSON.stringify(opts));
    const data=await response.json();
    assert.equal(data.state,'ZEPHYR_V3_FLY_6PN_SCOPED_POSTCREATE_UNVERIFIED');
    assert.equal(data.app_cleanup_http_404_verified,true);
    assert.equal(mock.calls.some(x=>x.url.endsWith('/machines')),false);
    assert.equal(data.mainnet_authorized,false);
  }
});
test('genuine Fly API ID plus exit 0 with changed image MUST NOT prove V3 source',async()=>{
  const mock=mockFly({tamperedImage:true});const env=environment(mock);
  await handle(post('start'),env,{fetcher:mock.fetcher});
  const result=await (await handle(post('status'),env,{fetcher:mock.fetcher})).json();
  assert.equal(result.state,'ZEPHYR_V3_FLY_SOURCE_CONFIG_UNVERIFIED_IMAGE');
  assert.deepEqual(result.config_mismatch_fields,['IMAGE']);
  assert.equal(JSON.stringify(result).includes('FLY_READONLY_TOKEN'),false);
  assert.equal(result.mainnet_authorized,false);
});
test('Fly API may omit empty services, but any actual public listener is rejected',async()=>{
  {
    const mock=mockFly({omitServices:true});const env=environment(mock);
    await handle(post('start'),env,{fetcher:mock.fetcher});
    const result=await (await handle(post('status'),env,{fetcher:mock.fetcher})).json();
    assert.equal(result.state,'ZEPHYR_V3_FLY_SOURCE_EXIT_0_API_VERIFIED');
  }
  {
    const mock=mockFly({addPublicService:true});const env=environment(mock);
    await handle(post('start'),env,{fetcher:mock.fetcher});
    const result=await (await handle(post('status'),env,{fetcher:mock.fetcher})).json();
    assert.equal(result.state,'ZEPHYR_V3_FLY_SOURCE_CONFIG_UNVERIFIED_SERVICES');
    assert.deepEqual(result.config_mismatch_fields,['SERVICES']);
  }
});
test('provider-machine mismatch never claims source test success',async()=>{
  const mock=mockFly({getMachine:404});const env=environment(mock);
  await handle(post('start'),env,{fetcher:mock.fetcher});
  const result=await (await handle(post('status'),env,{fetcher:mock.fetcher})).json();
  assert.equal(result.state,'ZEPHYR_V3_FLY_MACHINE_API_UNVERIFIED');
  assert.equal(result.executed_bft_finality_verified,false);
});

test('Fly omission of documented false auto_destroy is allowed but true/null/nonboolean remain denied',async()=>{
  {
    const mock=mockFly({omitAutoDestroy:true}),env=environment(mock);
    const start=await (await handle(post('start'),env,{fetcher:mock.fetcher})).json();
    assert.equal(start.machine_created_verified,true);
    const status=await handle(post('status'),env,{fetcher:mock.fetcher});
    assert.equal(status.status,200);
    const result=await status.json();
    assert.equal(result.state,'ZEPHYR_V3_FLY_SOURCE_EXIT_0_API_VERIFIED');
    assert.equal(result.machine_api_verified,true);
    assert.equal(result.source_tests_exit_zero,true);
    assert.equal(result.mainnet_authorized,false);
    const cleaned=await (await handle(post('cleanup'),env,{fetcher:mock.fetcher})).json();
    assert.equal(cleaned.app_deleted_verified,true);
  }
  for(const [options,reason] of [
    [{enableAutoDestroy:true},'AUTO_DESTROY_ENABLED'],
    [{nullAutoDestroy:true},'AUTO_DESTROY_NULL'],
    [{invalidAutoDestroy:true},'AUTO_DESTROY_INVALID']
  ]){
    const mock=mockFly(options),env=environment(mock);
    const created=await (await handle(post('start'),env,{fetcher:mock.fetcher})).json();
    assert.equal(created.machine_created_verified,true);
    const status=await handle(post('status'),env,{fetcher:mock.fetcher});
    assert.equal(status.status,503);
    const result=await status.json();
    assert.equal(result.state,'ZEPHYR_V3_FLY_SOURCE_CONFIG_UNVERIFIED_'+reason);
    assert.deepEqual(result.config_mismatch_fields,[reason]);
    assert.equal(result.source_tests_exit_zero,undefined);
    assert.equal(result.mainnet_authorized,false);
    assert.equal(JSON.stringify(result).includes(token),false);
    const cleaned=await (await handle(post('cleanup'),env,{fetcher:mock.fetcher})).json();
    assert.equal(cleaned.app_deleted_verified,true);
  }
});

test('WAN named RPC HTTP boundary: distinct signed original-run identity, exact method and sanitized response',async()=>{
  const wan=()=>({...context(),aud:'zephyr-v3-fly-floor-peer-v1',
    workflow_ref:'the-code-learner/Zephyr-Chain/.github/workflows/v3-fly-floor-wan.yml@refs/heads/main'});
  const calls=[];
  const flags={actualTunnelVerified:false,executedBFTFinalityVerified:false,mainnetAuthorized:false};
  const client=Buffer.alloc(32,7).toString('base64'),gateway=Buffer.alloc(32,8).toString('base64');
  let result={state:'WAN_MACHINE_CONFIG_CONFIRMED',...flags,machineCreatedVerified:true,guestReadyVerified:false,raw:'never expose'};
  const record=method=>async(auth,body)=>{calls.push({method,auth,body});return result;};
  const env={ZEPHYR_V3_WAN_HTTP_ENABLED:'reviewed-wan-http-v1',ZEPHYR_V3_WAN_HTTP_REVIEWED_SOURCE:sha,
    FLY_PEER_INTERNAL:{launchFloor:record('launchFloor'),managePeer:record('managePeer'),cleanupFloor:record('cleanupFloor'),
      recoverExpiredFloor:()=>{throw Error('operator capability called');}},
    FLY_SHARED_INTERNAL:{fetch:()=>{throw Error('legacy binding called');}}};
  const fetcher=async url=>{
    assert.equal(url,'https://token.actions.githubusercontent.com/.well-known/jwks');
    return json({keys:[jwtKey]});
  };
  const launch=input({material:{initialB64:'YQ==',historyB64:'Yg==',clientPublicB64:'Yw=='}});
  const run=async(path,body,claims=wan(),e=env)=>handle(post(path,body,jwt(claims)),e,{fetcher});
  assert.equal((await run('wan-launch',launch,wan(),{})).status,404);
  assert.equal((await run('wan-launch',launch,context())).status,401);
  assert.equal((await run('wan-launch',launch,{...wan(),ref:'refs/heads/feature'})).status,401);
  assert.equal((await run('wan-launch',launch,{...wan(),event_name:'push'})).status,401);
  assert.equal((await run('wan-launch',launch,{...wan(),sha:'b'.repeat(40)})).status,401);
  assert.equal((await run('wan-launch',{...launch,runID:'777'})).status,400);
  assert.equal((await run('wan-launch',{...launch,material:{...launch.material,seed:'secret'}})).status,400);
  assert.equal((await run('wan-launch',launch,wan(),{...env,FLY_PEER_INTERNAL:undefined})).status,503);
  assert.equal((await run('wan-recover',input())).status,404);
  assert.equal((await run('start',input())).status,401);
  assert.equal(calls.length,0);
  let r=await run('wan-launch',launch);
  assert.equal(r.status,200);
  let packet=await r.json();
  assert.equal(packet.machine_created_verified,true);
  assert.equal(packet.guest_ready_verified,false);
  assert.equal(packet.raw,undefined);
  assert.equal(packet.mainnet_authorized,false);
  assert.equal(calls[0].method,'launchFloor');
  const peer=input({operation:'add',client_pubkey:client});
  result={state:'PEER_ACTIVE_CONFIRMED',...flags,parameters:{clientAssignedIPv6:'fdaa:1:2:0:0:0:0:1/120',
    allowedIPs:'fdaa:1:2::/48',gatewayWireGuardPublicKey:gateway,gatewayEndpoint:'iad.gateway.6pn.dev:51820',
    independentPeerReadbackVerified:true,sourceOnly:true,mainnetAuthorized:false,raw:'never expose'}};
  r=await run('wan-peer',peer);
  assert.equal(r.status,200);
  packet=await r.json();
  assert.equal(packet.parameters.gatewayWireGuardPublicKey,gateway);
  assert.equal(packet.parameters.raw,undefined);
  assert.equal(calls[1].method,'managePeer');
  result.parameters.allowedIPs='::/0';
  assert.equal((await run('wan-peer',peer)).status,503);
  result={state:'PEER_REVOKED_CONFIRMED',...flags,exactPeerAbsent:true};
  assert.equal((await run('wan-peer',peer)).status,503);
  assert.equal((await run('wan-peer',{...peer,operation:'remove'})).status,200);
  result={state:'WAN_CLEANED_CONFIRMED',...flags,appDeletedVerified:true,exactPeerAbsent:true};
  assert.equal((await run('wan-cleanup',input({operation:'cleanup'}))).status,200);
  assert.equal(calls.at(-1).method,'cleanupFloor');
  result={...result,mainnetAuthorized:true};
  assert.equal((await run('wan-cleanup',input({operation:'cleanup'}))).status,503);
  result={state:'WAN_LAUNCH_UNCERTAIN',...flags,reason:'APP_CREATE_TIMESTAMP_STRING',raw:'private'};
  r=await run('wan-launch',launch);assert.equal(r.status,503);
  packet=await r.json();assert.equal(packet.launch_failure_reason,'APP_CREATE_TIMESTAMP_STRING');
  assert.equal(packet.raw,undefined);assert.equal(packet.mainnet_authorized,false);
  for(const reason of ['private provider error',{},null]){
   result={...result,reason};r=await run('wan-launch',launch);
   assert.equal((await r.json()).launch_failure_reason,undefined);
  }
  result={state:'WAN_CLEANUP_PENDING',...flags,reason:'APP_CREATE_TIMESTAMP_STRING'};
  r=await run('wan-cleanup',input({operation:'cleanup'}));
  assert.equal((await r.json()).launch_failure_reason,undefined);
});

test('WAN original runner OIDC preflight has no provider, private RPC or DB capability',async()=>{
  const wan=()=>({...context(),aud:'zephyr-v3-fly-floor-peer-v1',
    workflow_ref:'the-code-learner/Zephyr-Chain/.github/workflows/v3-fly-floor-wan.yml@refs/heads/main'});
  let jwks=0;
  const fetcher=async url=>{
    assert.equal(url,'https://token.actions.githubusercontent.com/.well-known/jwks');
    jwks++;
    return json({keys:[jwtKey]});
  };
  const env=new Proxy({}, {get(){throw Error('preflight must not access any environment binding');}});
  const run=async(body=input(),claims=wan())=>handle(post('wan-preflight',body,jwt(claims)),env,{fetcher});
  const ok=await run();
  assert.equal(ok.status,200);
  const packet=await ok.json();
  assert.equal(packet.state,'ZEPHYR_V3_WAN_ORIGINAL_RUN_OIDC_VERIFIED');
  assert.equal(packet.original_run_oidc_verified,true);
  assert.equal(packet.source_sha,sha);
  assert.equal(packet.nonce,input().nonce);
  assert.equal(packet.run_id,input().runID);
  assert.equal(packet.run_attempt,input().runAttempt);
  for(const k of ['fly_resources_created','provider_access_attempted','private_rpc_invoked','mainnet_authorized','executed_bft_finality_verified'])
    assert.equal(packet[k],false);
  for(const claims of [context(),{...wan(),ref:'refs/heads/feature'},{...wan(),event_name:'push'},
    {...wan(),workflow_ref:'the-code-learner/Zephyr-Chain/.github/workflows/other.yml@refs/heads/main'}])
    assert.equal((await run(input(),claims)).status,401);
  for(const body of [{...input(),runID:'777'},{...input(),material:{}},{...input(),nonce:'bad'},
    {...input(),operation:'launch'}, {...input(),sourceSHA:'b'.repeat(40)}])
    assert.equal((await run(body)).status,400);
  assert.ok(jwks>=1);
  assert.equal((await handle(new Request('https://unit.invalid/_zephyr/v3/fly/v1/wan-preflight'),env,{fetcher})).status,404);
});

test('WAN review rendezvous matches only separately configured exact scope and digest; never authorizes launch',async t=>{
  // Pin the real clock only for this test: +721 must never turn into
  // +720 during RSA verification across a wall-clock second boundary.
  const now=Date.now();
  t.mock.method(Date,'now',()=>now);
  const wan=()=>({...context(),aud:'zephyr-v3-fly-floor-peer-v1',
    workflow_ref:'the-code-learner/Zephyr-Chain/.github/workflows/v3-fly-floor-wan.yml@refs/heads/main'});
  const request=input({materialDigest:'c'.repeat(64)});
  const pin={...request,expiresAtUnix:timestamp()+120};
  const fetcher=async url=>{
    assert.equal(url,'https://token.actions.githubusercontent.com/.well-known/jwks');
    return json({keys:[jwtKey]});
  };
  const enabled='reviewed-status-v1';
  const env=(p=pin,mode=enabled)=>new Proxy({
    ZEPHYR_V3_WAN_REVIEW_STATUS_ENABLED:mode,ZEPHYR_V3_WAN_REVIEW_STATUS_PIN:JSON.stringify(p)
  },{get(target,key){if(!Object.hasOwn(target,key))throw Error('unexpected capability access');return target[key];}});
  const run=(o=request,c=wan(),e=env())=>handle(post('wan-review',o,jwt(c)),e,{fetcher});
  assert.equal((await run(request,wan(),env(pin,'disabled'))).status,404);
  assert.equal((await run(request,context())).status,401);
  assert.equal((await run({...request,runAttempt:'2'})).status,400);
  assert.equal((await run({...request,materialDigest:'bad'})).status,400);
  assert.equal((await run({...request,approved:true})).status,400);
  for(const p of [{...pin,sourceSHA:'b'.repeat(40)},{...pin,nonce:'a'.repeat(32)},
    {...pin,materialDigest:'d'.repeat(64)},{...pin,runID:'777'},{...pin,runAttempt:'2'},
    {...pin,expiresAtUnix:timestamp()-1},{...pin,expiresAtUnix:timestamp()},{...pin,expiresAtUnix:timestamp()+721},{...pin,extra:true}]){
    const r=await run(request,wan(),env(p));
    assert.equal(r.status,409);
    assert.equal((await r.json()).state,'WAN_REVIEW_NOT_CONFIRMED');
  }
  for(const delta of [1,720]){
    const boundary=await run(request,wan(),env({...pin,expiresAtUnix:timestamp()+delta}));
    assert.equal(boundary.status,200);
  }
  const r=await run();
  assert.equal(r.status,200);
  const packet=await r.json();
  assert.equal(packet.state,'WAN_REVIEW_PIN_MATCHED');
  assert.equal(packet.independent_review_pin_matched,true);
  for(const k of ['launch_authorized','provider_access_attempted','private_rpc_invoked','fly_resources_created','mainnet_authorized','executed_bft_finality_verified'])
    assert.equal(packet[k],false);
  assert.equal(packet.materialDigest,undefined);
  assert.equal(packet.nonce,undefined);
});
