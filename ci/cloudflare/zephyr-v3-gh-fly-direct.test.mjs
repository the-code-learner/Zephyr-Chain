import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,webcrypto} from 'node:crypto';
import {readFileSync,readdirSync} from 'node:fs';
import {handle,directMachinePayload,machinePayload,claimsAllowed,exactRunPrivateNetwork} from './zephyr-v3-fly-controller.mjs';
import {handleZephyrV3FlyBroker} from './zephyr-v3-shared-fly-broker.mjs';
if(!globalThis.crypto)globalThis.crypto=webcrypto;
const kp=generateKeyPairSync('rsa',{modulusLength:2048});
const pub={...kp.publicKey.export({format:'jwk'}),kid:'gh-fly-direct-test',use:'sig',alg:'RS256'};
const now=()=>Math.floor(Date.now()/1000);
const sha='a'.repeat(40),nonce='3'.repeat(32),repo='the-code-learner/Zephyr-Chain';
const c=()=>({iss:'https://token.actions.githubusercontent.com',aud:'zephyr-v3-fly-source-smoke-v1',
 repository:repo,repository_id:'1014484821',repository_owner_id:'142033899',
 repository_visibility:'public',runner_environment:'github-hosted',
 workflow_ref:repo+'/.github/workflows/v3-gh-fly-direct.yml@refs/heads/main',
 ref:'refs/heads/main',event_name:'workflow_dispatch',
 sub:'repo:'+repo+':ref:refs/heads/main',sha,
 run_id:'987654321',run_attempt:'1',iat:now(),nbf:now()-1,exp:now()+600});
const cert=Buffer.from('-----BEGIN CERTIFICATE-----\n'+'A'.repeat(510)+'\n-----END CERTIFICATE-----\n').toString('base64');
const privateKey=Buffer.from('-----BEGIN PRIVATE KEY-----\n'+'B'.repeat(180)+'\n-----END PRIVATE KEY-----\n').toString('base64');
const scope=()=>({sourceSHA:sha,runID:'987654321',runAttempt:'1',nonce,mode:'direct',cert_b64:cert,key_b64:privateKey});
const base='https://controller.example/_zephyr/v3/fly/v1/';
const text64=v=>Buffer.from(JSON.stringify(v)).toString('base64url');
function jwt(claims=c(),key=kp.privateKey){const message=text64({alg:'RS256',kid:pub.kid})+'.'+text64(claims);return message+'.'+sign('RSA-SHA256',Buffer.from(message),key).toString('base64url');}
function post(path,body=scope(),token=jwt()){return new Request(base+path,{method:'POST',
 headers:{authorization:'Bearer '+token,'content-type':'application/json'},body:JSON.stringify(body)});}
const respond=(o,status=200)=>new Response(JSON.stringify(o),{status,headers:{'content-type':'application/json'}});
function db() {
  const records = new Map();
  return {
    records,
    prepare(sql) {
      return {
        bind(...args) {
          return {
            async first() {
              return records.get(args[0]) || null;
            },
            async run() {
              if (sql.startsWith('INSERT INTO')) {
                const [id, source_sha, run_id, attempt, nonceValue, app_name, created_ms, deadline_ms] = args;
                if (records.has(id) || [...records.values()].some(x => x.state !== 'CLEANED')) {
                  throw Error('D1 single active');
                }
                records.set(id, {id, source_sha, run_id, attempt, nonce: nonceValue,
                  app_name, created_ms, deadline_ms, state: 'CREATING_APP'});
                return {meta: {changes: 1}};
              }
              if (sql.startsWith('UPDATE ')) {
                const names = sql.slice(sql.indexOf(' SET ') + 5, sql.indexOf(' WHERE '))
                  .split(',').map(s => s.trim().split('=')[0]);
                const old = records.get(args.at(-1));
                if (!old) return {meta: {changes: 0}};
                names.forEach((name, i) => {old[name] = args[i];});
                return {meta: {changes: 1}};
              }
              throw Error('unapproved SQL call');
            }
          };
        }
      };
    }
  };
}

function mockFly({badIP=false,graphqlError=false,privateIP=false,regionalIP=false,missingIPRegion=false,globalIPLabel=false,appInvisible=false,appInitiallyInvisible=false,appWrongName=false,appReadMalformed=false,appReadErrorMessage=null,graphqlErrorMessage=null,graphqlBadBody=false,graphqlBadHTTP=false,tamperService=false,wrongImage=false,missingApp=true,
 appSavedStatus=200,appSavedWrongNetwork=false,appSavedMissingNetwork=false,
 appSavedWrongName=false,appSavedWrongOrg=false,appSavedMissingOrg=false,
 ownedInventoryWrongNetwork=false,
 preForeignApp=false,postForeignApp=false,preForeignPeer=false,postForeignPeer=false,
 malformedAppInventory=false,malformedPeerInventory=false}={}){
 const calls=[],inspections=[];
 let deleted=false,created=false;
 let visibilityReads=0;
 const name='zephyr-v3-fly-987654321-'+nonce.slice(0,8);
 const fetcher=async(url,opt)=>{
  if(url==='https://token.actions.githubusercontent.com/.well-known/jwks')return respond({keys:[pub]});
  const data=opt.body?JSON.parse(opt.body):null;
  const network=exactRunPrivateNetwork({sha,run:'987654321',attempt:'1'},nonce);
  if(url==='https://api.machines.dev/v1/apps?org_slug=personal'&&opt.method==='GET'){
    inspections.push({url,method:opt.method});
    if(malformedAppInventory)return respond({total_apps:2,apps:[]});
    const apps=[{name:'unrelated-cortex',network:'default'}];
    if(created&&!appSavedWrongOrg)apps.push({name,network:ownedInventoryWrongNetwork?'default':network});
    if(created?postForeignApp:preForeignApp)apps.push({name:'foreign-cortex',network});
    return respond({total_apps:apps.length,apps});
  }
  if(url==='https://api.fly.io/graphql'&&opt.method==='POST'&&
     data?.query==='query { organization(slug: "personal") { id slug paidPlan } }'){
    inspections.push({url,method:opt.method,data});
    return respond({data:{organization:{
      id:'Organization_ZephyrPrivateNonNumericTest',slug:'personal',paidPlan:false}}});
  }
  if(url==='https://api.fly.io/graphql'&&opt.method==='POST'&&
     data?.query?.includes('wireGuardPeers')){
    inspections.push({url,method:opt.method,data});
    if(malformedPeerInventory)return respond({errors:[{message:'unverified'}]});
    const peers=(created?postForeignPeer:preForeignPeer)?
      [{name:'foreign-cortex',network,pubkey:Buffer.alloc(32,3).toString('base64')}]:[];
    return respond({data:{organization:{
      id:'Organization_ZephyrPrivateNonNumericTest',slug:'personal',
      wireGuardPeers:{totalCount:peers.length,nodes:peers}}}});
  }
  calls.push({url,method:opt.method,data});
  if(url==='https://api.machines.dev/v1/apps'&&opt.method==='POST'){
    created=true;
    return respond({},201);
  }
  if(url==='https://api.fly.io/graphql'&&opt.method==='POST'){
   if(data.query==='query($name: String!) { app(name: $name) { name } }'){
    assert.equal(opt.headers.Authorization,token);
    assert.deepEqual(data.variables,{name});
    assert.equal(opt.redirect,'manual');
    assert.equal(JSON.stringify(data).includes(cert),false);
    assert.equal(JSON.stringify(data).includes(privateKey),false);
    visibilityReads++;
    if(appReadMalformed)return new Response('not-json',{status:200});
    if(appReadErrorMessage!==null)return respond({errors:[{message:appReadErrorMessage}]},200);
    if(appInvisible||appInitiallyInvisible&&visibilityReads===1)
     return respond({data:{app:null}},200);
    if(appWrongName)return respond({data:{app:{name:'unrelated-app'}}},200);
    return respond({data:{app:{name}}},200);
   }
   // Same exact FlyV1 macaroon scheme as known-good Machines REST.
    assert.equal(opt.headers.Authorization,token);
    assert.ok(opt.headers.Authorization.startsWith('FlyV1 fm2_'));
    assert.equal(opt.headers.Authorization.includes('Bearer '),false);
   assert.equal(opt.headers['Content-Type'],'application/json');
   assert.equal(opt.redirect,'manual');
   assert.deepEqual(data.variables,{input:{appId:name,type:'shared_v4',region:''}});
   assert.equal(data.query,'mutation($input: AllocateIPAddressInput!) { allocateIpAddress(input: $input) { app { sharedIpAddress } } }');
   assert.equal(JSON.stringify(data).includes(cert),false);
   assert.equal(JSON.stringify(data).includes(privateKey),false);
   if(badIP)return respond({errors:[{message:'403'}]},403);
   if(graphqlBadHTTP)return respond({errors:[{message:'deny'}]},401);
   if(graphqlBadBody)return new Response('broken-graphql-body',{status:200});
   if(graphqlErrorMessage!==null)return respond({errors:[{message:graphqlErrorMessage}]},200);
   if(graphqlError)return respond({errors:[{message:'unverified Fly GraphQL allocation'}]},200);
   const app={sharedIpAddress:privateIP?'10.1.2.3':'209.71.93.224'};
   // A regional/dedicated/malformed GraphQL receipt is not a shared IPv4.
   if(regionalIP)app.region='iad';
   if(missingIPRegion)delete app.sharedIpAddress;
   if(globalIPLabel)app.sharedIpAddress='209.71.93.224';
   return respond({data:{allocateIpAddress:{app}}});
  }
  if(url.endsWith('/machines')&&opt.method==='POST')return respond({id:'f123456789ab'},201);
  if(url.endsWith('/machines/f123456789ab')&&opt.method==='GET'){
   const vm=directMachinePayload(sha,'987654321','1',cert,privateKey);
   const services=tamperService?[{protocol:'tcp',internal_port:8080,ports:[{port:443,handlers:[]}]}]:vm.config.services;
   return respond({id:'f123456789ab',name:vm.name,region:'iad',state:'stopped',
    config:{...vm.config,services,image:wrongImage?'untrusted:latest':vm.config.image},
    events:[{request:{exit_event:{exit_code:0}}}]});
  }
  if(url.endsWith('?force=true')&&opt.method==='DELETE'){deleted=true;return respond({},202);}
  if(url.endsWith('/'+name)&&opt.method==='GET'){
   if(deleted)return respond({},missingApp?404:200);
   const p={name:appSavedWrongName?'unrelated-cortex':name,
     network:appSavedWrongNetwork?'default':
       exactRunPrivateNetwork({sha,run:'987654321',attempt:'1'},nonce),
     organization:{slug:appSavedWrongOrg?'unrelated-cortex':'personal'}};
   if(appSavedMissingNetwork)delete p.network;
   if(appSavedMissingOrg)delete p.organization;
   return respond(p,appSavedStatus);
  }
  throw Error('unexpected Fly API '+url);
 };
 return {fetcher,calls,name,inspections};
}
const token='FlyV1 fm2_'+'K'.repeat(70);
function env(fly=mockFly()){
 return {FLY_V3_DB:db(),FLY_SHARED_INTERNAL:{fetch:async r=>
  await handleZephyrV3FlyBroker(r,{FLY_READONLY_TOKEN:token},{fetcher:fly.fetcher})}};
}
test('direct original-run admission refuses provider app/peer collision before a paid Fly write',async()=>{
 for(const bad of [{preForeignApp:true},{preForeignPeer:true},
   {malformedAppInventory:true},{malformedPeerInventory:true}]){
   const f=mockFly(bad),e=env(f);
   const response=await handle(post('start'),e,{fetcher:f.fetcher});
   assert.equal(response.status,503,JSON.stringify(bad));
   assert.equal(f.calls.length,0,'no paid Fly allocation or D1 row before source-scoped readback');
   assert.equal(e.FLY_V3_DB.records.size,0);
   assert.ok(f.inspections.length>0);
 }
});
test('direct saved app fails foreign-network readback and deletes app BEFORE public IPv4 or VM',async()=>{
 for(const bad of [{postForeignApp:true},{postForeignPeer:true}]){
   const f=mockFly(bad),e=env(f);
   const response=await handle(post('start'),e,{fetcher:f.fetcher});
   assert.equal(response.status,503,JSON.stringify(bad));
   const output=await response.json();
   assert.equal(output.state,'ZEPHYR_V3_FLY_6PN_SCOPED_POSTCREATE_UNVERIFIED');
   assert.equal(output.app_cleanup_http_404_verified,true);
   assert.deepEqual(f.calls.map(x=>x.method),['POST','GET','DELETE','GET']);
   assert.equal(f.calls.some(x=>x.url==='https://api.fly.io/graphql'),false,
     'dedicated paid v4 allocation not attempted after scoped collision');
 }
});
test('direct original Fly app GET network omitted: complete independent 6PN inventory is still mandatory',async()=>{
 const fly=mockFly({appSavedMissingNetwork:true}),e=env(fly);
 const response=await handle(post('start'),e,{fetcher:fly.fetcher});
 assert.equal(response.status,200);
 const data=await response.json();
 assert.equal(data.machine_created_verified,true);
 assert.equal(data.fly_raw_tcp_passthrough_configured,false);
  assert.equal(data.fly_proxy_outer_tls_handler_configured,true);
  assert.equal(data.fly_shared_v4_configured,true);
 assert.equal(data.mainnet_authorized,false);
 assert.equal(fly.inspections.filter(x=>x.url==='https://api.machines.dev/v1/apps?org_slug=personal').length>=2,true);
 assert.ok(fly.calls.some(x=>x.url.endsWith('/machines')&&x.method==='POST'));
 const clean=await handle(post('cleanup'),e,{fetcher:fly.fetcher});
 assert.equal(clean.status,200);
 assert.equal((await clean.json()).app_deleted_verified,true);
});
test('direct omitted GET 6PN but independent inventory says default: fail closed before IPv4 and VM',async()=>{
 const fly=mockFly({appSavedMissingNetwork:true,ownedInventoryWrongNetwork:true}),e=env(fly);
 const response=await handle(post('start'),e,{fetcher:fly.fetcher});
 assert.equal(response.status,503);
 const data=await response.json();
 assert.equal(data.state,'ZEPHYR_V3_FLY_6PN_SCOPED_POSTCREATE_UNVERIFIED');
 assert.equal(data.app_cleanup_http_404_verified,true);
 assert.equal(data.fly_machine_launched,false);
 assert.equal(fly.calls.some(x=>x.url.includes('/ip_assignments')),false);
 assert.equal(fly.calls.some(x=>x.url.endsWith('/machines')),false);
});
test('direct original Fly app GET omitted org; exact personal-org app+peer roster must prove owner before IPv4/Machine',async()=>{
 const fly=mockFly({appSavedMissingOrg:true}),e=env(fly);
 const response=await handle(post('start'),e,{fetcher:fly.fetcher});
 assert.equal(response.status,200);
 const data=await response.json();
 assert.equal(data.machine_created_verified,true);
 assert.equal(data.fly_raw_tcp_passthrough_configured,false);
  assert.equal(data.fly_proxy_outer_tls_handler_configured,true);
  assert.equal(data.fly_shared_v4_configured,true);
 assert.equal(data.mainnet_authorized,false);
 assert.ok(fly.inspections.filter(x=>x.url==='https://api.machines.dev/v1/apps?org_slug=personal').length>=2);
 const cleaned=await handle(post('cleanup'),e,{fetcher:fly.fetcher});
 assert.equal(cleaned.status,200);
 assert.equal((await cleaned.json()).app_deleted_verified,true);
});
test('direct original GET org unverified but foreign or wrong-network personal roster blocks ALL IPv4/VM',async()=>{
 for(const option of [{appSavedWrongOrg:true},{appSavedMissingOrg:true,ownedInventoryWrongNetwork:true}]){
  const fly=mockFly(option),e=env(fly);
  const response=await handle(post('start'),e,{fetcher:fly.fetcher});
  assert.equal(response.status,503,JSON.stringify(option));
  const data=await response.json();
  assert.equal(data.state,'ZEPHYR_V3_FLY_6PN_SCOPED_POSTCREATE_UNVERIFIED');
  assert.equal(data.app_cleanup_http_404_verified,true);
  assert.equal(data.fly_machine_launched,false);
  assert.equal(fly.calls.some(x=>x.url.includes('/ip_assignments')),false);
  assert.equal(fly.calls.some(x=>x.url.endsWith('/machines')),false);
 }
});
test('real original source-only Fly smoke is unchanged: no public TCP or env and exact original workflow',()=>{
 const old=machinePayload(sha);
 assert.deepEqual(old.config.services,[]);assert.equal(old.skip_service_registration,true);
 assert.equal(old.config.env,undefined);
 const direct=directMachinePayload(sha,'987654321','1',cert,privateKey);
 assert.equal(direct.skip_service_registration,false);
 assert.deepEqual(direct.config.services,[{protocol:'tcp',internal_port:8080,ports:[{port:443,handlers:['tls']}]}]);
 assert.equal(direct.config.restart.policy,'no');assert.equal(direct.config.auto_destroy,false);
 assert.deepEqual(direct.config.init.exec.slice(0,3),['/usr/bin/timeout','480','/bin/sh']);
 assert.ok(direct.config.init.exec.join(' ').includes('go run ./cmd/zephyr-v3-sourceguard -root .'));
 assert.ok(direct.config.init.exec.join(' ').includes('test "$(git rev-parse HEAD)"'));
 const directCommand=direct.config.init.exec.join(' ');
 // The current OIDC/Cloudflare/Fly deployment contract MUST NOT silently
 // pick up the separately reviewed Go -mode=serve-executed-h2 entry.
 // Changing this exact allowlist requires another explicit physical
 // Fly trust-authority deployment review, never a routine code upgrade.
 assert.ok(directCommand.includes('go run ./cmd/zephyr-v3-gh-fly-direct -mode=serve '));
 assert.ok(!directCommand.includes('-mode=serve-executed-h2'));
 assert.deepEqual(Object.keys(direct.config.env).sort(),[
   'ZEPHYR_V3_DIRECT_ATTEMPT','ZEPHYR_V3_DIRECT_CERT_B64',
   'ZEPHYR_V3_DIRECT_KEY_B64','ZEPHYR_V3_DIRECT_RUN_ID',
   'ZEPHYR_V3_DIRECT_SOURCE_SHA'
 ]);
 assert.ok(!directCommand.includes('v2'));
 assert.throws(()=>directMachinePayload(sha,'987654321','1',cert,''));
 assert.throws(()=>directMachinePayload(sha,'987654321','1','invalid',privateKey));
});
test('workflow source OIDC is exact: unrelated repo, V2, PR, source-only workflow, forged RSA denied',async()=>{
 const fly=mockFly(),e=env(fly);
 for(const bad of [{aud:'other'},{repository_id:'999'},
   {workflow_ref:repo+'/.github/workflows/v3-fly-machine-source.yml@refs/heads/main'},
   {workflow_ref:repo+'/.github/workflows/v2-mixed-gh-fly-live.yml@refs/heads/main'},
   {event_name:'pull_request'},{ref:'refs/heads/develop'},{exp:now()-1}]) {
  const identity={...c(),...bad};
  if(bad.workflow_ref?.includes('v3-fly-machine-source')){
   assert.equal(claimsAllowed(identity,now()),true);
   assert.equal((await handle(post('start',scope(),jwt(identity)),e,{fetcher:fly.fetcher})).status,413);
  } else assert.equal((await handle(post('start',scope(),jwt(identity)),e,{fetcher:fly.fetcher})).status,401);
 }
 const evil=generateKeyPairSync('rsa',{modulusLength:2048}).privateKey;
 assert.equal((await handle(post('start',scope(),jwt(c(),evil)),e,{fetcher:fly.fetcher})).status,401);
 assert.equal(fly.calls.length,0);
});
test('valid GH OIDC permits exactly one FREE shared IPv4 proxy outer TLS + pinned original Fly VM, 404 cleanup',async()=>{
 const fly=mockFly(),e=env(fly);
 const cap=await (await handle(post('backend-capability'),e,{fetcher:fly.fetcher})).json();
 assert.equal(cap.state,'ZEPHYR_V3_FLY_SHARED_BROKER_CAPABILITY_VERIFIED');
 assert.equal(cap.shared_fly_broker_v3_verified,true);
 assert.equal(cap.fly_6pn_source_contract_v1_ready,true);
 assert.equal(fly.calls.length,0);
 const start=await (await handle(post('start'),e,{fetcher:fly.fetcher})).json();
 assert.equal(start.state,'ZEPHYR_V3_FLY_DIRECT_MACHINE_CREATED_API');
 assert.equal(start.fly_raw_tcp_passthrough_configured,false);
  assert.equal(start.fly_proxy_outer_tls_handler_configured,true);
  assert.equal(start.fly_shared_v4_configured,true);
 assert.equal(start.public_app_hostname,fly.name+'.fly.dev');
 assert.equal(start.mainnet_authorized,false);
 assert.equal(fly.calls.length,5);
 assert.deepEqual(fly.calls[0].data,{name:fly.name,org_slug:'personal',
   network:exactRunPrivateNetwork({sha,run:'987654321',attempt:'1'},nonce)});
 assert.notEqual(fly.calls[0].data.network,'default');
 assert.deepEqual(fly.calls.map(x=>[x.method,x.url.split('/').at(-1)]),
 [['POST','apps'],['GET',fly.name],['POST','graphql'],['POST','graphql'],['POST','machines']]);
 assert.equal(fly.calls[1].url,'https://api.machines.dev/v1/apps/'+fly.name);
 assert.equal(fly.calls[2].url,'https://api.fly.io/graphql');
 assert.deepEqual(fly.calls[2].data.variables,{name:fly.name});
 assert.equal(fly.calls[2].data.query,'query($name: String!) { app(name: $name) { name } }');
 assert.deepEqual(fly.calls[3].data.variables,{input:{appId:fly.name,type:'shared_v4',region:''}});
 assert.equal(fly.calls[3].data.query.includes('allocateIpAddress'),true);
 assert.equal(JSON.stringify(fly.calls[4].data).includes('FLY_READONLY_TOKEN'),false);
 assert.equal((await handle(post('start'),e,{fetcher:fly.fetcher})).status,409);
 assert.equal(fly.calls.length,5);
 const status=await (await handle(post('status'),e,{fetcher:fly.fetcher})).json();
 assert.equal(status.machine_api_verified,true,JSON.stringify(status));
 assert.equal(status.source_tests_exit_zero,true);
 assert.equal(status.machine_exit_code,0);
 assert.equal(status.direct_peer_hybrid_tls_verified,false);
 assert.equal(JSON.stringify(status).includes(privateKey),false);
 const cleanup=await (await handle(post('cleanup'),e,{fetcher:fly.fetcher})).json();
 assert.equal(cleanup.state,'FLY_V3_APP_ABSENT_404_VERIFIED');
 assert.equal(cleanup.app_deleted_verified,true);
 assert.equal(fly.calls.at(-2).method,'DELETE');
 assert.equal(fly.calls.at(-1).method,'GET');
});
test('Fly app saved in wrong or unverified 6PN is deleted before ANY paid IPv4 or Machine',async()=>{
 for(const option of [{appSavedStatus:404},{appSavedStatus:500},
   {appSavedWrongNetwork:true},
   {appSavedWrongName:true}]){
   const fly=mockFly(option),e=env(fly);
   const response=await handle(post('start'),e,{fetcher:fly.fetcher});
   assert.equal(response.status,503,JSON.stringify(option));
   const data=await response.json();
   assert.equal(data.state,'ZEPHYR_V3_FLY_APP_6PN_PROVIDER_READBACK_UNVERIFIED');
   const expectedClass=option.appSavedStatus!==undefined&&option.appSavedStatus!==200?
     'GET_HTTP_UNVERIFIED':option.appSavedWrongNetwork?
     'GET_EXPLICIT_WRONG_6PN':option.appSavedWrongName?
     'GET_EXACT_APP_NAME_UNVERIFIED':'GET_ORGANIZATION_SLUG_UNVERIFIED';
   assert.equal(data.app_readback_failure_class,expectedClass);
   assert.equal(data.app_get_http_status,option.appSavedStatus??200);
   assert.equal(data.fly_machine_launched,false);
   assert.equal(data.app_cleanup_http_404_verified,true);
   assert.deepEqual(fly.calls.map(c=>c.method),['POST','GET','DELETE','GET']);
   assert.equal(fly.calls.some(c=>c.url.includes('graphql')),false);
   assert.equal(fly.calls.some(c=>c.url.endsWith('/machines')),false);
   assert.equal(JSON.stringify(data).includes('unrelated-cortex'),false);
   assert.equal(JSON.stringify(data).includes('FlyV1'),false);
 }
});
test('wrong direct TLS handler, injected image or service rejected on provider status',async()=>{
 for(const option of [{tamperService:true},{wrongImage:true}]){
  const fly=mockFly(option),e=env(fly);
  assert.equal((await handle(post('start'),e,{fetcher:fly.fetcher})).status,200);
  const state=await (await handle(post('status'),e,{fetcher:fly.fetcher})).json();
  assert.ok(state.state.startsWith('ZEPHYR_V3_FLY_SOURCE_CONFIG_UNVERIFIED_'),JSON.stringify(state));
  assert.equal(state.source_tests_exit_zero,undefined);
  assert.equal(state.mainnet_authorized,false);
  assert.equal(state.config_mismatch_fields.includes(option.tamperService?'SERVICES':'IMAGE'),true);
 }
});
test('IP allocation failure is fail-closed and always deletes exact-owned Fly app; never creates VM',async()=>{
 const fly=mockFly({badIP:true}),e=env(fly);
 const result=await (await handle(post('start'),e,{fetcher:fly.fetcher})).json();
 assert.equal(result.state,'ZEPHYR_V3_FLY_DIRECT_IP_ALLOCATION_NOT_PROVEN');
 assert.equal(result.ip_provider_http_status,403);
 assert.equal(result.ip_failure_class,'UNCLASSIFIED_PROVIDER_RESPONSE');
 assert.equal(result.app_cleanup_http_404_verified,true);
 assert.equal(JSON.stringify(result).includes('FlyV1'),false);
 assert.equal(JSON.stringify(result).includes('BEGIN PRIVATE KEY'),false);
 assert.equal(fly.calls.length,6);
 assert.deepEqual(fly.calls.map(x=>x.method),['POST','GET','POST','POST','DELETE','GET']);
 assert.ok(!fly.calls.some(x=>x.url.endsWith('/machines')));
 assert.equal((await handle(post('start'),e,{fetcher:fly.fetcher})).status,409);
});
test('Fly GraphQL HTTP 200 with explicit errors or a private IP NEVER permits a machine and app is verified deleted',async()=>{
 for(const option of [{graphqlError:true},{privateIP:true}]){
  const fly=mockFly(option),e=env(fly);
  const output=await (await handle(post('start'),e,{fetcher:fly.fetcher})).json();
  assert.equal(output.state,'ZEPHYR_V3_FLY_DIRECT_IP_ALLOCATION_NOT_PROVEN');
  assert.equal(output.ip_provider_http_status,200);
  assert.equal(output.ip_failure_class,
    option.graphqlError?'GRAPHQL_PROVIDER_ERROR':'GRAPHQL_ALLOCATION_RESULT_UNVERIFIED');
  assert.equal(output.app_cleanup_http_404_verified,true);
  assert.deepEqual(fly.calls.map(x=>x.method),['POST','GET','POST','POST','DELETE','GET']);
  assert.equal(fly.calls[2].url,'https://api.fly.io/graphql');
  assert.ok(!fly.calls.some(x=>x.url.endsWith('/machines')));
  assert.equal(JSON.stringify(output).includes('FlyV1'),false);
 }
});
test('real Fly GraphQL errors safely classify schema, authorization, billing, quota, input validation; NEVER leak provider text',async()=>{
 const cases=[
  {graphqlErrorMessage:'Field allocateIpAddress does not exist on type Mutations',expected:'GRAPHQL_SCHEMA_MISMATCH'},
  {graphqlErrorMessage:'Not authorized: token scope denies IP allocation',expected:'GRAPHQL_AUTHORIZATION_DENIED'},
  {graphqlErrorMessage:'Your billing account requires a payment method',expected:'GRAPHQL_BILLING_OR_ACCOUNT'},
  {graphqlErrorMessage:'Dedicated IP quota exhausted in this organization',expected:'GRAPHQL_IP_CAPACITY_OR_QUOTA'},
  {graphqlErrorMessage:'Invalid type: v4 cannot be allocated to this app',expected:'GRAPHQL_VALIDATION_REJECTED'},
  {graphqlErrorMessage:'Provider secret diagnostics XXXXXXXX',expected:'GRAPHQL_PROVIDER_ERROR'},
  {graphqlBadBody:true,expected:'GRAPHQL_BODY_INVALID'},
  {graphqlBadHTTP:true,expected:'UNCLASSIFIED_PROVIDER_RESPONSE'}
 ];
 for(const item of cases){
  const fly=mockFly(item),e=env(fly);
  const out=await (await handle(post('start'),e,{fetcher:fly.fetcher})).json();
  assert.equal(out.state,'ZEPHYR_V3_FLY_DIRECT_IP_ALLOCATION_NOT_PROVEN',JSON.stringify(item));
  assert.equal(out.ip_failure_class,item.expected,JSON.stringify(item));
  assert.equal(out.ip_provider_http_status,item.graphqlBadHTTP?401:200);
  assert.equal(out.app_cleanup_http_404_verified,true);
  assert.deepEqual(fly.calls.map(x=>x.method),['POST','GET','POST','POST','DELETE','GET']);
  assert.ok(!fly.calls.some(x=>x.url.endsWith('/machines')));
  const publicResult=JSON.stringify(out);
  assert.equal(publicResult.includes('Provider secret diagnostics'),false);
  assert.equal(publicResult.includes('IP quota exhausted'),false);
  assert.equal(publicResult.includes('Not authorized:'),false);
  assert.equal(publicResult.includes('FlyV1 fm2_'),false);
  assert.equal(publicResult.includes(privateKey),false);
 }
});
test('wrong preconfigured x509, arbitrary IP type, extra application ports/handlers and CORTEX app never reach Fly API',async()=>{
 const fly=mockFly(),e=env(fly);
 for(const overrides of [
  {cert_b64:'bad'},{key_b64:'bad'},{mode:'source'}, {extra:'command'},
  {sourceSHA:'b'.repeat(40)},{runAttempt:'2'}, {nonce:'WRONG'}]){
  assert.equal((await handle(post('start',{...scope(),...overrides}),e,{fetcher:fly.fetcher})).status,400);
 }
 assert.equal(fly.calls.length,0);
 const cmd={...scope(),method:'POST',path:'',body:{name:'cortex-production',org_slug:'personal'}};
 const original='https://postmaster-private.invalid/_zephyr/v3/fly/v1/execute';
 const r=await handleZephyrV3FlyBroker(new Request(original,{method:'POST',
  headers:{authorization:'Bearer '+jwt(),'content-type':'application/json'},body:JSON.stringify(cmd)}),
  {FLY_READONLY_TOKEN:token},{fetcher:fly.fetcher});
 assert.equal(r.status,403);
 assert.equal(fly.calls.length,0);
 const injectionCases=[
  {path:'/'+fly.name+'/ip_assignments',body:{type:'v4'}},
  {path:'/'+fly.name+'/ip_assignments',body:{type:'shared_v4',region:'evil'}},
  {path:'/'+fly.name+'/graphql',body:{type:'shared_v4'}},
  {path:'/cortex-production/ip_assignments',body:{type:'shared_v4'}},
  {path:'/'+fly.name+'/ip_assignments',body:{type:'shared_v4',query:'mutation { deleteApp }'}}
 ];
 for(const item of injectionCases){
  const forged={...scope(),method:'POST',...item};
  const r=await handleZephyrV3FlyBroker(new Request(original,{method:'POST',
    headers:{authorization:'Bearer '+jwt(),'content-type':'application/json'},
    body:JSON.stringify(forged)}),{FLY_READONLY_TOKEN:token},{fetcher:fly.fetcher});
  assert.equal(r.status,403,JSON.stringify(item));
 }
 assert.equal(fly.calls.length,0,'untrusted GraphQL/API injection must never reach provider');
});

test('direct V3 refuses foreign or missing Fly shared IPv4 GraphQL fields before any Machine',async()=>{
 for(const option of [{regionalIP:true},{missingIPRegion:true}]){
  const fly=mockFly(option),e=env(fly);
  const out=await (await handle(post('start'),e,{fetcher:fly.fetcher})).json();
  assert.equal(out.state,'ZEPHYR_V3_FLY_DIRECT_IP_ALLOCATION_NOT_PROVEN');
  assert.equal(out.ip_failure_class,'GRAPHQL_ALLOCATION_RESULT_UNVERIFIED');
  assert.equal(out.ip_provider_http_status,200);
  assert.equal(out.app_cleanup_http_404_verified,true);
  assert.deepEqual(fly.calls.map(x=>x.method),['POST','GET','POST','POST','DELETE','GET']);
  assert.ok(!fly.calls.some(x=>x.url.endsWith('/machines')));
  assert.equal(JSON.stringify(out).includes('209.71.93.224'),false);
 }
 const fly=mockFly({globalIPLabel:true}),e=env(fly);
 const start=await (await handle(post('start'),e,{fetcher:fly.fetcher})).json();
 assert.equal(start.state,'ZEPHYR_V3_FLY_DIRECT_MACHINE_CREATED_API');
 assert.deepEqual(fly.calls.map(x=>x.method),['POST','GET','POST','POST','POST']);
 const cleaned=await (await handle(post('cleanup'),e,{fetcher:fly.fetcher})).json();
 assert.equal(cleaned.app_deleted_verified,true);
});

test('paid Fly workflows are manual opt-in only, with NO consumed auto-dispatcher',()=>{
 const workflowDir='.github/workflows';
 const contents=readdirSync(workflowDir,{withFileTypes:true})
   .filter(entry=>entry.isFile()&&/\.ya?ml$/.test(entry.name))
   .map(entry=>({name:entry.name,
     body:readFileSync(workflowDir+'/'+entry.name,'utf8')}));
 assert.ok(!contents.some(({name})=>name==='v3-fly-direct-dispatch-once-20261212.yml'),
   'consumed paid Fly dispatcher must be removed after exact #357 dispatch');
 assert.equal(contents.some(({name})=>name==='v3-fly-nested-proxy-live-once.yml'),false,
   'consumed original GH-Fly live P2P one-shot must be deleted after run #49132307106');
 for(const {name,body} of contents){
   assert.equal(body.includes('actions/workflows/v3-gh-fly-direct.yml/dispatches'),false,
     'no automatic paid V3 original GH Fly signed live dispatch may survive in '+name);
 }
 for(const paidFile of ['v3-gh-fly-direct.yml','v3-fly-machine-source.yml']){
   const workflow=contents.find(item=>item.name===paidFile)?.body;
   assert.ok(workflow,'missing paid Fly workflow '+paidFile);
   assert.match(workflow,/workflow_dispatch:\s*\n\s+inputs:/);
   assert.match(workflow,/launch_fly:\s*\n[\s\S]*?default: false/);
   assert.match(workflow,/if: github\.event_name == 'workflow_dispatch' && github\.ref == 'refs\/heads\/main' && inputs\.launch_fly == true/);
   assert.match(workflow,/cancel-in-progress: false/);
 }
});

test('GraphQL app visibility is checked read-only and bounded before ANY paid IPv4 mutation',async()=>{
 for(const option of [
  {appInvisible:true,expected:'GRAPHQL_APP_VISIBILITY_UNVERIFIED',reads:2},
  {appWrongName:true,expected:'GRAPHQL_APP_VISIBILITY_UNVERIFIED',reads:1},
  {appReadErrorMessage:'Could not find App',expected:'GRAPHQL_APP_VISIBILITY_UNVERIFIED',reads:2},
  {appReadErrorMessage:'Forbidden app lookup for account',expected:'GRAPHQL_AUTHORIZATION_DENIED',reads:1},
  {appReadMalformed:true,expected:'GRAPHQL_BODY_INVALID',reads:1}
 ]){
  const fly=mockFly(option),e=env(fly);
  const out=await (await handle(post('start'),e,{fetcher:fly.fetcher})).json();
  assert.equal(out.state,'ZEPHYR_V3_FLY_DIRECT_IP_ALLOCATION_NOT_PROVEN');
  assert.equal(out.ip_failure_class,option.expected);
  assert.equal(out.ip_provider_http_status,200);
  assert.equal(out.app_cleanup_http_404_verified,true);
  assert.equal(fly.calls.length,option.reads+4);
  assert.equal(fly.calls[0].url,'https://api.machines.dev/v1/apps');
  assert.equal(fly.calls.filter(x=>x.data?.query?.includes('query($name: String!)')).length,option.reads);
  assert.equal(fly.calls.some(x=>x.data?.query?.includes('allocateIpAddress')),false);
  assert.equal(fly.calls.some(x=>x.url.endsWith('/machines')),false);
  assert.deepEqual(fly.calls.slice(-2).map(x=>x.method),['DELETE','GET']);
  assert.equal(JSON.stringify(out).includes('Forbidden app lookup'),false);
 }
});

test('one transient absent GraphQL app may recover on second READ, never duplicate IPv4 mutation',async()=>{
 const fly=mockFly({appInitiallyInvisible:true}),e=env(fly);
 const start=await (await handle(post('start'),e,{fetcher:fly.fetcher})).json();
 assert.equal(start.state,'ZEPHYR_V3_FLY_DIRECT_MACHINE_CREATED_API');
 assert.equal(fly.calls.filter(x=>x.data?.query?.includes('query($name: String!)')).length,2);
 assert.equal(fly.calls.filter(x=>x.data?.query?.includes('allocateIpAddress')).length,1);
 assert.equal(fly.calls.filter(x=>x.url.endsWith('/machines')).length,1);
 assert.deepEqual(fly.calls.map(x=>x.method),['POST','GET','POST','POST','POST','POST']);
 const cleaned=await (await handle(post('cleanup'),e,{fetcher:fly.fetcher})).json();
 assert.equal(cleaned.app_deleted_verified,true);
});

test('paid Fly source and direct workflows reject OLD production broker/controller before ANY billable action',()=>{
  const read=path=>readFileSync(path,'utf8');
  const source=read('scripts/v3-gh-fly-controller.sh');
  const direct=read('scripts/v3-gh-fly-direct-controller.sh');
  const workflowSource=read('.github/workflows/v3-fly-machine-source.yml');
  const workflowDirect=read('.github/workflows/v3-gh-fly-direct.yml');
  for(const [name,content] of [['source script',source],['direct script',direct],
    ['source workflow',workflowSource],['direct workflow',workflowDirect]]){
    assert.match(content,/\.fly_6pn_source_contract_v1_ready==true/,
      name+' must fail closed if old deployed controller advertises no isolated 6PN contract');
  }
  assert.ok(workflowSource.indexOf('fly_6pn_source_contract_v1_ready==true')<
    workflowSource.indexOf('v3-gh-fly-controller.sh start'));
  assert.match(workflowSource,/id: launched/);
  assert.match(workflowSource,/steps\.launched\.outcome == 'success' \|\| steps\.launched\.outcome == 'failure'/);
  assert.match(workflowDirect,/steps\.started\.outcome == 'success' \|\| steps\.started\.outcome == 'failure'/);
  assert.ok(workflowDirect.indexOf('fly_6pn_source_contract_v1_ready==true')<
    workflowDirect.indexOf('v3-gh-fly-direct-controller.sh start'));
  for(const workflow of [workflowSource,workflowDirect]){
    assert.match(workflow,/default: false/);
    assert.match(workflow,/cancel-in-progress: false/);
  }
  // Old v14 controller's real response has no attestation bit; tests must
  // not simulate rollout by treating missing/false as equivalent to true.
  for(const old of [{shared_fly_broker_v3_verified:true},
    {shared_fly_broker_v3_verified:true,fly_6pn_source_contract_v1_ready:false}]){
    assert.notEqual(old.fly_6pn_source_contract_v1_ready,true);
  }
});

test('consumed PR400 physical Fly source authorization is retired; future paid runs remain strictly manual',()=>{
  const workflow=readFileSync('.github/workflows/v3-gh-fly-direct.yml','utf8');
  assert.doesNotMatch(workflow,/one-shot-original-four-runner-conditional-fly-dispatch:/,
    'consumed one-shot push job must not survive on main');
  assert.doesNotMatch(workflow,/github\.rest\.actions\.createWorkflowDispatch|github\.rest\.git\.createRef/,
    'no new automatic paid workflow_dispatch or one-use tag may be emitted from main push');
  assert.doesNotMatch(workflow,/pull_number: (395|398|400)/);
  assert.doesNotMatch(workflow,/zephyr-v3-four-gh-conditional-precommit-real-fly-once-pr(?:395|398|400)/);
  assert.match(workflow,/workflow_dispatch:/,'only explicit manual Fly test path remains');
  assert.match(workflow,/launch_fly:\s*\n\s*description:[^\n]*\n\s*required: true\s*\n\s*default: false/);
  assert.match(workflow,/conditional_two_phase:\s*\n\s*description:[^\n]*\n\s*required: true\s*\n\s*default: false/);
  assert.match(workflow,/if: github\.event_name == 'workflow_dispatch' && github\.ref == 'refs\/heads\/main'/,
    'live signer admission must remain manual/protected-main only');
  assert.match(workflow,/needs\['conditional-sixth-verifier'\]\.result == 'success'/,
    'real two-phase Fly must depend on independent GH quorum verification');
  assert.match(workflow,/if: inputs\.conditional_two_phase == true[\s\S]*?name: v3-gh-live-original-key-conditional-two-phase-for-fly/);
});

test('six-original-GH-VM executed H1-H2 same-run public prestage is reusable, manual, nonbillable and mutually exclusive with Fly',()=>{
 const paid=readFileSync('.github/workflows/v3-gh-fly-direct.yml','utf8');
 const original=readFileSync('.github/workflows/v3-gh-original-executed-conditional.yml','utf8');
 assert.match(original,/workflow_call:/);
 assert.match(original,/v3-original-executed-h1-h2-\$\{\{ github\.workflow \}\}-\$\{\{ github\.ref \}\}/);
 assert.match(paid,/prepare_executed_h2_source_only:\s*\n\s+description:.*NEVER launch Fly/);
 assert.match(paid,/prepare_executed_h2_source_only:\s*\n[\s\S]*?default: false/);
 assert.match(paid,/Deny mixed executed-H2 same-run source preparation and billable Fly launch/);
 assert.match(paid,/\[ "\$PREPARE_EXECUTED_H2" = true \]/);
 assert.match(paid,/\[ "\$REQUEST_FLY" = true \]/);
 assert.match(paid,/\[ "\$CONDITIONAL_TWO_PHASE" = true \]/);
 assert.equal((paid.match(/inputs\.launch_fly == true && inputs\.prepare_executed_h2_source_only != true && inputs\.prove_b_requester_only != true && inputs\.conditional_two_phase/g)||[]).length,5,
   'every original Fly source job must refuse concurrent six-runner executed H2 source preparation');
 assert.match(paid,/inputs\.launch_fly == true &&\s*\n\s*inputs\.prepare_executed_h2_source_only != true &&/);
 assert.match(paid,/original-executed-h2-source-six-vms:\s*\n/);
 assert.match(paid,/uses: \.\/\.github\/workflows\/v3-gh-original-executed-conditional\.yml/);
 assert.match(paid,/needs: \[security-preflight, original-executed-h2-source-six-vms\]/);
 const section=paid.split('  original-executed-h2-source-six-vms:')[1]
  ?.split('  actual-direct-GH-fly:')[0];
 assert.ok(section,'missing bounded source-only job section');
 assert.match(section,/inputs\.launch_fly != true/);
 assert.match(section,/\.H1\.SourceSHA == \$sha/);
 assert.match(section,/\.H1\.RunID == \$run/);
 assert.match(section,/\.H1\.Attempt == \$attempt/);
 assert.match(section,/\.H2Precommits\|length/);
 assert.match(section,/original-gh-fly-executed-h1-h2-public-bundle\.json/);
 assert.doesNotMatch(section,/id-token: write|v3-gh-fly-direct-controller\.sh|FLY_SHARED_INTERNAL|flyctl/);
 assert.match(section,/NO Fly created/);
});


test('protected-main B requester-only probe is opt-in and mutually exclusive with every Fly job',()=>{
 const w=readFileSync('.github/workflows/v3-gh-fly-direct.yml','utf8');
 assert.match(w,/prove_b_requester_only:\s*\n\s+description:.*NEVER launch Fly['"]?\n\s+required: true\n\s+default: false/);
 assert.match(w,/\[ "\$B_REQUESTER_ONLY" = true \]/);
 const section=w.split('  protected-main-b-requester-probe:')[1]?.split('  original-gh-prevote-signers:')[0];
 assert.ok(section);
 for(const gate of ["github.event_name == 'workflow_dispatch'","github.ref == 'refs/heads/main'",
  'inputs.prove_b_requester_only == true','inputs.launch_fly == false',
  'inputs.prepare_executed_h2_source_only == false','inputs.conditional_two_phase == false'])
  assert.ok(section.includes(gate),gate);
 assert.doesNotMatch(section,/v3-gh-fly-direct-controller\.sh|FLY_SHARED_INTERNAL|flyctl|upload-artifact/);
 assert.equal((w.match(/inputs\.prepare_executed_h2_source_only != true && inputs\.prove_b_requester_only != true/g)||[]).length,6);
 assert.equal((w.match(/inputs\.prepare_executed_h2_source_only == true && inputs\.prove_b_requester_only != true/g)||[]).length,2);
});


test('temporary no-Fly requester dispatcher is the only explicit protected-main probe dispatch path',()=>{
 const w=readFileSync('.github/workflows/v3-b-main-probe-dispatch-once-20261215.yml','utf8');
 const s=readFileSync('ci/cloudflare/zephyr-v3-b-main-probe-dispatch-once.mjs','utf8');
 assert.match(w,/actions: write/);
 assert.doesNotMatch(w,/contents: write|id-token: write|workflow_dispatch:|secrets\./);
 assert.match(s,/const PR=444;/);
 assert.match(s,/prove_b_requester_only:'true'/);
 for(const field of ['launch_fly','conditional_two_phase','prepare_executed_h2_source_only'])
  assert.ok(s.includes(field+":'false'"));
 assert.equal((s.match(/github\.rest\.actions\.createWorkflowDispatch\(/g)||[]).length,1);
 assert.doesNotMatch(s,/launch_fly:'true'|git\.createRef|flyctl/);
});
