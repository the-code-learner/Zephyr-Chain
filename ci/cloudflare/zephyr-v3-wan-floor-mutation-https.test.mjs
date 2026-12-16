import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createOriginalWANMutationTransport} from './zephyr-v3-wan-floor-mutation-https.mjs';
import {wanFloorMaterialDigest} from './zephyr-v3-wan-floor-machine-contract.mjs';
const c={sourceSHA:'a'.repeat(40),runID:'701',runAttempt:'1',nonce:'b'.repeat(32)};
const env={GITHUB_ACTIONS:'true',RUNNER_ENVIRONMENT:'github-hosted',GITHUB_REPOSITORY:'the-code-learner/Zephyr-Chain',GITHUB_REF:'refs/heads/main',GITHUB_EVENT_NAME:'workflow_dispatch',GITHUB_WORKFLOW_REF:'the-code-learner/Zephyr-Chain/.github/workflows/v3-fly-floor-wan.yml@refs/heads/main',GITHUB_SHA:c.sourceSHA,GITHUB_RUN_ID:c.runID,GITHUB_RUN_ATTEMPT:c.runAttempt,ACTIONS_ID_TOKEN_REQUEST_URL:'https://pipelines.actions.githubusercontent.com/oidc',ACTIONS_ID_TOKEN_REQUEST_TOKEN:'r'.repeat(48)};
const material={initialB64:'YQ==',historyB64:'e30=',clientPublicB64:Buffer.alloc(1952,5).toString('base64')};
const review={sourceSHA:c.sourceSHA,materialDigest:await wanFloorMaterialDigest(c,material)};
const scope={SourceSHA:c.sourceSHA,RunID:c.runID,RunAttempt:c.runAttempt,Nonce:c.nonce,Address:'[fdaa:1234:5678::2]:19473'};
const key=Buffer.alloc(32,7).toString('base64'),gateway=Buffer.alloc(32,8).toString('base64');
const json=(p,status=200)=>new Response(JSON.stringify(p),{status,headers:{'content-type':'application/json'}});
const packet=(state,extra)=>({state,protocol:'zephyr/v3/fly/source-only',source_only:true,fly_signer_authenticated:false,independent_operators_verified:false,direct_peer_hybrid_tls_verified:false,executed_bft_finality_verified:false,mainnet_authorized:false,...extra});
const make=fetcher=>createOriginalWANMutationTransport({context:c,env,checkoutSHA:c.sourceSHA,fetcher});
test('exact original launch, add, remove and cleanup each use fresh OIDC and bounded exact responses',async()=>{
 const ops=[];
 const t=make(async(url,o)=>{
  assert.equal(o.redirect,'error');
  if(o.method==='GET'){assert.equal(new URL(url).searchParams.get('audience'),'zephyr-v3-fly-floor-peer-v1');return json({value:'a'.repeat(300)+'.b.c'});}
  const b=JSON.parse(o.body);for(const k of Object.keys(c))assert.equal(b[k],c[k]);
  ops.push([url.split('/').at(-1),b.operation]);
  if(url.endsWith('/wan-launch'))return json(packet('WAN_MACHINE_CONFIG_CONFIRMED',{machine_created_verified:true,guest_ready_verified:false}));
  if(b.operation==='add')return json(packet('PEER_ACTIVE_CONFIRMED',{parameters:{clientAssignedIPv6:'fdaa:1234:5678:0:0:0:0:1/120',gatewayWireGuardPublicKey:gateway,gatewayEndpoint:'iad.gateway.6pn.dev:51820',allowedIPs:'fdaa:1234:5678::/48',independentPeerReadbackVerified:true}}));
  if(b.operation==='remove')return json(packet('PEER_REVOKED_CONFIRMED',{exact_peer_absent:true}));
  return json(packet('WAN_CLEANED_CONFIRMED',{app_deleted_verified:true,exact_peer_absent:true}));
 });
 await assert.rejects(()=>t.addPeer(scope,key));
 await assert.rejects(()=>t.launch(material,{...review,reviewPinMatched:true}));
 assert.equal((await t.launch(material,review)).guestReadyVerified,false);
 await assert.rejects(()=>t.launch(material,review));
 await assert.rejects(()=>t.addPeer({...scope,Address:'[fdaa:broken]:19473'},key));
 assert.equal((await t.addPeer(scope,key)).allowedIPs,'fdaa:1234:5678::2/128');
 await assert.rejects(()=>t.cleanup());
 assert.equal((await t.removePeer()).exactPeerAbsent,true);
 assert.equal((await t.cleanup()).appDeletedVerified,true);
 assert.deepEqual(ops,[['wan-launch',undefined],['wan-peer','add'],['wan-peer','remove'],['wan-cleanup','cleanup']]);
});
test('lost mutation response never retries; explicit cleanup and reconciliation only',async()=>{
 let posts=0;
 const t=make(async(url,o)=>{
  if(o.method==='GET')return json({value:'a'.repeat(300)+'.b.c'});
  posts++;if(posts===1)throw Error('raw response lost');
  if(posts===2)return json({},503);
  return json(packet('WAN_CLEANED_CONFIRMED',{app_deleted_verified:true,exact_peer_absent:true}));
 });
 await assert.rejects(()=>t.launch(material,review),/WAN_MUTATION_REFUSED_OR_UNCERTAIN/);
 await assert.rejects(()=>t.launch(material,review));
 await assert.rejects(()=>t.addPeer(scope,key));
 await assert.rejects(()=>t.cleanup({reconcile:true}));
 await assert.rejects(()=>t.cleanup());
 await assert.rejects(()=>t.cleanup());
 assert.equal((await t.cleanup({reconcile:true})).exactPeerAbsent,true);
 assert.equal(posts,3);
});

test('concurrent or repeated add cannot overwrite original cleanup key; uncertain removal blocks app cleanup',async()=>{
 const originalKey=key,otherKey=Buffer.alloc(32,9).toString('base64');
 let release,entered;
 const gate=new Promise(r=>{release=r;}),started=new Promise(r=>{entered=r;});
 const operations=[];
 const transport=make(async(url,o)=>{
  if(o.method==='GET')return json({value:'a'.repeat(300)+'.b.c'});
  const b=JSON.parse(o.body);
  operations.push([b.operation,b.client_pubkey]);
  if(url.endsWith('/wan-launch'))return json(packet('WAN_MACHINE_CONFIG_CONFIRMED',{machine_created_verified:true,guest_ready_verified:false}));
  if(b.operation==='add'){entered();await gate;return json(packet('PEER_ACTIVE_CONFIRMED',{parameters:{clientAssignedIPv6:'fdaa:1234:5678:0:0:0:0:1/120',gatewayWireGuardPublicKey:gateway,gatewayEndpoint:'iad.gateway.6pn.dev:51820',allowedIPs:'fdaa:1234:5678::/48',independentPeerReadbackVerified:true}}));}
  if(b.operation==='remove')throw Error('uncertain removal');
  if(b.operation==='reconcile-remove')return json(packet('PEER_REVOKED_CONFIRMED',{exact_peer_absent:true}));
  return json(packet('WAN_CLEANED_CONFIRMED',{app_deleted_verified:true,exact_peer_absent:true}));
 });
 await transport.launch(material,review);
 const mutableScope={...scope};
 const first=transport.addPeer(mutableScope,originalKey);
 await started;
 mutableScope.Address='[fdaa:1234:5678::3]:19473';
 await assert.rejects(()=>transport.addPeer(scope,otherKey));
 release();
 assert.equal((await first).allowedIPs,'fdaa:1234:5678::2/128');
 await assert.rejects(()=>transport.addPeer(scope,otherKey));
 await assert.rejects(()=>transport.removePeer());
 await assert.rejects(()=>transport.cleanup());
 assert.equal((await transport.removePeer({reconcile:true})).exactPeerAbsent,true);
 await assert.rejects(()=>transport.removePeer({reconcile:true}));
 assert.equal((await transport.cleanup()).appDeletedVerified,true);
 await assert.rejects(()=>transport.cleanup({reconcile:true}));
 assert.deepEqual(operations,[[undefined,undefined],['add',originalKey],['remove',originalKey],['reconcile-remove',originalKey],['cleanup',undefined]]);
});

test('only exact allowlisted launch failure evidence is emitted; no retry or raw body',async()=>{
 for(const [extra,expected] of [[{launch_failure_reason:'APP_CREATE_TIMESTAMP_STRING'},['APP_CREATE_TIMESTAMP_STRING']],[{launch_failure_reason:'raw private error'},[]],[{launch_failure_reason:'APP_CREATE_TIMESTAMP_STRING',raw:'private'},[]]]){
  const seen=[];let posts=0;
  const t=createOriginalWANMutationTransport({context:c,env,checkoutSHA:c.sourceSHA,diagnostic:x=>seen.push(x),fetcher:async(url,o)=>{
   if(o.method==='GET')return json({value:'a'.repeat(300)+'.b.c'});
   posts++;return json(packet('WAN_LAUNCH_UNCERTAIN',extra),503);
  }});
  await assert.rejects(()=>t.launch(material,review),/WAN_MUTATION_REFUSED_OR_UNCERTAIN/);
  await assert.rejects(()=>t.launch(material,review));assert.deepEqual(seen,expected);assert.equal(posts,1);
 }
});
