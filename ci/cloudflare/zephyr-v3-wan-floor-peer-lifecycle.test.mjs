import {test} from 'node:test';
import assert from 'node:assert/strict';
import {runReviewedFloorPeerRoute} from './zephyr-v3-wan-floor-peer-lifecycle.mjs';
import {createOriginalWANMutationTransport} from './zephyr-v3-wan-floor-mutation-https.mjs';
import {proposeOriginalWANMaterial,prepareOriginalWANLaunch} from './zephyr-v3-wan-floor-runner-contract.mjs';

const context={sourceSHA:'a'.repeat(40),runID:'701',runAttempt:'1',nonce:'b'.repeat(32)};
const material={initialB64:'YQ==',historyB64:'e30=',clientPublicB64:Buffer.alloc(1952,5).toString('base64')};
const scope={SourceSHA:context.sourceSHA,RunID:context.runID,RunAttempt:context.runAttempt,Nonce:context.nonce,Address:'[fdaa:1234:5678::2]:19473'};
const originalWGPublic=Buffer.alloc(32,7).toString('base64');
const gateway=Buffer.alloc(32,8).toString('base64');
const flags={actualTunnelVerified:false,mainnetAuthorized:false};
const review=async(c,m)=>{
 const candidate=await proposeOriginalWANMaterial(c,m);
 return {...flags,reviewPinMatched:true,launchAuthorized:false,launchBody:await prepareOriginalWANLaunch(c,m,{sourceSHA:candidate.sourceSHA,materialDigest:candidate.materialDigest})};
};
const env={GITHUB_ACTIONS:'true',RUNNER_ENVIRONMENT:'github-hosted',GITHUB_REPOSITORY:'the-code-learner/Zephyr-Chain',GITHUB_REF:'refs/heads/main',GITHUB_EVENT_NAME:'workflow_dispatch',GITHUB_WORKFLOW_REF:'the-code-learner/Zephyr-Chain/.github/workflows/v3-fly-floor-wan.yml@refs/heads/main',GITHUB_SHA:context.sourceSHA,GITHUB_RUN_ID:context.runID,GITHUB_RUN_ATTEMPT:context.runAttempt,ACTIONS_ID_TOKEN_REQUEST_URL:'https://pipelines.actions.githubusercontent.com/oidc',ACTIONS_ID_TOKEN_REQUEST_TOKEN:'r'.repeat(48)};
const packet=(state,extra)=>({state,protocol:'zephyr/v3/fly/source-only',source_only:true,fly_signer_authenticated:false,independent_operators_verified:false,direct_peer_hybrid_tls_verified:false,executed_bft_finality_verified:false,mainnet_authorized:false,...extra});
const json=p=>new Response(JSON.stringify(p),{headers:{'content-type':'application/json'}});
function fixture(faults=[]){
 const ops=[],controller=new AbortController();
 const transport=createOriginalWANMutationTransport({context,checkoutSHA:context.sourceSHA,env,fetcher:async(url,o)=>{
  if(o.method==='GET')return json({value:'a'.repeat(300)+'.b.c'});
  const b=JSON.parse(o.body),op=b.operation||'launch';
  ops.push(op);
  assert.equal(b.runID,context.runID);
  if(['add','remove','reconcile-remove'].includes(op))assert.equal(b.client_pubkey,originalWGPublic);
  if(faults.includes(op))throw Error('response lost');
  if(op==='launch')return json(packet('WAN_MACHINE_CONFIG_CONFIRMED',{machine_created_verified:true,guest_ready_verified:false}));
  if(op==='add')return json(packet('PEER_ACTIVE_CONFIRMED',{parameters:{clientAssignedIPv6:'fdaa:1234:5678:0:0:0:0:1/120',gatewayWireGuardPublicKey:gateway,gatewayEndpoint:'iad.gateway.6pn.dev:51820',allowedIPs:'fdaa:1234:5678::/48',independentPeerReadbackVerified:true}}));
  if(op.includes('remove'))return json(packet('PEER_REVOKED_CONFIRMED',{exact_peer_absent:true}));
  return json(packet('WAN_CLEANED_CONFIRMED',{app_deleted_verified:true,exact_peer_absent:true}));
 }});
 const options={context,material,review,transport,originalWGPublic,signal:controller.signal,
  verifyScope:async(c,m,signal)=>{
   ops.push('verify');assert.deepEqual(c,context);assert.deepEqual(m,material);assert.equal(signal.aborted,false);
   if(faults.includes('scope'))return {...scope,RunID:'999'};
   if(faults.includes('abort-scope')){controller.abort();return new Promise(()=>{});}
   return scope; // unit fixture only: never real signature evidence
  },
  localRoute:{
   configure:async(r,signal)=>{
    ops.push('configure');assert.equal(r.allowedIPs,'fdaa:1234:5678::2/128');assert.equal(r.floorAddress,scope.Address);assert.equal(signal.aborted,false);
    if(faults.includes('configure'))throw Error('partial kernel change');
    if(faults.includes('abort-configure'))controller.abort();
    return {...flags,exactRouteReadbackConfirmed:true};
   },
   teardown:async()=>{ops.push('teardown');return {ownedInterfaceAbsent:!faults.includes('teardown')};}
  },
  event:()=>{throw Error('logging failure');}
 };
 return {options,ops};
}
test('real mutation transport plus fixture scope and local route: exact ordered lease and teardown, no tunnel claim',async()=>{
 const {options,ops}=fixture();
 const r=await runReviewedFloorPeerRoute(options);
 assert.deepEqual(ops,['launch','verify','add','configure','teardown','remove','cleanup']);
 assert.deepEqual(r,{...flags,exactRouteReadbackConfirmed:true,ownedInterfaceAbsent:true,exactPeerAbsent:true,appDeletedVerified:true,executedBFTFinalityVerified:false});
});
test('review refusal never launches and bad or cancelled signed-scope adapter result never adds peer',async()=>{
 const a=fixture();a.options.review=async()=>({...await review(context,material),launchAuthorized:true});
 await assert.rejects(()=>runReviewedFloorPeerRoute(a.options),/REFUSED/);
 assert.deepEqual(a.ops,[]);
 for(const fault of ['scope','abort-scope']){
  const {options,ops}=fixture([fault]);
  await assert.rejects(()=>runReviewedFloorPeerRoute(options),/INCOMPLETE_CLEANED/);
  assert.deepEqual(ops,['launch','verify','cleanup']);
 }
});
test('uncertain launch or peer add is never repeated; exact cleanup still runs',async()=>{
 for(const [faults,expected] of [
  [['launch'],['launch','cleanup']],
  [['add'],['launch','verify','add','remove','cleanup']],
  [['add','remove','cleanup'],['launch','verify','add','remove','reconcile-remove','cleanup','reconcile-cleanup']]
 ]){
  const {options,ops}=fixture(faults);
  await assert.rejects(()=>runReviewedFloorPeerRoute(options),/INCOMPLETE_CLEANED/);
  assert.deepEqual(ops,expected);
 }
});
test('failure or cancellation after partial local configuration first tears down owned interface then revokes peer',async()=>{
 for(const fault of ['configure','abort-configure']){
  const {options,ops}=fixture([fault]);
  await assert.rejects(()=>runReviewedFloorPeerRoute(options),/INCOMPLETE_CLEANED/);
  assert.deepEqual(ops,['launch','verify','add','configure','teardown','remove','cleanup']);
 }
});
test('unverified provider peer absence blocks app deletion; local uncertainty never skips provider cleanup',async()=>{
 const a=fixture(['remove','reconcile-remove']);
 await assert.rejects(()=>runReviewedFloorPeerRoute(a.options),/UNVERIFIED_P0/);
 assert.deepEqual(a.ops,['launch','verify','add','configure','teardown','remove','reconcile-remove']);
 const b=fixture(['teardown']);
 await assert.rejects(()=>runReviewedFloorPeerRoute(b.options),/UNVERIFIED_P0/);
 assert.deepEqual(b.ops,['launch','verify','add','configure','teardown','remove','cleanup']);
 const c=fixture(['cleanup','reconcile-cleanup']);
 await assert.rejects(()=>runReviewedFloorPeerRoute(c.options),/UNVERIFIED_P0/);
 assert.deepEqual(c.ops,['launch','verify','add','configure','teardown','remove','cleanup','reconcile-cleanup']);
});
test('operator scope rendezvous deadline cleans app without adding a peer',async t=>{
 t.mock.timers.enable({apis:['setTimeout']});
 const {options,ops}=fixture();
 let entered,observedAbort=false;
 const started=new Promise(resolve=>{entered=resolve;});
 options.verifyScope=async(c,m,signal)=>{
  ops.push('verify');signal.addEventListener('abort',()=>{observedAbort=true;},{once:true});entered();
  return new Promise(()=>{});
 };
 const pending=runReviewedFloorPeerRoute(options);
 const refused=assert.rejects(pending,/INCOMPLETE_CLEANED/);
 await started;
 t.mock.timers.tick(120000);
 await refused;
 assert.equal(observedAbort,true);
 assert.deepEqual(ops,['launch','verify','cleanup']);
});
