import {test} from 'node:test';
import assert from 'node:assert/strict';
import {executeOperatorControl,runOperatorWorkflow,matchEmptyIncidentAuthorization,matchEmptyIncidentPreflightAuthorization} from './zephyr-v3-wan-floor-operator-control.mjs';
const context={sourceSHA:'a'.repeat(40),runID:'701',runAttempt:'1',nonce:'b'.repeat(32)};
const event={instanceId:'reviewed-once',workflowName:'zephyr-v3-wan-operator-control',payload:{}};
const flags={actualTunnelVerified:false,executedBFTFinalityVerified:false,mainnetAuthorized:false};
const observed={state:'WAN_OPERATOR_PUBLIC_IDENTITY_OBSERVED',...flags,providerScopedPublicObservation:true,guestReadyVerified:false,
 scope:{SourceSHA:context.sourceSHA,RunID:context.runID,RunAttempt:context.runAttempt,Nonce:context.nonce,Address:'[fdaa:1:2::3]:19473'},
 responderPublicB64:Buffer.alloc(1952,7).toString('base64'),certificatePEMB64:Buffer.from('public fixture').toString('base64'),raw:'never copy'};
test('private operator management Workflow is denied by default; exact instance and empty parameters',async()=>{
 let calls=0;
 const rpc={fetch:async()=>{calls++;return new Response(null,{status:404});},
   observePublicIdentity:async()=>{throw Error('forbidden');},recoverExpiredFloor:async()=>{throw Error('forbidden');}};
 const env={FLOOR_OPERATOR_INTERNAL:rpc,ZEPHYR_OPERATOR_INSTANCE:event.instanceId,ZEPHYR_OPERATOR_MODE:'binding-probe-v1'};
 for(const e of [{...event,instanceId:'other'},{...event,payload:{mode:'observe'}},{...event,schedule:{}},{...event,workflowName:'other'}])
  assert.equal((await executeOperatorControl(env,e)).state,'WAN_CONTROL_REFUSED');
 assert.equal((await executeOperatorControl({},event)).state,'WAN_CONTROL_REFUSED');
 assert.equal(calls,0);
 const step={async do(name,config,cb){assert.equal(config.retries.limit,0);assert.equal(config.timeout,'3 minutes');return cb();}};
 assert.deepEqual(await runOperatorWorkflow(env,event,step),{state:'WAN_OPERATOR_BINDING_DENIAL_VERIFIED',operatorFetchDenied:true,...flags});
 assert.equal(calls,1);
 assert.equal((await executeOperatorControl({...env,FLOOR_OPERATOR_INTERNAL:{fetch:async()=>new Response('unexpected',{status:404})}},event)).state,'WAN_CONTROL_UNVERIFIED');
});
test('operator observation passes only exact bounded public data; no caller inputs or recovery',async()=>{
 let calls=0,current=observed;
 const env={ZEPHYR_OPERATOR_MODE:'observe-public-v1',ZEPHYR_OPERATOR_INSTANCE:event.instanceId,
  ZEPHYR_OPERATOR_EXPECTED_CONTEXT:JSON.stringify(context),
  FLOOR_OPERATOR_INTERNAL:{observePublicIdentity:async(...args)=>{assert.deepEqual(args,[]);calls++;return current;},
    fetch:async()=>{throw Error('forbidden');},recoverExpiredFloor:async()=>{throw Error('forbidden');}}};
 assert.equal((await executeOperatorControl(env,{...event,payload:{sourceSHA:context.sourceSHA}})).state,'WAN_CONTROL_REFUSED');
 assert.equal(calls,0);
 const ok=await executeOperatorControl(env,event);
 assert.equal(ok.state,observed.state);assert.equal(ok.raw,undefined);assert.deepEqual(ok.scope,observed.scope);
 assert.equal(ok.responderPublicB64,observed.responderPublicB64);
 for(const bad of [{...observed,scope:{...observed.scope,RunAttempt:'2'}},{...observed,scope:{...observed.scope,Address:'[::1]:19473'}},
  {...observed,scope:{...observed.scope,Address:'[fdaa:::]:19473'}},{...observed,responderPublicB64:'bad'},{...observed,mainnetAuthorized:true},
  {...observed,guestReadyVerified:true}]){
  current=bad;
  const r=await executeOperatorControl(env,event);assert.equal(r.state,'WAN_CONTROL_UNVERIFIED');assert.equal(r.scope,undefined);
 }
 current={state:'PEER_RPC_DISABLED',...flags};
 assert.equal((await executeOperatorControl(env,event)).state,'WAN_OPERATOR_IDENTITY_DISABLED');
 assert.equal(calls,8);
});

test('management API literal empty params accepted; all nonempty or noncanonical strings refused',async()=>{
 let calls=0;
 const env={FLOOR_OPERATOR_INTERNAL:{fetch:async()=>{calls++;return new Response(null,{status:404});}},
  ZEPHYR_OPERATOR_INSTANCE:event.instanceId,ZEPHYR_OPERATOR_MODE:'binding-probe-v1'};
 for(const payload of ['{}',{},null,undefined]){
  const r=await executeOperatorControl(env,{...event,payload});
  assert.equal(r.state,'WAN_OPERATOR_BINDING_DENIAL_VERIFIED');
 }
 for(const payload of ['{ }','{}\\n','null','[]','{"mode":"observe"}','{"x":1}',[],1,true]){
  const r=await executeOperatorControl(env,{...event,payload});
  assert.deepEqual(r,{state:'WAN_CONTROL_REFUSED',reason:'PAYLOAD_FORBIDDEN',...flags});
 }
 assert.equal(calls,4);
 assert.equal((await executeOperatorControl(env,{...event,instanceId:'other'})).reason,'INSTANCE_MISMATCH');
 assert.equal((await executeOperatorControl(env,{...event,workflowName:'other'})).reason,'WORKFLOW_MISMATCH');
 assert.equal((await executeOperatorControl(env,{...event,schedule:{}})).reason,'SCHEDULE_FORBIDDEN');
});

test('named RPC zero-byte stream accepted only with actual EOF and exact 404',async()=>{
 const env={ZEPHYR_OPERATOR_MODE:'binding-probe-v1',ZEPHYR_OPERATOR_INSTANCE:event.instanceId};
 const invoke=async fetch=>executeOperatorControl({...env,FLOOR_OPERATOR_INTERNAL:{fetch}},event);
 const empty=new ReadableStream({start(c){c.close();}});
 assert.equal((await invoke(async()=>new Response(empty,{status:404}))).state,'WAN_OPERATOR_BINDING_DENIAL_VERIFIED');
 // Empty-string Response is also a zero-byte body; the implementation
 // may represent it as immediate EOF. Nonempty bytes must still fail.
 assert.equal((await invoke(async()=>new Response('',{status:404}))).state,'WAN_OPERATOR_BINDING_DENIAL_VERIFIED');
 assert.equal((await invoke(async()=>new Response('x',{status:404}))).reason,'PROBE_BODY_NOT_EMPTY');
 assert.equal((await invoke(async()=>new Response(null,{status:200}))).reason,'PROBE_STATUS_REFUSED');
 assert.equal((await invoke(async()=>({status:404,redirected:true,body:null}))).reason,'PROBE_STATUS_REFUSED');
 assert.equal((await invoke(async()=>{throw Error('provider data must not escape');})).reason,'PROBE_RPC_EXCEPTION');
 assert.equal((await invoke(async()=>({status:404,body:{getReader(){throw Error('unreadable');}}}))).reason,'PROBE_BODY_UNVERIFIED');
});

test('operator incident control is exact no-argument read-only mode; no raw provider fields or cleanup claims',async()=>{
 let calls=0;
 const receipt={state:'WAN_INCIDENT_APP_PRESENT_SNAPSHOT',...flags,providerScopedInventoryObserved:true,machineCount:1,
   administrativeFenceRetained:true,cleanupVerified:false,raw:'never copy'};
 let current=receipt;
 const env={ZEPHYR_OPERATOR_MODE:'inspect-incident-v1',ZEPHYR_OPERATOR_INSTANCE:event.instanceId,
  ZEPHYR_OPERATOR_EXPECTED_CONTEXT:JSON.stringify(context),
  FLOOR_OPERATOR_INTERNAL:{inspectFloorIncident:async(...args)=>{assert.deepEqual(args,[]);calls++;return current;},
    observePublicIdentity:async()=>assert.fail('wrong RPC'),recoverExpiredFloor:async()=>assert.fail('recovery forbidden')}};
 assert.equal((await executeOperatorControl(env,{...event,payload:{app:'other'}})).state,'WAN_CONTROL_REFUSED');
 assert.equal(calls,0);
 const good=await executeOperatorControl(env,event);
 assert.equal(good.state,receipt.state);assert.equal(good.machineCount,1);assert.equal(good.raw,undefined);
 assert.equal(good.cleanupVerified,false);assert.equal(good.administrativeFenceRetained,true);
 for(const bad of [{...receipt,cleanupVerified:true},{...receipt,machineCount:-1},{...receipt,administrativeFenceRetained:false},
  {...receipt,state:'WAN_INCIDENT_APP_ABSENT_SNAPSHOT'}, {...receipt,mainnetAuthorized:true}]){
  current=bad;assert.equal((await executeOperatorControl(env,event)).state,'WAN_CONTROL_UNVERIFIED');
 }
 current={state:'PEER_RPC_DISABLED',...flags};
 assert.equal((await executeOperatorControl(env,event)).state,'WAN_INCIDENT_INSPECTION_DISABLED');
});

test('operator empty incident cleanup mode passes only exact positive receipt, never arbitrary caller target',async()=>{
 const receipt={state:'WAN_EMPTY_INCIDENT_CLEANED_CONFIRMED',...flags,appDeletedVerified:true,exactPeerAbsent:true,reconciledReadOnly:false};
 let current=receipt,calls=0;
 const env={ZEPHYR_OPERATOR_MODE:'cleanup-empty-incident-v1',ZEPHYR_OPERATOR_INSTANCE:event.instanceId,
  ZEPHYR_OPERATOR_EXPECTED_CONTEXT:JSON.stringify(context),FLOOR_OPERATOR_INTERNAL:{
    cleanupEmptyFloorIncident:async(...args)=>{assert.deepEqual(args,[context]);calls++;return current;},
    reconcileEmptyFloorIncident:async(...args)=>{assert.deepEqual(args,[context]);assert.equal(current.reconciledReadOnly,true);return current;},
    inspectFloorIncident:async()=>assert.fail('wrong RPC'),recoverExpiredFloor:async()=>assert.fail('wrong RPC')}};
 assert.equal((await executeOperatorControl(env,{...event,payload:{app:'other'}})).state,'WAN_CONTROL_REFUSED');
 assert.equal(calls,0);
 assert.deepEqual(await executeOperatorControl(env,event),receipt);
 for(const bad of [{...receipt,appDeletedVerified:false},{...receipt,exactPeerAbsent:false},{...receipt,reconciledReadOnly:true},{...receipt,mainnetAuthorized:true}]){
   current=bad;assert.equal((await executeOperatorControl(env,event)).state,'WAN_CONTROL_UNVERIFIED');
 }
 current={...receipt,reconciledReadOnly:true};
 assert.deepEqual(await executeOperatorControl({...env,ZEPHYR_OPERATOR_MODE:'reconcile-empty-incident-v1'},event),current);
});

test('empty incident private authorization denies mismatched mode, full scope and enabled launch before provider I/O',()=>{
 const env={ZEPHYR_V3_WAN_EMPTY_INCIDENT_CLEANUP_ENABLED:'reviewed-empty-incident-v1',
   ZEPHYR_V3_WAN_EMPTY_INCIDENT_PIN:JSON.stringify({context,reconcile:false})};
 assert.deepEqual(matchEmptyIncidentAuthorization(env,context,false),context);
 assert.equal(matchEmptyIncidentAuthorization(env,context,true),null);
 for(const assertion of [undefined,{}, {...context,sourceSHA:'c'.repeat(40)},
   {...context,runID:'702'}, {...context,runAttempt:'2'}, {...context,nonce:'c'.repeat(32)}, {...context,extra:true}]){
   assert.equal(matchEmptyIncidentAuthorization(env,assertion,false),null);
 }
 for(const changed of [{ZEPHYR_V3_WAN_LAUNCH_ENABLED:'reviewed-launch-v1'},
   {ZEPHYR_V3_FLOOR_PEER_RPC_ENABLED:'reviewed-source-only-v1'},
   {ZEPHYR_V3_WAN_EMPTY_INCIDENT_CLEANUP_ENABLED:''},
   {ZEPHYR_V3_WAN_EMPTY_INCIDENT_PIN:'{}'}]){
   assert.equal(matchEmptyIncidentAuthorization({...env,...changed},context,false),null);
 }
 const readOnly={...env,ZEPHYR_V3_WAN_EMPTY_INCIDENT_PIN:JSON.stringify({context,reconcile:true})};
 assert.deepEqual(matchEmptyIncidentAuthorization(readOnly,context,true),context);
 assert.equal(matchEmptyIncidentAuthorization(readOnly,context,false),null);
});
test('reconciliation cannot invoke the mutating cleanup RPC even when it is the only method',async()=>{
 let calls=0;
 const env={ZEPHYR_OPERATOR_MODE:'reconcile-empty-incident-v1',ZEPHYR_OPERATOR_INSTANCE:event.instanceId,
  ZEPHYR_OPERATOR_EXPECTED_CONTEXT:JSON.stringify(context),
  FLOOR_OPERATOR_INTERNAL:{cleanupEmptyFloorIncident:async()=>{calls++;return {};}}};
 assert.equal((await executeOperatorControl(env,event)).state,'WAN_CONTROL_REFUSED');
 assert.equal(calls,0);
});

test('diagnostic capability is independent, read-only and refuses cleanup switch or mismatched scope',async()=>{
 const gate={ZEPHYR_V3_WAN_EMPTY_INCIDENT_PREFLIGHT_ENABLED:'reviewed-empty-preflight-v1',
   ZEPHYR_V3_WAN_EMPTY_INCIDENT_PREFLIGHT_PIN:JSON.stringify(context)};
 assert.deepEqual(matchEmptyIncidentPreflightAuthorization(gate,context),context);
 assert.equal(matchEmptyIncidentPreflightAuthorization(gate,{...context,runAttempt:'2'}),null);
 assert.equal(matchEmptyIncidentPreflightAuthorization({...gate,ZEPHYR_V3_WAN_EMPTY_INCIDENT_CLEANUP_ENABLED:'reviewed-empty-incident-v1'},context),null);
 assert.equal(matchEmptyIncidentAuthorization(gate,context,false),null);
 const receipt={state:'WAN_EMPTY_INCIDENT_PREFLIGHT_REFUSED',reason:'APP_ORG_UNVERIFIED',administrativeFenceRetained:true,cleanupVerified:false,...flags};
 let current=receipt,calls=0;
 const env={ZEPHYR_OPERATOR_MODE:'preflight-empty-incident-v1',ZEPHYR_OPERATOR_INSTANCE:event.instanceId,
  ZEPHYR_OPERATOR_EXPECTED_CONTEXT:JSON.stringify(context),FLOOR_OPERATOR_INTERNAL:{
    preflightEmptyFloorIncident:async(...args)=>{assert.deepEqual(args,[context]);calls++;return current;},
    cleanupEmptyFloorIncident:async()=>assert.fail('mutation forbidden'),
    reconcileEmptyFloorIncident:async()=>assert.fail('reconciliation forbidden')}};
 assert.deepEqual(await executeOperatorControl(env,event),receipt);
 for(const bad of [{...receipt,reason:'raw provider error'},{...receipt,cleanupVerified:true},{...receipt,administrativeFenceRetained:false},{...receipt,mainnetAuthorized:true}]){
   current=bad;assert.equal((await executeOperatorControl(env,event)).state,'WAN_CONTROL_UNVERIFIED');
 }
 const orgEvidence={rest:'SLUG_OTHER',graphql:'MATCH',alias:'RAW_SLUG_MISMATCH',network:'MATCH',apps:'VERIFIED',peers:'VERIFIED',machines:'EMPTY',volumes:'NONEMPTY'};
 current={...receipt,orgEvidence};
 assert.deepEqual(await executeOperatorControl(env,event),current);
 for(const evidence of [{...orgEvidence,raw:'private'},{...orgEvidence,rest:'private-slug'},
   {...orgEvidence,graphql:'private-id'},{...orgEvidence,alias:'MATCH'},{...orgEvidence,alias:'NOT_APPLICABLE'},{...orgEvidence,apps:'UNVERIFIED'},
   {...orgEvidence,machines:'NOT_CHECKED'}]){
   current={...receipt,orgEvidence:evidence};
   assert.equal((await executeOperatorControl(env,event)).state,'WAN_CONTROL_UNVERIFIED');
 }
 current={...receipt,reason:'ORG_UNVERIFIED',orgEvidence};
 assert.equal((await executeOperatorControl(env,event)).state,'WAN_CONTROL_UNVERIFIED');
 current={state:'WAN_EMPTY_INCIDENT_PREFLIGHT_READY',administrativeFenceRetained:true,cleanupVerified:false,...flags};
 assert.deepEqual(await executeOperatorControl(env,event),current);
 assert.equal(calls,15);
});
