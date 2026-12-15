import {test} from 'node:test';
import assert from 'node:assert/strict';
import {executeOperatorControl,runOperatorWorkflow} from './zephyr-v3-wan-floor-operator-control.mjs';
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
