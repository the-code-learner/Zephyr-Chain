import {test} from 'node:test';
import assert from 'node:assert/strict';
import {runReviewedFloorObservation} from './zephyr-v3-wan-floor-observation-lifecycle.mjs';
import {prepareOriginalWANLaunch,proposeOriginalWANMaterial} from './zephyr-v3-wan-floor-runner-contract.mjs';
const context={sourceSHA:'a'.repeat(40),runID:'701',runAttempt:'1',nonce:'b'.repeat(32)};
const material={initialB64:'YQ==',historyB64:'e30=',clientPublicB64:Buffer.alloc(1952,5).toString('base64')};
const flags={actualTunnelVerified:false,mainnetAuthorized:false};
const config={...flags,machineConfigConfirmed:true,guestReadyVerified:false};
const cleaned={...flags,appDeletedVerified:true,exactPeerAbsent:true};
const review=async(c,m)=>{const a=await proposeOriginalWANMaterial(c,m);return {...flags,reviewPinMatched:true,launchAuthorized:false,launchBody:await prepareOriginalWANLaunch(c,m,{sourceSHA:a.sourceSHA,materialDigest:a.materialDigest})};};
test('explicit reviewed launch holds bounded observation window then confirms exact cleanup',async()=>{
 const ops=[];
 const r=await runReviewedFloorObservation({context,material,review,transport:{
   launch:async(m,p)=>{ops.push('launch');assert.deepEqual(m,material);assert.equal(p.materialDigest,(await proposeOriginalWANMaterial(context,material)).materialDigest);return config;},
   cleanup:async(o)=>{ops.push(o?'reconcile':'cleanup');return cleaned;}
 },hold:async ms=>{assert.equal(ms,180000);ops.push('hold');},event:x=>ops.push(x)});
 assert.deepEqual(ops,['launch','WAN_FLOOR_CONFIG_CONFIRMED_OBSERVATION_WINDOW_OPEN','hold','cleanup','WAN_FLOOR_CLEANUP_CONFIRMED']);
 assert.equal(r.guestIdentityVerified,false);assert.equal(r.appDeletedVerified,true);assert.equal(r.actualTunnelVerified,false);
});
test('refused review never touches provider transport',async()=>{
 const no=async()=>assert.fail('provider called');
 for(const bad of [{...(await review(context,material)),launchAuthorized:true},{...(await review(context,material)),launchBody:{}},{}]){
  await assert.rejects(()=>runReviewedFloorObservation({context,material,review:async()=>bad,transport:{launch:no,cleanup:no}}));
 }
});
test('uncertain launch never repeats, attempts cleanup and only explicit read-only reconciliation',async()=>{
 const ops=[];
 await assert.rejects(()=>runReviewedFloorObservation({context,material,review,transport:{
  launch:async()=>{ops.push('launch');throw Error('lost');},
  cleanup:async o=>{ops.push(o?'reconcile':'cleanup');if(!o)throw Error('lost');return cleaned;}
 },hold:async()=>assert.fail('hold')}),/INCOMPLETE_CLEANED/);
 assert.deepEqual(ops,['launch','cleanup','reconcile']);
});
test('cancellation and unproven cleanup fail closed even after confirmed launch',async()=>{
 const ops=[],controller=new AbortController();
 await assert.rejects(()=>runReviewedFloorObservation({context,material,review,signal:controller.signal,transport:{
  launch:async()=>{ops.push('launch');return config;},cleanup:async o=>{ops.push(o?'reconcile':'cleanup');return {...cleaned,exactPeerAbsent:false};}
 },hold:async()=>{controller.abort();},event:x=>ops.push(x)}),/UNVERIFIED_P0/);
 assert.deepEqual(ops,['launch','WAN_FLOOR_CONFIG_CONFIRMED_OBSERVATION_WINDOW_OPEN','cleanup','reconcile','WAN_FLOOR_CLEANUP_UNVERIFIED_P0']);
});
