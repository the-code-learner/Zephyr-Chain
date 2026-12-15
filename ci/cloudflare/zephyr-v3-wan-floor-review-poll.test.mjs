import {test} from 'node:test';
import assert from 'node:assert/strict';
import {webcrypto} from 'node:crypto';
import {awaitOriginalWANReview} from './zephyr-v3-wan-floor-review-poll.mjs';
import {wanFloorMaterialDigest} from './zephyr-v3-wan-floor-machine-contract.mjs';
if(!globalThis.crypto)globalThis.crypto=webcrypto;
const context={sourceSHA:'a'.repeat(40),runID:'701',runAttempt:'1',nonce:'b'.repeat(32)};
const material={initialB64:'YQ==',historyB64:'e30=',clientPublicB64:Buffer.alloc(1952,5).toString('base64')};
const base={protocol:'zephyr/v3/fly/source-only',source_only:true,direct_peer_hybrid_tls_verified:false,executed_bft_finality_verified:false,fly_signer_authenticated:false,independent_operators_verified:false,mainnet_authorized:false};
const pending={status:409,packet:{...base,state:'WAN_REVIEW_NOT_CONFIRMED'}};
const matched={status:200,packet:{...base,state:'WAN_REVIEW_PIN_MATCHED',independent_review_pin_matched:true,launch_authorized:false,provider_access_attempted:false,private_rpc_invoked:false,fly_resources_created:false}};
test('bounded same-run public review polling never claims launch authority',async()=>{
 let time=0,calls=0;
 const digest=await wanFloorMaterialDigest(context,material);
 const result=await awaitOriginalWANReview(context,material,{clock:()=>time,sleep:async ms=>{time+=ms;},
 request:async(body,timeout)=>{calls++;assert.deepEqual(body,{...context,materialDigest:digest});assert.ok(Object.isFrozen(body));assert.equal(timeout,10000);return calls===3?matched:pending;}});
 assert.equal(calls,3);assert.equal(time,20000);assert.equal(result.launchAuthorized,false);assert.equal(result.actualTunnelVerified,false);
 assert.deepEqual(result.launchBody,{...context,material});
});
test('refuse any malformed, extra, unauthorized or uncertain response without retry',async()=>{
 for(const r of [{...matched,packet:{...matched.packet,launch_authorized:true}},
 {...matched,packet:{...matched.packet,materialDigest:'a'.repeat(64)}},
 {...pending,packet:{...pending.packet,extra:true}}, {status:401,packet:pending.packet},
 {status:503,packet:pending.packet},{status:200,packet:pending.packet},null]){
  let count=0;await assert.rejects(()=>awaitOriginalWANReview(context,material,{clock:()=>0,sleep:async()=>assert.fail('retry'),request:async()=>{count++;return r;}}));assert.equal(count,1);
 }
 let count=0;await assert.rejects(()=>awaitOriginalWANReview(context,material,{clock:()=>0,request:async()=>{count++;throw Error('uncertain');}}));assert.equal(count,1);
});
test('monotonic deadline and hard attempt cap prevent indefinite waiting',async()=>{
 let time=0,count=0;
 await assert.rejects(()=>awaitOriginalWANReview(context,material,{clock:()=>time,sleep:async ms=>{time+=ms;},budgetMs:25000,request:async()=>{count++;return pending;}}),/WAN_REVIEW_TIMEOUT/);
 assert.equal(count,3);
 count=0;await assert.rejects(()=>awaitOriginalWANReview(context,material,{clock:()=>0,sleep:async()=>{},request:async()=>{count++;return pending;}}),/WAN_REVIEW_TIMEOUT/);assert.equal(count,18);
 time=0;await assert.rejects(()=>awaitOriginalWANReview(context,material,{clock:()=>time,request:async()=>{time=-1;return matched;}}),/WAN_REVIEW_CLOCK/);
 time=0;await assert.rejects(()=>awaitOriginalWANReview(context,material,{clock:()=>time,budgetMs:1000,request:async()=>{time=1001;return matched;}}),/WAN_REVIEW_TIMEOUT/);
});
