import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createOriginalWANReviewTransport} from './zephyr-v3-wan-floor-review-https.mjs';
const context={sourceSHA:'a'.repeat(40),runID:'701',runAttempt:'1',nonce:'b'.repeat(32)};
const body={...context,materialDigest:'c'.repeat(64)};
const env={GITHUB_ACTIONS:'true',RUNNER_ENVIRONMENT:'github-hosted',GITHUB_REPOSITORY:'the-code-learner/Zephyr-Chain',
 GITHUB_REF:'refs/heads/main',GITHUB_EVENT_NAME:'workflow_dispatch',
 GITHUB_WORKFLOW_REF:'the-code-learner/Zephyr-Chain/.github/workflows/v3-fly-floor-wan.yml@refs/heads/main',
 GITHUB_SHA:context.sourceSHA,GITHUB_RUN_ID:context.runID,GITHUB_RUN_ATTEMPT:context.runAttempt,
 ACTIONS_ID_TOKEN_REQUEST_URL:'https://pipelines.actions.githubusercontent.com/oidc?api-version=2.0',
 ACTIONS_ID_TOKEN_REQUEST_TOKEN:'r'.repeat(48)};
const jwt='a'.repeat(300)+'.b.c';
const json=(p,status=200)=>new Response(JSON.stringify(p),{status,headers:{'content-type':'application/json'}});
const make=(fetcher,e=env,sha=context.sourceSHA)=>createOriginalWANReviewTransport({context,env:e,checkoutSHA:sha,fetcher});
test('fixed issuer and controller, fresh OIDC per poll, same total deadline',async()=>{
 let calls=0,signal;
 const request=make(async(url,o)=>{
  calls++;assert.equal(o.redirect,'error');
  if(calls%2===1){
   assert.equal(new URL(url).hostname,'pipelines.actions.githubusercontent.com');
   assert.equal(new URL(url).searchParams.get('audience'),'zephyr-v3-fly-floor-peer-v1');
   assert.equal(o.headers.Authorization,'Bearer '+env.ACTIONS_ID_TOKEN_REQUEST_TOKEN);
   assert.equal(o.method,'GET');signal=o.signal;return json({value:jwt});
  }
  assert.equal(url,'https://zephyr-v3-fly-controller.partnerships-536.workers.dev/_zephyr/v3/fly/v1/wan-review');
  assert.equal(o.headers.Authorization,'Bearer '+jwt);assert.equal(o.method,'POST');assert.equal(o.signal,signal);
  assert.deepEqual(JSON.parse(o.body),body);return json({state:'WAN_REVIEW_NOT_CONFIRMED'},409);
 });
 assert.equal((await request(body,10000)).status,409);
 assert.equal((await request(body,10000)).status,409);assert.equal(calls,4);
});
test('refuse foreign issuer, checkout, workflow, context and extras before network',async()=>{
 const no=async()=>assert.fail('network');
 for(const url of ['http://pipelines.actions.githubusercontent.com/a','https://evil.invalid/a','https://pipelines.actions.githubusercontent.com.evil.invalid/a','https://u@pipelines.actions.githubusercontent.com/a','https://pipelines.actions.githubusercontent.com:444/a','https://pipelines.actions.githubusercontent.com/a?audience=bad','https://pipelines.actions.githubusercontent.com/a#x']){
  assert.throws(()=>make(no,{...env,ACTIONS_ID_TOKEN_REQUEST_URL:url}));
 }
 assert.throws(()=>make(no,env,'b'.repeat(40)));
 assert.throws(()=>make(no,{...env,GITHUB_EVENT_NAME:'push'}));
 const request=make(no);
 for(const b of [{...body,nonce:'d'.repeat(32)},{...body,seed:'no'},{...body,materialDigest:'bad'}])await assert.rejects(()=>request(b,10000));
 await assert.rejects(()=>request(body,10001));
});
test('no controller call on bad token; no retry or leaked error on invalid response',async()=>{
 for(const bad of [json({value:'bad'}),json({value:jwt},401),new Response('x'.repeat(33000),{headers:{'content-type':'application/json'}})]){
  let n=0;await assert.rejects(()=>make(async()=>{n++;return bad;})(body,10000),/^Error: WAN_REVIEW_TRANSPORT_REFUSED$/);assert.equal(n,1);
 }
 for(const bad of [json({},503),new Response('not json',{headers:{'content-type':'application/json'}}),new Response('x'.repeat(16385),{headers:{'content-type':'application/json'}})]){
  let n=0;await assert.rejects(()=>make(async()=>++n===1?json({value:jwt}):bad)(body,10000));assert.equal(n,2);
 }
 let n=0;await assert.rejects(()=>make(async()=>{n++;throw Error('untrusted upstream text');})(body,10000),/^Error: WAN_REVIEW_TRANSPORT_REFUSED$/);assert.equal(n,1);
});
