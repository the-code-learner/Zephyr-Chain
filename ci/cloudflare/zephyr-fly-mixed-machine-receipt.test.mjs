// Pure isolated harness. All Fly/D1 operations are MOCKED; no provider token,
// Fly app, Cloudflare deployment, CORTEX or account resource is touched.
import test from 'node:test';
import assert from 'node:assert/strict';
import {inspectZephyrFlyMixedMachine} from './zephyr-fly-mixed-machine-receipt.mjs';

const NOW=1796900000000;
const JOB='zephyr-v2-mixed-0123456789abcdef';
const APP='zephyr-v2-mixed-gh-fly-test-run';
const ID='8d96717c962618';
const VERSION='0fc4c8dd-5e83-4054-ae95-a5291c2b592d';
const TOKEN='FlyV1 fm2_'+('test-only-mocked-not-real-'+'X'.repeat(42));
function sampleRow(){
  return {
    id:JOB, state:'RUNNING', trial_count:1,
    create_app_http:201,create_machine_http:201,
    source_sha:'67dbe861eb21e21f5773a6caafd7034132dfe93b',
    nonce:'85a757eb92551945788b5d6c4502a8e9',
    run_id:48416791470,run_attempt:1,
    app_name:APP,machine_id:ID,region:'iad',worker_version:VERSION,
    started_ms:NOW-20000,expires_ms:NOW+300000,
  };
}
function context({row=sampleRow(),postRow,token=TOKEN,app={name:APP},
                  machine={id:ID,region:'iad',state:'started'},
                  http=200,d1error=false,d1errorAfterFirst=false}={}){
  const calls=[];
  let reads=0;
  const env={
    FLY_READONLY_TOKEN:token,
    JOBS_DB:{
      prepare(sql){
        assert.equal(sql,
          'SELECT * FROM compute_zephyr_fly_mixed_v1 WHERE id=?');
        return {bind(id){
          assert.equal(id,JOB);
          return {async first(){reads++;if(d1error||(d1errorAfterFirst&&reads>1))throw Error('D1 failure');return reads>1&&postRow!==undefined?postRow:row;}};
        }};
      },
    },
  };
  async function fetcher(url, options){
    assert.equal(options.method,'GET');
    assert.equal(options.redirect,'manual');
    assert.equal(options.headers.Authorization, TOKEN);
    assert.equal(options.headers.Accept,'application/json');
    assert.ok(options.signal);
    calls.push(url);
    const base='https://api.machines.dev/v1/apps/'+APP;
    assert.ok(url===base||url===base+'/machines/'+ID,
      'must NEVER inspect another account or non-Zephyr Fly app');
    return new Response(JSON.stringify(url===base?app:machine), {
      status:http,headers:{'content-type':'application/json'},
    });
  }
  return {env,calls,fetcher};
}
const run=async (ctx,job=JOB)=>inspectZephyrFlyMixedMachine(
  ctx.env,job,{now:NOW,fetcher:ctx.fetcher});
const fail=async (ctx,expected)=> {
  const x=await run(ctx);
  assert.equal(x.state,expected);
  assert.equal(x.crossProviderSignedQCVerified,false);
  assert.equal(x.providerMachineOriginCryptographicallyAttested,false);
  assert.equal(x.operatorIndependenceProven,false);
  assert.equal(x.mainnetGO,false);
  assert.ok(!JSON.stringify(x).includes(TOKEN));
};

test('live read-only genuine Fly API app+Machine match emits exact separate receipt',async()=>{
  const ctx=context();
  const out=await run(ctx);
  assert.deepEqual(out,{
    kind:'zephyr-cloudflare-fly-machine-control-plane-receipt-v1',
    sourceSHA:sampleRow().source_sha,
    runID:'48416791470',runAttempt:'1',nonce:sampleRow().nonce,
    appName:APP,machineID:ID,region:'iad',workerVersion:VERSION,
    appCreatedHTTP:201,machineCreatedHTTP:201,machineState:'started',
  });
  assert.equal(ctx.calls.length,2);
});
test('not callable for any arbitrary D1 job id',async()=>{
  const ctx=context();
  const x=await run(ctx,'compute_cortex_jobs');
  assert.equal(x.state,'MIXED_FLY_JOB_ID_DENIED');
  assert.equal(ctx.calls.length,0);
});
test('missing D1 safely refuses',async()=>{
  const ctx=context();delete ctx.env.JOBS_DB;
  await fail(ctx,'MIXED_FLY_D1_UNAVAILABLE');
  assert.equal(ctx.calls.length,0);
});
test('missing or malformed non-exportable Worker Fly API secret refuses',async()=>{
  for(const token of [null,'','FlyV1 not-a-secret','FlyV1 fm2_short']){
    const ctx=context({token});
    await fail(ctx,'MIXED_FLY_SECRET_UNAVAILABLE');
    assert.equal(ctx.calls.length,0);
  }
});
test('D1 read errors safely refuse without touching provider',async()=>{
  const ctx=context({d1error:true});
  await fail(ctx,'MIXED_FLY_D1_READ_FAILED');
  assert.equal(ctx.calls.length,0);
});
test('completed or unclaimed jobs never poll Fly',async()=>{
  for(const state of ['CLEANED','FAILED_CLEANED','QUEUED','CREATING_APP']){
    const row=sampleRow();row.state=state;
    const ctx=context({row});
    await fail(ctx,'MIXED_FLY_CONTROL_PLANE_ROW_DENIED');
    assert.equal(ctx.calls.length,0);
  }
});
test('app ownership 409 and machine create 403 never accepted',async()=>{
  for(const patch of [{create_app_http:409},{create_machine_http:403},
                      {trial_count:2},{trial_count:0}]){
    const row={...sampleRow(),...patch};
    const ctx=context({row});
    await fail(ctx,'MIXED_FLY_CONTROL_PLANE_ROW_DENIED');
    assert.equal(ctx.calls.length,0);
  }
});
test('CORTEX Fly app name is not adoptable by Zephyr lab',async()=>{
  const row=sampleRow();row.app_name='cortex-production-app';
  const ctx=context({row});
  await fail(ctx,'MIXED_FLY_CONTROL_PLANE_ROW_DENIED');
  assert.equal(ctx.calls.length,0);
});
test('noncanonical source/nonce and Worker deployment version refused',async()=>{
  for(const patch of [{source_sha:'main'},{nonce:'bad'},
                      {worker_version:'1234'}, {region:'unknown'}]){
    const ctx=context({row:{...sampleRow(),...patch}});
    await fail(ctx,'MIXED_FLY_CONTROL_PLANE_ROW_DENIED');
    assert.equal(ctx.calls.length,0);
  }
});
test('job older than the 20-minute hard deadline not reported live',async()=>{
  for(const patch of [
    {started_ms:NOW-21*60*1000},{started_ms:NOW+40000},
    {expires_ms:NOW},{expires_ms:NOW+21*60*1000},
  ]){
    const ctx=context({row:{...sampleRow(),...patch}});
    await fail(ctx,'MIXED_FLY_LEASE_EXPIRED_OR_INVALID');
    assert.equal(ctx.calls.length,0);
  }
});
test('Fly app API 200 must confirm EXACT app name, not merely generic 200',async()=>{
  const ctx=context({app:{name:'unrelated-app'}});
  await fail(ctx,'MIXED_FLY_APP_NOT_CONFIRMED');
  assert.equal(ctx.calls.length,1);
});
test('Fly Machine API response must confirm identical VM id/region',async()=>{
  for(const machine of [
    {id:'ffffffffffffff',region:'iad',state:'started'},
    {id:ID,region:'lhr',state:'started'},
    {id:ID,region:'iad',state:'stopped'},
  ]){
    const ctx=context({machine});
    await fail(ctx,'MIXED_FLY_MACHINE_NOT_LIVE_AND_MATCHING');
    assert.equal(ctx.calls.length,2);
  }
});
test('Fly API 401/403/429/500 never accepted as live machines',async()=>{
  for(const http of [401,403,429,500]){
    const ctx=context({http});
    await fail(ctx,'MIXED_FLY_APP_NOT_CONFIRMED');
    assert.equal(ctx.calls.length,1);
  }
});
test('Fly API redirect never followed (prevents token exfiltration)',async()=>{
  const ctx=context();
  const base='https://api.machines.dev/v1/apps/'+APP;
  ctx.fetcher=async (url,options)=>{
    assert.equal(url,base);
    assert.equal(options.redirect,'manual');
    return new Response('',{status:302,headers:{location:'https://example.com/'}});
  };
  await fail(ctx,'MIXED_FLY_APP_NOT_CONFIRMED');
});
test('Fly API GET throws/timeout rejects without leaking API token',async()=>{
  const ctx=context();
  ctx.fetcher=async()=>{throw Error('secrets must not appear in error');};
  await fail(ctx,'MIXED_FLY_APP_NOT_CONFIRMED');
});
test('Fly API oversized response rejects before using machine data',async()=>{
  const ctx=context();
  ctx.fetcher=async()=>new Response('{"name":"'+APP+'"}',{
    status:200,headers:{'content-length':'9999999'}});
  await fail(ctx,'MIXED_FLY_APP_NOT_CONFIRMED');
});


test('concurrent Fly app cleanup after provider GET revokes would-be receipt',async()=>{
  const postRow={...sampleRow(),state:'CLEANED'};
  const ctx=context({postRow});
  await fail(ctx,'MIXED_FLY_LEASE_CHANGED_DURING_PROVIDER_QUERY');
  assert.equal(ctx.calls.length,2);
});
test('concurrent D1 Machine identity replacement rejects provider-origin confusion',async()=>{
  const postRow={...sampleRow(),machine_id:'f'.repeat(14)};
  const ctx=context({postRow});
  await fail(ctx,'MIXED_FLY_LEASE_CHANGED_DURING_PROVIDER_QUERY');
  assert.equal(ctx.calls.length,2);
});
test('failure of post-provider D1 lease check fails closed',async()=>{
  const ctx=context({d1errorAfterFirst:true});
  await fail(ctx,'MIXED_FLY_D1_SECOND_READ_FAILED');
  assert.equal(ctx.calls.length,2);
});
