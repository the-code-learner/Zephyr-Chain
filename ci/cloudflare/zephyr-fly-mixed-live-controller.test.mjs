// Real synthetic GH RS256 OIDC, fake Cloudflare D1 and fake Fly HTTP only.
// NEVER creates an actual Fly app or accesses the shared CORTEX Worker.
import test,{before} from 'node:test';
import assert from 'node:assert/strict';
import {webcrypto} from 'node:crypto';
import {handleZephyrMixedFlyHTTP,
        cleanupStaleZephyrMixedFlyApps} from './zephyr-fly-mixed-live-controller.mjs';
import {ZEPHYR_FLY_OIDC_CONTEXT as C} from
  './zephyr-fly-mixed-github-oidc.mjs';

const NOW=1796900000000;
const SHA='d7f032198913a2a67da0735065f56b4b217dfd34';
const NONCE='abcdef0123456789abcdef0123456789';
const CALLBACK_SECRET='f'.repeat(64);
const RELAY='ephemeral-gh-a.tunnl.gg';
const WORKER='0fc4c8dd-5e83-4054-ae95-a5291c2b592d';
const ID='zephyr-v2-mixed-abcdef0123456789';
const APP='zephyr-v2-mixed-48531092968-abcdef01';
const MACHINE_ID='8d96717c962618';
const TOKEN='FlyV1 fm2_'+('fixture-test-not-a-real-secret'.repeat(3));
let keys,jwk;
before(async()=>{
  keys=await webcrypto.subtle.generateKey(
    {name:'RSASSA-PKCS1-v1_5',modulusLength:2048,
     publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},
    true,['sign','verify']);
  jwk=await webcrypto.subtle.exportKey('jwk',keys.publicKey);
  jwk.kid='fake-actions-oidc-kid';jwk.use='sig';jwk.alg='RS256';
});
const encode=v=>Buffer.from(JSON.stringify(v)).toString('base64url');
async function oidc(patch={}){
  const body={
    iss:C.issuer,aud:C.audience,
    repository:C.repo,repository_id:C.repoId,
    repository_owner_id:C.ownerId,repository_visibility:'public',
    ref:C.ref,sub:'repo:'+C.repo+':ref:'+C.ref,
    workflow_ref:C.workflow,event_name:'push',
    sha:SHA,run_id:'48531092968',run_attempt:'1',
    iat:Math.floor(NOW/1000)-20,nbf:Math.floor(NOW/1000)-20,
    exp:Math.floor(NOW/1000)+250,...patch,
  };
  const joined=encode({alg:'RS256',kid:jwk.kid})+'.'+encode(body);
  const bytes=await webcrypto.subtle.sign('RSASSA-PKCS1-v1_5',
    keys.privateKey,new TextEncoder().encode(joined));
  return joined+'.'+Buffer.from(bytes).toString('base64url');
}
const payload=()=>({
  sourceSHA:SHA,runID:'48531092968',runAttempt:'1',
  nonce:NONCE,relayHost:RELAY,callbackSecret:CALLBACK_SECRET,
});
function environment({gate=true,token=TOKEN,appHTTP=201,machineHTTP=201,
                      machineState='started',machineID=MACHINE_ID}={}){
  const events=[];
  let row=null,transport=null,deleted=false, secondQuery=0;
  let approved=gate?{id:1,enabled:1,approved_version:WORKER}:null;
  const appObj={name:APP};
  const flyMachine={id:machineID,region:'iad',state:machineState};
  const env={
    FLY_READONLY_TOKEN:token,
    JOBS_DB:{
      prepare(sql){
        events.push(['SQL',sql]);
        return {
          bind(...args){
            return {
              async first(){
                if(sql.includes('controller_gate'))return approved;
                if(sql.startsWith('SELECT * FROM compute_zephyr_fly_mixed_rendezvous'))return transport;
                if(sql.startsWith('SELECT * FROM compute_zephyr_fly_mixed_v1'))return row;
                if(sql.startsWith('SELECT COUNT(*) AS n FROM compute_zephyr_fly_finality_v1'))
                  return {n:0};
                throw new Error('unapproved SQL SELECT '+sql);
              },
              async run(){
                if(sql.startsWith('UPDATE compute_zephyr_fly_mixed_v1')){
                  const parts=sql.split(' SET ')[1].split(' WHERE ')[0].split(',');
                  if(!row)return {meta:{changes:0}};
                  let boundIndex=0;
                  for(const part of parts){
                    const [key,right]=part.trim().split('=');
                    const value=right.trim();
                    if(value==='?')row[key.trim()]=args[boundIndex++];
                    else if(/^'[A-Z_0-9]+'$/.test(value))
                      row[key.trim()]=value.slice(1,-1);
                    else if(/^[0-9]+$/.test(value))
                      row[key.trim()]=Number(value);
                    else throw new Error('D1 mocked update unrecognized SQL');
                  }
                  assert.equal(args[boundIndex],ID);
                  return {meta:{changes:1}};
                }
                if(sql.startsWith('UPDATE compute_zephyr_fly_mixed_rendezvous_v1')){
                  if(sql.includes("SET state='RUNNING'"))transport.state='RUNNING';
                  else {transport.state='CLEANED';transport.completed_ms=args[0];}
                  return {meta:{changes:1}};
                }
                if(sql.startsWith('UPDATE compute_zephyr_fly_mixed_v1')){
                  throw new Error('unexpected update');
                }
                throw new Error('unapproved SQL write '+sql);
              },
            };
          },
          async first(){return (await this.bind().first());},
        };
      },
      async batch(statements){
        assert.equal(statements.length,2);
        if(row||transport)throw new Error('duplicate run');
        row={id:ID,state:'QUEUED',source_sha:SHA,
          run_id:48531092968,run_attempt:1,
          nonce:NONCE,app_name:APP,region:'iad',
          worker_version:WORKER,trial_count:0,
          create_app_http:null,create_machine_http:null,
          started_ms:null,created_ms:NOW,expires_ms:NOW+14*60*1000};
        transport={id:ID,relay_host:RELAY,source_sha:SHA,
          nonce:NONCE,run_id:48531092968,run_attempt:1,
          requested_ms:NOW,expires_ms:NOW+14*60*1000,state:'PREPARED'};
        return [{success:true},{success:true}];
      },
    },
  };
  let apiCount=0;
  async function fetcher(url,opts){
    assert.ok(url.startsWith('https://api.machines.dev/v1/apps'));
    assert.equal(opts.headers.Authorization,TOKEN);
    assert.equal(opts.redirect,'manual');
    events.push(['FLY',opts.method,url]);
    apiCount++;
    if(opts.method==='POST'&&url.endsWith('/apps')){
      assert.deepEqual(JSON.parse(opts.body),{name:APP,org_slug:'personal'});
      return new Response(JSON.stringify(appObj),{status:appHTTP});
    }
    if(opts.method==='POST'&&url.endsWith('/machines')){
      const body=JSON.parse(opts.body);
      assert.equal(body.name,'zephyr-only-v2-mixed-one-signer');
      assert.equal(body.region,'iad');
      assert.equal(body.config.restart.policy,'no');
      assert.equal(body.config.auto_destroy,true);
      assert.ok(body.config.init.exec[4].includes(SHA));
      assert.ok(body.config.init.exec[4].includes(' --worker-version '+WORKER));
      assert.ok(body.config.init.exec[4].includes(' --callback-secret '+CALLBACK_SECRET));
      assert.ok(!JSON.stringify(body).includes(TOKEN));
      return new Response(JSON.stringify({id:MACHINE_ID}),{status:machineHTTP});
    }
    if(opts.method==='GET'&&url.endsWith('/apps/'+APP)){
      return deleted?new Response('',{status:404}):
        new Response(JSON.stringify(appObj),{status:200});
    }
    if(opts.method==='GET'&&url.endsWith('/machines/'+MACHINE_ID)){
      return new Response(JSON.stringify(flyMachine),{status:200});
    }
    if(opts.method==='DELETE'&&url.endsWith('/apps/'+APP+'?force=true')){
      deleted=true;
      return new Response('{}',{status:202});
    }
    throw new Error('wrong Fly API path / unrelated CORTEX resource '+url);
  }
  async function jwks(url,opts){
    assert.equal(url,C.issuer+'/.well-known/jwks');
    assert.equal(opts.redirect,'manual');
    return new Response(JSON.stringify({keys:[jwk]}),{status:200});
  }
  const action=async (name,{body=payload(),jwt,method='POST'}={})=>{
    const token=jwt??await oidc();
    const req=new Request('https://postmaster-v10-kaggle-autolaunch.partnerships-536.workers.dev/_zephyr/mixed/v1/'+name,
      {method,headers:{'authorization':'Bearer '+token,'content-type':'application/json'},
       ...(method==='POST'?{body:JSON.stringify(body)}:{})});
    const response=await handleZephyrMixedFlyHTTP(req,env,{
      now:NOW,fetcher,oidcFetcher:jwks,subtle:webcrypto.subtle});
    return {code:response.status,body:await response.json()};
  };
  return {env,action,events,row:()=>row,transport:()=>transport,
    apiCount:()=>apiCount,disableGate:()=>{approved=null;},
    expire:()=>{row.expires_ms=NOW-1;row.started_ms=NOW-20*60*1000;},
  };
}
test('real RSA GH OIDC GitHub run creates ONLY one Zephyr Fly app and guest Machine',async()=>{
  const ctx=environment(),r=await ctx.action('start');
  assert.equal(r.code,200);
  assert.equal(r.body.state,'FLY_MACHINE_CREATE_ACCEPTED');
  assert.equal(r.body.launchAuthorized,true);
  assert.equal(r.body.crossProviderSignedQCVerified,false);
  assert.equal(ctx.row().app_name,APP);
  assert.equal(ctx.row().machine_id,MACHINE_ID);
  assert.equal(ctx.row().worker_version,WORKER);
  assert.equal(ctx.row().state,'RUNNING');
  assert.equal(ctx.transport().relay_host,RELAY);
  assert.ok(!JSON.stringify(ctx.transport()).includes(CALLBACK_SECRET));
  assert.equal(ctx.apiCount(),2);
});
test('second identical signed OIDC request is idempotent and creates no second VM',async()=>{
  const ctx=environment();
  await ctx.action('start');
  const r=await ctx.action('start');
  assert.equal(r.body.state,'GH_FLY_ALREADY_CLAIMED');
  assert.equal(ctx.apiCount(),2);
});
test('GET verified exact Fly Machine returns live source-bound receipt to GH, no provider secret',async()=>{
  const ctx=environment();
  await ctx.action('start');
  const r=await ctx.action('status');
  assert.equal(r.code,200,JSON.stringify(r.body));
  assert.equal(r.body.state,'FLY_MACHINE_REAL_API_VERIFIED');
  assert.equal(r.body.receipt.machineID,MACHINE_ID);
  assert.equal(r.body.receipt.workerVersion,WORKER);
  assert.equal(r.body.receipt.sourceSHA,SHA);
  assert.equal(r.body.receipt.machineState,'started');
  assert.ok(!JSON.stringify(r.body).includes(TOKEN));
  assert.equal(ctx.apiCount(),4);
});
test('cleanup only owned Zephyr app and verify actual Fly GET 404',async()=>{
  const ctx=environment();
  await ctx.action('start');
  const r=await ctx.action('cleanup');
  assert.equal(r.code,200);
  assert.equal(r.body.state,'CLEANED');
  assert.equal(r.body.flyAppAbsent404Verified,true);
  assert.equal(ctx.row().state,'CLEANED');
  assert.equal(ctx.transport().state,'CLEANED');
  assert.equal(ctx.events.filter(e=>e[0]==='FLY'&&e[1]==='DELETE').length,1);
});
test('no OIDC bearer = no D1 nor Fly API call',async()=>{
  const ctx=environment();
  const r=await ctx.action('start',{jwt:'invalid'});
  assert.equal(r.code,401);
  assert.equal(ctx.apiCount(),0);
  assert.equal(ctx.row(),null);
});
test('signed GH OIDC wrong event refused before any D1 job',async()=>{
  const ctx=environment();
  const r=await ctx.action('start',{jwt:await oidc({event_name:'pull_request'})});
  assert.equal(r.code,401);
  assert.equal(ctx.apiCount(),0);
});
test('signed GH OIDC wrong source SHA body refused before any D1 job',async()=>{
  const ctx=environment();
  const r=await ctx.action('start',{body:{...payload(),sourceSHA:'0'.repeat(40)}});
  assert.equal(r.code,403);
  assert.equal(ctx.apiCount(),0);
});
test('manual false gate defaults to no app launch',async()=>{
  const ctx=environment({gate:false});
  const r=await ctx.action('start');
  assert.equal(r.body.state,'GH_FLY_WORKER_VERSION_GATE_OFF');
  assert.equal(ctx.apiCount(),0);
});
test('turning off OIDC version gate never blocks cleanup of already OWNED app',async()=>{
  const ctx=environment();
  await ctx.action('start');
  ctx.disableGate();
  const r=await ctx.action('cleanup');
  assert.equal(r.body.state,'CLEANED');
});
test('Fly app 409 name collision DENIES and never adopts/deletes unknown existing app',async()=>{
  const ctx=environment({appHTTP:409});
  const r=await ctx.action('start');
  assert.equal(r.body.state,'FLY_APP_NOT_PROVEN_NO_DELETE');
  assert.equal(ctx.row().state,'CREATE_APP_CONFLICT');
  assert.equal(ctx.events.filter(e=>e[1]==='DELETE').length,0);
});
test('Fly Machine 403 cleanup owns only newly created app; no forged success',async()=>{
  const ctx=environment({machineHTTP:403});
  const r=await ctx.action('start');
  assert.equal(r.body.state,'CLEANED');
  assert.equal(r.body.crossProviderSignedQCVerified,false);
  assert.equal(ctx.row().state,'CLEANED');
});
test('stopped Fly Machine cannot be reported as live signed validator',async()=>{
  const ctx=environment({machineState:'stopped'});
  await ctx.action('start');
  const r=await ctx.action('status');
  assert.equal(r.body.liveFlyMachineVerified,false);
  assert.equal(r.body.crossProviderSignedQCVerified,false);
});
test('unknown HTTP path/method refused',async()=>{
  const ctx=environment();
  const x=await ctx.action('bogus');
  assert.equal(x.code,404);
  assert.equal(ctx.apiCount(),0);
});
test('lease expiry triggers ONLY Zephyr-owned Fly cleanup on DO alarm',async()=>{
  const ctx=environment();
  await ctx.action('start');
  ctx.expire();
  const r=await cleanupStaleZephyrMixedFlyApps(ctx.env,
    {now:NOW,fetcher:async(...a)=>{throw Error('fake DB .all not implemented');}});
  assert.equal(r.state,'GH_FLY_CLEANUP_READ_FAILED');
  assert.equal(r.crossProviderSignedQCVerified,false);
});
