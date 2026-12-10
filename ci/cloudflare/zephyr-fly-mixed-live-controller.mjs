// Opt-in Zephyr-only Cloudflare Fly launch controller; no CORTEX route changes.
// NOT imported/deployed until independently reviewed, source CI and live-version
// gate are green. GH OIDC RS256 is REQUIRED, not a secret shared with GitHub.
import {verifyZephyrFlyOIDC,validateZephyrFlyLaunchBody} from
  './zephyr-fly-mixed-github-oidc.mjs';
import {inspectZephyrFlyMixedMachine} from
  './zephyr-fly-mixed-machine-receipt.mjs';

const JOB_TABLE='compute_zephyr_fly_mixed_v1';
const REVEAL_TABLE='compute_zephyr_fly_mixed_rendezvous_v1';
const GATE_TABLE='compute_zephyr_fly_mixed_controller_gate_v1';
const API='https://api.machines.dev/v1/apps';
const BRANCH='feature/p0-gh-fly-live-validator-coordination-20261210';
const PATH='/_zephyr/mixed/v1/';
const GH_REPO='https://github.com/the-code-learner/Zephyr-Chain.git';
const SOURCE=/^[a-f0-9]{40}$/,NONCE=/^[a-f0-9]{32}$/;
const VERSION=/^[a-f0-9]{8}-[a-f0-9-]{27,36}$/;
const ID=/^zephyr-v2-mixed-[a-f0-9]{16}$/;
const MACHINE=/^[a-f0-9]{10,36}$/;
const STATES_TERMINAL=new Set(['CLEANED','FAILED_CLEANED','CREATE_APP_CONFLICT','CREATE_APP_UNCERTAIN']);
const MAX_VM_MS=11*60*1000;
const MAX_LEASE_MS=14*60*1000;

function fixed(state){return {
  state,launchAuthorized:false,liveFlyMachineVerified:false,
  crossProviderSignedQCVerified:false,operatorIndependenceProven:false,
  mainnetGO:false,
};}
function response(data,status=200){
  return new Response(JSON.stringify(data),{status,headers:{
    'content-type':'application/json; charset=utf-8','cache-control':'no-store',
    'x-content-type-options':'nosniff',
  }});
}
async function onlyGet(token,path,fetcher,method='GET',payload){
  if(typeof token!=='string'||!token.startsWith('FlyV1 fm2_')||
     token.length<30||token.length>2048)return {status:null,json:null};
  const headers={Authorization:token,Accept:'application/json'};
  if(payload!==undefined)headers['Content-Type']='application/json';
  let r;
  try {
    r=await fetcher(API+path,{
      method,headers,redirect:'manual',signal:AbortSignal.timeout(16000),
      ...(payload===undefined?{}:{body:JSON.stringify(payload)}),
    });
  }catch{return {status:null,json:null};}
  if(r.redirected)return {status:null,json:null};
  let body=null;
  if(r.status>=200&&r.status<300){
    try{
      const data=await r.text();
      if(data.length<=65536 && data.length>0)body=JSON.parse(data);
    }catch{}
  }
  return {status:r.status,json:body};
}
function cleanName(job){
  // app name unique for this exact GH run, no external app supplied or adopted.
  return 'zephyr-v2-mixed-'+String(job.runID)+'-'+job.nonce.slice(0,8);
}
function jobID(job){
  return 'zephyr-v2-mixed-'+job.nonce.slice(0,16);
}
function prepareCommand(job,app){
  // Strict per-field character allowlists precede every shell interpolation.
  if(!SOURCE.test(job.sourceSHA)||!NONCE.test(job.nonce)||
     !/^[1-9][0-9]{0,17}$/.test(String(job.runID))||
     !/^[1-9][0-9]{0,6}$/.test(String(job.runAttempt))||
     !/^[a-z0-9-]{4,80}\.tunnl\.gg$/.test(job.relayHost)||
     !VERSION.test(job.workerVersion||'')||
     !/^[a-f0-9]{64}$/.test(job.callbackSecret||'')||
     !/^zephyr-v2-mixed-[0-9]+-[a-f0-9]{8}$/.test(app))
    return null;
  return 'set -eu; export PATH=/usr/local/go/bin:$PATH; export GOTOOLCHAIN=local; '+
    'apt-get update -qq >/dev/null 2>&1; '+
    'DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends '+
    'git python3 curl ca-certificates openssh-client >/dev/null 2>&1; '+
    'git clone --quiet --depth 1 --single-branch --branch '+BRANCH+' '+
    GH_REPO+' /tmp/zephyr; cd /tmp/zephyr; '+
    'test "$(git rev-parse HEAD)" = "'+job.sourceSHA+'"; '+
    'python3 scripts/v2-mixed-fly-guest.py run '+
    '--source-sha '+job.sourceSHA+
    ' --run-id '+job.runID+' --run-attempt '+job.runAttempt+
    ' --nonce '+job.nonce+' --relay-host '+job.relayHost+
    ' --fly-app '+app+' --worker-version '+job.workerVersion+
    ' --callback-secret '+job.callbackSecret;
}
function machinePayload(job,app){
  const cmd=prepareCommand(job,app);
  if(!cmd)return null;
  return {name:'zephyr-only-v2-mixed-one-signer',region:'iad',
    skip_launch:false,skip_service_registration:true,
    config:{
      image:'registry-1.docker.io/library/golang:1.26.6-bookworm',
      init:{exec:['/usr/bin/timeout','660','/bin/sh','-c',cmd]},
      guest:{cpu_kind:'shared',cpus:4,memory_mb:4096},
      restart:{policy:'no'},auto_destroy:true,
      services:[],
    },
  };
}

async function database(env,sql,...args){
  if(!env?.JOBS_DB?.prepare)throw Error('ZEPHYR_D1_UNAVAILABLE');
  return env.JOBS_DB.prepare(sql).bind(...args);
}
async function readRow(env,id){
  const statement=await database(env,
    'SELECT * FROM '+JOB_TABLE+' WHERE id=?',id);
  return statement.first();
}
async function findTransport(env,id){
  const stmt=await database(env,'SELECT * FROM '+REVEAL_TABLE+' WHERE id=?',id);
  return stmt.first();
}
async function gate(env){
  const r=await (await database(env,
    'SELECT * FROM '+GATE_TABLE+' WHERE id=1')).first();
  return r?.id===1&&r?.enabled===1&&VERSION.test(r?.approved_version||'')
    ?r.approved_version:null;
}
async function claim(env,job,id,app,version,now){
  const db=env.JOBS_DB;
  const lease=now+MAX_LEASE_MS;
  const main=await database(env,
    'INSERT INTO '+JOB_TABLE+
    ' (id,state,source_sha,run_id,run_attempt,nonce,app_name,'+
    'region,worker_version,trial_count,created_ms,expires_ms)'+
    " VALUES (?,'QUEUED',?,?,?,?,?,'iad',?,0,?,?)",
    id,job.sourceSHA,job.runID,job.runAttempt,job.nonce,
    app,version,now,lease);
  const remote=await database(env,
    'INSERT INTO '+REVEAL_TABLE+
    ' (id,relay_host,source_sha,nonce,run_id,run_attempt,requested_ms,'+
    "expires_ms,state) VALUES (?,?,?,?,?,?,?,?,'PREPARED')",
    id,job.relayHost,job.sourceSHA,job.nonce,job.runID,
    job.runAttempt,now,lease);
  if(typeof db.batch!=='function')throw Error('D1_BATCH_UNAVAILABLE');
  return db.batch([main,remote]);
}
async function patch(env,id,fields){
  const allowed=new Set(['state','trial_count','create_app_http',
    'create_machine_http','machine_id','machine_state',
    'started_ms','last_checked_ms','finished_ms','destroy_app_http',
    'cleanup_check_http','error_class']);
  const names=Object.keys(fields);
  if(!names.length||names.some(k=>!allowed.has(k)))throw Error('ZE_FLY_BAD_ROW_UPDATE');
  const args=names.map(k=>fields[k]);
  const stmt=await database(env,'UPDATE '+JOB_TABLE+
    ' SET '+names.map(k=>k+'=?').join(',')+' WHERE id=?',
    ...args,id);
  const r=await stmt.run();
  if(r?.meta?.changes!==1)throw Error('D1_STALE_ROW');
}
async function closeTransport(env,id,now){
  try{
    await (await database(env,
      "UPDATE "+REVEAL_TABLE+
      " SET state='CLEANED',completed_ms=? WHERE id=?",
      now,id)).run();
  }catch{}
}
async function cleanup(env,row,{now=Date.now(),fetcher=fetch}={}){
  if(!row||!ID.test(row.id)||row.create_app_http!==201||
     !/^zephyr-v2-mixed-[0-9]+-[a-f0-9]{8}$/.test(row.app_name||''))
    return fixed('NO_PROVEN_ZEPHYR_FLY_APP_OWNERSHIP');
  if(row.state==='CLEANED'){
    // Reverify the provider's 404 rather than trusting a historical D1 row.
    const stillAbsent=await onlyGet(env.FLY_READONLY_TOKEN,
      '/'+row.app_name,fetcher);
    return stillAbsent.status===404
      ?{...fixed('CLEANED'),flyAppAbsent404Verified:true}
      :fixed('CLEANUP_HISTORY_NO_LONGER_PROVES_ABSENCE');
  }
  await patch(env,row.id,{state:'CLEANUP_PENDING',last_checked_ms:now});
  const token=env.FLY_READONLY_TOKEN,app='/'+row.app_name;
  const del=await onlyGet(token,app+'?force=true',fetcher,'DELETE');
  const after=await onlyGet(token,app,fetcher);
  if(after.status===404){
    await patch(env,row.id,{
      state:'CLEANED',destroy_app_http:del.status,cleanup_check_http:404,
      finished_ms:now,last_checked_ms:now,error_class:null,
    });
    await closeTransport(env,row.id,now);
    return {...fixed('CLEANED'),flyAppAbsent404Verified:true};
  }
  await patch(env,row.id,{
    state:'CLEANUP_PENDING',destroy_app_http:del.status,
    cleanup_check_http:after.status,error_class:'FLY_APP_DELETE_RETRY',
    last_checked_ms:now,
  });
  return fixed('CLEANUP_PENDING');
}
async function issueMachine(env,row,rv,{now=Date.now(),fetcher=fetch,callbackSecret}={}){
  if(!row||!rv||row.id!==rv.id||row.source_sha!==rv.source_sha||
     row.nonce!==rv.nonce||row.run_id!==rv.run_id||
     row.run_attempt!==rv.run_attempt||row.state!=='QUEUED'||
     row.trial_count!==0||row.expires_ms<now+7*60*1000||
     row.expires_ms>now+MAX_LEASE_MS+2000||
     rv.expires_ms!==row.expires_ms||rv.state!=='PREPARED')
    return fixed('FLY_ADMISSION_CONTRACT_DENIED');
  const other=await (await database(env,
    "SELECT COUNT(*) AS n FROM compute_zephyr_fly_finality_v1 "+
    "WHERE state IN ('CREATING_APP','APP_CREATED','RUNNING','CLEANUP_PENDING')")).first();
  if(Number(other?.n)>0)return fixed('WAIT_PRIOR_ZEPHYR_FLY_FINALITY_CLEANUP');
  const job={sourceSHA:row.source_sha,runID:row.run_id,
    runAttempt:row.run_attempt,nonce:row.nonce,
    workerVersion:row.worker_version,relayHost:rv.relay_host,
    callbackSecret};
  const vm=machinePayload(job,row.app_name);
  if(!vm)return fixed('INVALID_FLY_GUEST_LAUNCH_ARGUMENTS');
  const claimStmt=await database(env,
    "UPDATE "+JOB_TABLE+
    " SET state='CREATING_APP',trial_count=1,started_ms=?,last_checked_ms=? "+
    " WHERE id=? AND state='QUEUED' AND trial_count=0",
    now,now,row.id);
  const claimResult=await claimStmt.run();
  if(claimResult?.meta?.changes!==1)return fixed('FLY_ALREADY_CLAIMED');
  const token=env.FLY_READONLY_TOKEN;
  const create=await onlyGet(token,'',fetcher,'POST',{
    name:row.app_name,org_slug:'personal'});
  if(create.status!==201){
    // Name conflict or uncertain result NEVER authorizes deleting a Fly app.
    await patch(env,row.id,{state: (create.status===409||create.status===422)
      ?'CREATE_APP_CONFLICT':'CREATE_APP_UNCERTAIN',
      create_app_http:create.status,error_class:'FLY_APP_CREATE_NOT_PROVEN'});
    return fixed('FLY_APP_NOT_PROVEN_NO_DELETE');
  }
  await patch(env,row.id,{state:'APP_CREATED',create_app_http:201});
  const created=await onlyGet(token,'/'+row.app_name+'/machines',fetcher,'POST',vm);
  const machineID=typeof created.json?.id==='string'&&
    MACHINE.test(created.json.id)?created.json.id:null;
  if(!([200,201].includes(created.status)&&machineID)){
    await patch(env,row.id,{state:'CLEANUP_PENDING',
      create_machine_http:created.status,error_class:'FLY_MACHINE_CREATE_NOT_PROVEN'});
    const reloaded=await readRow(env,row.id);
    return cleanup(env,reloaded,{now,fetcher});
  }
  await patch(env,row.id,{state:'RUNNING',
    create_machine_http:created.status,machine_id:machineID,
    machine_state:'pending',last_checked_ms:now});
  await (await database(env,
    "UPDATE "+REVEAL_TABLE+" SET state='RUNNING' WHERE id=?",
    row.id)).run();
  return {...fixed('FLY_MACHINE_CREATE_ACCEPTED'),
    launchAuthorized:true,jobID:row.id,machineRecordCreated:true};
}
export async function inspectMixedFlyLease(env,ctx,job,
 {now=Date.now(),fetcher=fetch}={}){
  const id=jobID(job);
  const row=await readRow(env,id),rv=await findTransport(env,id);
  if(!row||!rv||row.source_sha!==ctx.sourceSHA||
     String(row.run_id)!==ctx.runID||
     String(row.run_attempt)!==ctx.runAttempt||
     row.nonce!==job.nonce||rv.relay_host!==job.relayHost)
    return fixed('GITHUB_FLY_RUN_SOURCE_LEASE_MISMATCH');
  const receipt=await inspectZephyrFlyMixedMachine(env,id,{now,fetcher});
  if(receipt.kind==='zephyr-cloudflare-fly-machine-control-plane-receipt-v1')
    return {...fixed('FLY_MACHINE_REAL_API_VERIFIED'),jobID:id,
      liveFlyMachineVerified:true,receipt};
  return {...fixed(receipt.state||'FLY_NOT_YET_LIVE'),jobID:id};
}
async function operate(env,ctx,job,action,options){
  const id=jobID(job),app=cleanName(job),now=options.now??Date.now();
  if(!ID.test(id)||!/^zephyr-v2-mixed-[0-9]+-[a-f0-9]{8}$/.test(app))
    return fixed('GH_FLY_ID_CONTRACT_DENIED');
  const authorized=await gate(env);
  // A disabled launch kill-switch MUST NOT disable cleanup of an already
  // owned Zephyr-only Fly app.
  if(action==='start' && !authorized)return fixed('GH_FLY_WORKER_VERSION_GATE_OFF');
  if(action==='start'){
    let existing=await readRow(env,id);
    if(!existing){
      try{await claim(env,job,id,app,authorized,now);}
      catch{return fixed('GH_FLY_D1_CREATE_REFUSED');}
      existing=await readRow(env,id);
    }
    const rv=await findTransport(env,id);
    if(!existing||!rv||existing.app_name!==app||
       existing.worker_version!==authorized||
       existing.source_sha!==ctx.sourceSHA||
       String(existing.run_id)!==ctx.runID||
       String(existing.run_attempt)!==ctx.runAttempt||
       existing.nonce!==job.nonce||
       rv.relay_host!==job.relayHost||
       rv.source_sha!==existing.source_sha||
       rv.nonce!==existing.nonce)
      return fixed('GH_FLY_EXISTING_LEASE_REPLAY_DENIED');
    if(existing.state==='QUEUED')
      return issueMachine(env,existing,rv,{...options,
        callbackSecret:job.callbackSecret});
    return {...fixed('GH_FLY_ALREADY_CLAIMED'),jobID:id};
  }
  const row=await readRow(env,id),rv=await findTransport(env,id);
  if(!row||!rv||row.source_sha!==ctx.sourceSHA||
     String(row.run_id)!==ctx.runID||
     String(row.run_attempt)!==ctx.runAttempt||
     row.nonce!==job.nonce||row.app_name!==app||
     rv.relay_host!==job.relayHost||rv.nonce!==job.nonce||
     (action==='status' && row.worker_version!==authorized))
    return fixed('GH_FLY_STATUS_OR_CLEANUP_REPLAY_DENIED');
  if(action==='status')return inspectMixedFlyLease(env,ctx,job,options);
  if(action==='cleanup')return cleanup(env,row,options);
  return fixed('UNKNOWN_OPERATION');
}

/** Add this branch only to shared worker.mjs default fetch; all old routes 404. */
export async function handleZephyrMixedFlyHTTP(request,env,options={}){
  const url=new URL(request.url),prefix=PATH;
  if(!url.pathname.startsWith(prefix))return null;
  if(request.method!=='POST'||!['start','status','cleanup'].includes(
      url.pathname.slice(prefix.length)))
    return response(fixed('GITHUB_OIDC_METHOD_OR_PATH_DENIED'),404);
  const auth=request.headers.get('authorization')||'';
  if(!auth.startsWith('Bearer ')||auth.length>15000)
    return response(fixed('GITHUB_OIDC_MISSING'),401);
  const verified=await verifyZephyrFlyOIDC(auth.slice(7),
    {fetcher:options.oidcFetcher||fetch,now:options.now??Date.now(),
     subtle:options.subtle||crypto.subtle});
  if(!verified.ok)return response(fixed('GITHUB_OIDC_CRYPTO_REFUSED'),401);
  let body;
  try{
    const raw=await request.text();
    if(raw.length>2048)return response(fixed('GH_FLY_REQUEST_OVERSIZE'),400);
    body=JSON.parse(raw);
  }catch{return response(fixed('GH_FLY_MALFORMED_BODY'),400);}
  const job=validateZephyrFlyLaunchBody(body,verified.context);
  if(!job)return response(fixed('GH_FLY_SOURCE_RUN_NONCE_DENIED'),403);
  try{
    const result=await operate(env,verified.context,job,
      url.pathname.slice(prefix.length),options);
    return response(result,result.launchAuthorized||result.liveFlyMachineVerified||
      result.state==='CLEANED'||result.state==='GH_FLY_ALREADY_CLAIMED'?200:409);
  }catch{return response(fixed('GH_FLY_CONTROLLLER_FAILED_CLOSED'),503);}
}

export async function cleanupStaleZephyrMixedFlyApps(env,options={}){
  // Called from existing hourly Worker DO alarm, additive only.
  const now=options.now??Date.now();
  if(!env?.JOBS_DB?.prepare||!env.FLY_READONLY_TOKEN)
    return fixed('NO_ZEPHYR_FLY_CONTROLLER_BINDINGS');
  try{
    const rows=await(await database(env,
      "SELECT * FROM "+JOB_TABLE+
      " WHERE state IN ('APP_CREATED','RUNNING','CLEANUP_PENDING') "+
      " AND (expires_ms<=? OR started_ms<=?) LIMIT 3",
      now,now-MAX_VM_MS)).all();
    const results=[];
    for(const row of rows?.results||[]){
      if(row.state==='APP_CREATED'&&now-row.started_ms<90000)continue;
      results.push({jobID:row.id,...await cleanup(env,row,options)});
    }
    return {state:'ZEPHYR_ONLY_CLEANUP_REVIEWED',
      jobsInspected:results.length,cleanup:results};
  }catch{
    return fixed('GH_FLY_CLEANUP_READ_FAILED');
  }
}
