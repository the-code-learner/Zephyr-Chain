// MIRROR ONLY of authenticated Cloudflare Worker postmaster-v10-kaggle-autolaunch v149.
// This file is NOT deployed from GitHub Actions; credentials stay in Cloudflare.

/**
 * Source/exact GitHub Actions run-pinned real V2 two-height cross-provider lab.
 * Fly resource control is ONLY through Cloudflare's already-authorized secret.
 * No CORTEX apps, no GitHub Fly credential, no persistent validator keys.
 */
const F_ID='zephyr-fly-real-v2-finality-dec09a';
const F_APP='zephyr-v2-lab-finality-dec09a';
const F_BRANCH='feature/zephyr-fly-real-finality-20261209';
const F_BASE='https://api.machines.dev/v1/apps';
const F_TABLE='compute_zephyr_fly_finality_v1';
const F_HARD_MS=9*60*1000;
const F_TERMINAL=new Set(['PREPARED','CLEANED','FAILED_CLEANED','CREATE_APP_CONFLICT','CREATE_APP_UNCERTAIN']);
const F_SHA=/^[a-f0-9]{40}$/;
const F_NONCE=/^[a-f0-9]{32}$/;
const F_HOST=/^[a-z0-9-]{4,80}\.trycloudflare\.com$/;
const F_PEER=/^[A-Za-z0-9]{36,64}$/;
async function flyFinalityRequest(token,method,url,payload){
 const headers={Authorization:token,Accept:'application/json'};
 if(payload!==undefined)headers['Content-Type']='application/json';
 let r;
 try{r=await fetch(url,{method,headers,redirect:'manual',signal:AbortSignal.timeout(18000),
  ...(payload===undefined?{}:{body:JSON.stringify(payload)})})}
 catch(e){return {status:null,json:null,error:e?.name==='TimeoutError'?'TimeoutError':'NetworkError'}}
 let obj=null;
 if(r.ok&&(method==='GET'||(method==='POST'&&url.endsWith('/machines')))){
   try{const t=await Promise.race([r.text(),new Promise(resolve=>setTimeout(()=>resolve(''),2500))]);
    if(t&&t.length<131072)obj=JSON.parse(t)}catch{}
 }
 return {status:r.status,json:obj,error:null};
}
async function recordFinality(db,row,fields){
 const allowed=new Set(['state','create_app_http','create_machine_http','machine_id','machine_state',
  'exit_code','destroy_app_http','cleanup_check_http','api_error','last_checked_ms','finished_ms']);
 const cols=Object.keys(fields);
 if(!cols.length||cols.some(k=>!allowed.has(k)))throw Error('finality-d1-field-denied');
 await db.prepare('UPDATE '+F_TABLE+' SET '+cols.map(k=>k+'=?').join(',')+
  ' WHERE id=? AND source_sha=? AND app_name=?').bind(...cols.map(k=>fields[k]),F_ID,row.source_sha,F_APP).run();
}
async function cleanupFinality(db,token,row){
 const latest=await db.prepare('SELECT create_app_http FROM '+F_TABLE+' WHERE id=?').bind(F_ID).first();
 if(latest?.create_app_http!==201)return {state:'NO_PROVEN_FLY_APP_OWNERSHIP'};
 await recordFinality(db,row,{state:'CLEANUP_PENDING',last_checked_ms:Date.now()});
 const del=await flyFinalityRequest(token,'DELETE',F_BASE+'/'+F_APP+'?force=true');
 const chk=await flyFinalityRequest(token,'GET',F_BASE+'/'+F_APP);
 const clean=chk.status===404;
 await recordFinality(db,row,{state:clean?'CLEANED':'CLEANUP_PENDING',destroy_app_http:del.status,
  cleanup_check_http:chk.status,api_error:clean?null:(del.error||chk.error||'CLEANUP_UNVERIFIED'),
  finished_ms:clean?Date.now():null,last_checked_ms:Date.now()});
 return {state:clean?'CLEANED':'CLEANUP_RETRY_PENDING',verified_absent:clean};
}
function machineExitFinality(machine){
 for(const e of (Array.isArray(machine?.events)?[...machine.events].reverse():[])){
   const code=e?.request?.exit_event?.exit_code;
   if(Number.isInteger(code)&&code>=0&&code<=255)return code;
 }
 return null;
}
function validateFinality(row,now){
 return row&&row.id===F_ID&&row.app_name===F_APP&&row.repo_branch===F_BRANCH&&
  row.region==='iad'&&row.memory_mb===4096&&row.max_run_seconds===420&&
  F_SHA.test(row.source_sha)&&F_NONCE.test(row.nonce)&&F_HOST.test(row.hostname)&&
  F_PEER.test(row.server_peer_id)&&Number.isSafeInteger(row.run_id)&&row.run_id>0&&
  Number.isSafeInteger(row.expires_ms)&&row.expires_ms>0&&row.trial_count<=1&&
  row.expires_ms<=now+720000;
}
export async function runZephyrFlyFinality(env){
 const db=env?.JOBS_DB;
 if(!db?.prepare)return {state:'NO_D1'};
 const row=await db.prepare('SELECT * FROM '+F_TABLE+' WHERE id=?').bind(F_ID).first();
 if(!row)return {state:'NO_FINALITY_JOB'};
 if(F_TERMINAL.has(row.state))return {state:row.state};
 const now=Date.now();
 if(!validateFinality(row,now))return {state:'SOURCE_OR_RENDEZVOUS_CONTRACT_DENIED'};
 const token=env.FLY_READONLY_TOKEN;
 if(typeof token!=='string'||!token.startsWith('FlyV1 fm2_')||token.length<30||token.length>2048)
  return {state:'FLY_SECRET_UNAVAILABLE'};
 if(row.state==='CLEANUP_PENDING')return cleanupFinality(db,token,row);
 if(row.state==='APP_CREATED'){
  // Two Worker DO objects may each poll; never destroy while a concurrent POST is in flight.
  const age=now-Number(row.started_ms||now);
  if(age<90000)return {state:'MACHINE_POST_IN_FLIGHT'};
  return cleanupFinality(db,token,row);
 }
 if(row.state==='QUEUED'){
  // Single-Zephyr-VM admission, unrelated CORTEX jobs are not inspected or changed.
  const other=await db.prepare("SELECT COUNT(*) AS n FROM compute_zephyr_fly_lab_v1 "+
   "WHERE state IN ('CREATING_APP','APP_CREATED','RUNNING','CLEANUP_PENDING')").first();
  if(Number(other?.n)>0)return {state:'WAIT_ZEPHYR_SOURCE_APP_CLEANUP'};
  if(row.expires_ms-now<340000)return {state:'RENDEZVOUS_TOO_CLOSE_TO_EXPIRY_NO_LAUNCH'};
  const claim=await db.prepare("UPDATE "+F_TABLE+" SET state='CREATING_APP',trial_count=1,started_ms=?,last_checked_ms=? "+
   "WHERE id=? AND state='QUEUED' AND trial_count=0 AND source_sha=? AND app_name=?")
   .bind(now,now,F_ID,row.source_sha,F_APP).run();
  if(claim.meta?.changes!==1)return {state:'CLAIMED_BY_OTHER_SCHEDULER'};
  const created=await flyFinalityRequest(token,'POST',F_BASE,{name:F_APP,org_slug:'personal'});
  if(created.status!==201){
   await recordFinality(db,row,{create_app_http:created.status,api_error:created.error||
    (created.status===409||created.status===422?'APP_NAME_COLLISION':'CREATE_APP_UNCERTAIN'),
    state:(created.status===409||created.status===422)?'CREATE_APP_CONFLICT':'CREATE_APP_UNCERTAIN'});
   return {state:'APP_NOT_OWNED_NO_DELETE',http:created.status};
  }
  await recordFinality(db,row,{create_app_http:201,state:'APP_CREATED',last_checked_ms:Date.now()});
  try {
   // All shell interpolations are regex-fenced: no arbitrary repo, command or hostname.
   const shell='set -eu; export PATH=/usr/local/go/bin:$PATH; export GOTOOLCHAIN=local; git clone --quiet --depth 1 --single-branch --branch '+
    F_BRANCH+' https://github.com/the-code-learner/Zephyr-Chain.git /tmp/zephyr && cd /tmp/zephyr && '+
    'test "$(git rev-parse HEAD)" = "'+row.source_sha+'" && '+
    'go run ./cmd/v2-cross-provider-fly-finality -acknowledge-lab-only -role client -run-sha '+
    row.source_sha+' -run-id '+row.run_id+' -nonce '+row.nonce+' -expected-peer-id '+
    row.server_peer_id+' -dial /dns4/'+row.hostname+'/tcp/443/wss/p2p/'+row.server_peer_id;
   const vm={name:'zephyr-real-v2-fly-only-consensus',region:'iad',
    skip_launch:false,skip_service_registration:true,
    config:{image:'registry-1.docker.io/library/golang:1.26.6-bookworm',
      init:{exec:['/usr/bin/timeout','360','/bin/sh','-c',shell]},
      guest:{cpu_kind:'shared',cpus:4,memory_mb:4096},
      restart:{policy:'no'},auto_destroy:false,services:[]}};
   const made=await flyFinalityRequest(token,'POST',F_BASE+'/'+F_APP+'/machines',vm);
   const id=typeof made.json?.id==='string'&&/^[a-f0-9]{10,36}$/.test(made.json.id)?made.json.id:null;
   await recordFinality(db,row,{create_machine_http:made.status,machine_id:id,
    state:[200,201].includes(made.status)&&id?'RUNNING':'CLEANUP_PENDING',
    api_error:[200,201].includes(made.status)?(id?null:'MACHINE_ID_UNKNOWN'):(made.error||'MACHINE_CREATE_REFUSED'),
    last_checked_ms:Date.now()});
   if(!id||![200,201].includes(made.status))return cleanupFinality(db,token,row);
   return {state:'RUNNING',machine_http:made.status,machine_id_recorded:true};
  }catch(e){await recordFinality(db,row,{state:'CLEANUP_PENDING',api_error:'RUNTIME_ERROR'});
    return cleanupFinality(db,token,row);}
 }
 if(row.state==='RUNNING'){
  const age=now-Number(row.started_ms||now);
  const x=row.machine_id?await flyFinalityRequest(token,'GET',F_BASE+'/'+F_APP+'/machines/'+row.machine_id):{status:null};
  const state=typeof x.json?.state==='string'?x.json.state.slice(0,40):null;
  const exit=machineExitFinality(x.json);
  await recordFinality(db,row,{machine_state:state,exit_code:exit,last_checked_ms:Date.now()});
  if(['stopped','failed','destroyed'].includes(state)||age>=F_HARD_MS)
   return cleanupFinality(db,token,row);
  return {state:'RUNNING',machine_state:state,exit_code:exit};
 }
 return {state:row.state};
}
