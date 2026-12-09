// MIRROR ONLY of Cloudflare Worker postmaster-v10-kaggle-autolaunch v145.
// This file is NOT automatically deployed by GitHub Actions. Cloudflare API
// owns secrets and the operational D1 queue. No CORTEX or shared binding change.
// The pinned source branch must not be changed during an active Fly job.

/**
 * Isolated Zephyr-only Fly Machines source gate. Not a validator/mainnet.
 * Uses ONLY the already-bound Fly secret on the Cloudflare Worker.
 * No public control endpoint, no CORTEX mutation and no auto-retry of create.
 */
const Z_ID='zephyr-fly-source-smoke-20261209b';
const Z_APP='zephyr-v2-lab-srccheck-dec09b';
const Z_SHA='904f3a07e4d61cba3f4bdd72bf4f46c74d961dad';
const Z_BRANCH='feature/251-fly-isolated-wss-lab-20261209';
const Z_BASE='https://api.machines.dev/v1/apps';
const Z_MAX_MS=10*60*1000;
const Z_OK_STATES=new Set(['PREPARED','QUEUED','CREATING_APP','APP_CREATED','RUNNING','CLEANUP_PENDING','CLEANED','FAILED_CLEANED','CREATE_APP_CONFLICT','CREATE_APP_UNCERTAIN']);
async function flyCall(token, method, url, data) {
 const headers={Authorization:token,Accept:'application/json'};
 if(data!==undefined)headers['Content-Type']='application/json';
 let res;
 try {
  res=await fetch(url,{method,headers,redirect:'manual',signal:AbortSignal.timeout(18000),
    ...(data===undefined?{}:{body:JSON.stringify(data)})});
 }catch(e){return {status:null,json:null,error:(e?.name==='TimeoutError'?'TimeoutError':'NetworkError')}}
 let obj=null;
 if(res.status>=200&&res.status<300&&(method==='GET'||(method==='POST'&&url.endsWith('/machines')))){
   try{const t=await Promise.race([res.text(),new Promise(r=>setTimeout(()=>r(''),2500))]);if(t.length&&t.length<131072)obj=JSON.parse(t)}catch{}
 }
 return {status:res.status,json:obj,error:null};
}
async function setZephyr(db, data){
 const cols=Object.keys(data);
 const allowed=new Set(['state','create_app_http','create_machine_http','machine_id','machine_state',
  'exit_code','destroy_app_http','cleanup_check_http','api_error','last_checked_ms','finished_ms']);
 if(!cols.length||cols.some(k=>!allowed.has(k)))throw Error('zephyr-fly-field-denied');
 await db.prepare('UPDATE compute_zephyr_fly_lab_v1 SET '+cols.map(k=>k+'=?').join(',')+
  ' WHERE id=? AND source_sha=? AND app_name=?').bind(...cols.map(k=>data[k]),Z_ID,Z_SHA,Z_APP).run();
}
async function cleanupZephyr(db,token){
 const row=await db.prepare('SELECT create_app_http FROM compute_zephyr_fly_lab_v1 WHERE id=?').bind(Z_ID).first();
 if(row?.create_app_http!==201)return {state:'NO_PROVEN_APP_OWNERSHIP'};
 await setZephyr(db,{state:'CLEANUP_PENDING',last_checked_ms:Date.now()});
 const url=Z_BASE+'/'+Z_APP;
 const del=await flyCall(token,'DELETE',url+'?force=true');
 const chk=await flyCall(token,'GET',url);
 const cleaned=chk.status===404;
 await setZephyr(db,{destroy_app_http:del.status,cleanup_check_http:chk.status,
   state:cleaned?'CLEANED':'CLEANUP_PENDING',
   api_error:cleaned?null:(del.error||chk.error||'CLEANUP_UNVERIFIED'),
   last_checked_ms:Date.now(),finished_ms:cleaned?Date.now():null});
 return {state:cleaned?'CLEANED':'CLEANUP_RETRY_PENDING',verified_absent:cleaned,delete_http:del.status};
}
function machineExit(machine){
 for(const e of (Array.isArray(machine?.events)?[...machine.events].reverse():[])){
   const code=e?.request?.exit_event?.exit_code;
   if(Number.isInteger(code)&&code>=0&&code<=255)return code;
 }
 return null;
}
export async function runZephyrFlyLab(env){
 const db=env?.JOBS_DB;
 if(!db?.prepare)return {state:'NO_ZEPHYR_DB'};
 const row=await db.prepare('SELECT * FROM compute_zephyr_fly_lab_v1 WHERE id=?').bind(Z_ID).first();
 if(!row)return {state:'NO_ZEPHYR_JOB'};
 if(row.app_name!==Z_APP||row.source_sha!==Z_SHA||row.repo_branch!==Z_BRANCH||
    row.region!=='iad'||row.memory_mb!==2048||row.max_run_seconds!==360||
    !Z_OK_STATES.has(row.state)||row.trial_count>1)return {state:'SOURCE_CONTRACT_DENIED'};
 const token=env.FLY_READONLY_TOKEN;
 if(typeof token!=='string'||!token.startsWith('FlyV1 fm2_')||token.length<30||token.length>2048)
   return {state:'FLY_SECRET_UNAVAILABLE'};
 if(row.state==='PREPARED'||row.state==='CLEANED'||row.state==='FAILED_CLEANED'||
   row.state==='CREATE_APP_CONFLICT'||row.state==='CREATE_APP_UNCERTAIN')return {state:row.state};
 if(row.state==='CLEANUP_PENDING')return cleanupZephyr(db,token);
 if(row.state==='APP_CREATED'){
  // Another Durable Object instance may observe the app while its owner is still posting the VM.
  // Never delete an in-flight VM or app during the normal bounded POST window.
  const age=Date.now()-Number(row.started_ms||Date.now());
  if(age<90000)return {state:'APP_MACHINE_POST_IN_FLIGHT',age_seconds:Math.floor(age/1000)};
  return cleanupZephyr(db,token);
 }
 if(row.state==='QUEUED'){
  const claim=await db.prepare("UPDATE compute_zephyr_fly_lab_v1 SET state='CREATING_APP',trial_count=1,started_ms=?,last_checked_ms=? WHERE id=? AND source_sha=? AND app_name=? AND state='QUEUED' AND trial_count=0").bind(Date.now(),Date.now(),Z_ID,Z_SHA,Z_APP).run();
  if(claim.meta?.changes!==1)return {state:'CLAIMED_ELSEWHERE'};
  const create=await flyCall(token,'POST',Z_BASE,{name:Z_APP,org_slug:'personal'});
  if(create.status!==201){
   await setZephyr(db,{create_app_http:create.status,api_error:create.error||
    (create.status===409||create.status===422?'APP_NAME_COLLISION':'CREATE_APP_UNCERTAIN'),
    state:(create.status===409||create.status===422)?'CREATE_APP_CONFLICT':'CREATE_APP_UNCERTAIN'});
   return {state:'CREATE_DENIED_NO_UNRELATED_DELETE',http:create.status};
  }
  await setZephyr(db,{create_app_http:201,state:'APP_CREATED',last_checked_ms:Date.now()});
  try {
   // No signing keys, services, IP allocation, persistent volumes or GPU.
   // Source must match the immutable, reviewed experimental GitHub commit.
   const shell='set -eu; export GOTOOLCHAIN=local; git clone --quiet --depth 1 --single-branch --branch '+Z_BRANCH+
    ' https://github.com/the-code-learner/Zephyr-Chain.git /tmp/zephyr && cd /tmp/zephyr && test "$(git rev-parse HEAD)" = "'+
    Z_SHA+'" && go test ./cmd/v2-ws-probe -count=1 -timeout=90s && echo ZEPHYR_FLY_SOURCE_GO_TEST_EXIT_0_SHA_'+Z_SHA;
   const vm={name:'zephyr-go-source-pinned-probe',region:'iad',skip_launch:false,
    skip_service_registration:true,
    config:{image:'registry-1.docker.io/library/golang:1.26.6-bookworm',
      init:{exec:['/usr/bin/timeout','300','/bin/sh','-lc',shell]},
      guest:{cpu_kind:'shared',cpus:1,memory_mb:2048},
      restart:{policy:'no'},auto_destroy:false,services:[]}};
   const made=await flyCall(token,'POST',Z_BASE+'/'+Z_APP+'/machines',vm);
   const id=typeof made.json?.id==='string'&&/^[a-f0-9]{10,36}$/.test(made.json.id)?made.json.id:null;
   await setZephyr(db,{create_machine_http:made.status,machine_id:id,
      state:(made.status===200||made.status===201)&&id?'RUNNING':'CLEANUP_PENDING',
      api_error:made.status===200||made.status===201?(id?null:'MACHINE_ID_UNCONFIRMED'):(made.error||'MACHINE_CREATE_REFUSED'),
      last_checked_ms:Date.now()});
   if(!id||![200,201].includes(made.status))return cleanupZephyr(db,token);
   return {state:'RUNNING',machine_created_http:made.status,id_recorded:true};
  }catch(e){
   await setZephyr(db,{api_error:e?.name==='TimeoutError'?'TimeoutError':'RuntimeError',state:'CLEANUP_PENDING'});
   return cleanupZephyr(db,token);
  }
 }
 if(row.state==='CREATING_APP'){
  // Unknown create outcome must never recreate or blindly delete an app.
  return {state:'CREATE_APP_OUTCOME_UNCERTAIN_NO_RETRY'};
 }
 if(row.state==='RUNNING'){
  const elapsed=Date.now()-Number(row.started_ms||Date.now());
  const machine=row.machine_id?await flyCall(token,'GET',Z_BASE+'/'+Z_APP+'/machines/'+row.machine_id):{status:null};
  const state=typeof machine.json?.state==='string'?machine.json.state.slice(0,40):null;
  const exit=machineExit(machine.json);
  await setZephyr(db,{machine_state:state,exit_code:exit,last_checked_ms:Date.now()});
  if(state==='stopped'||state==='failed'||state==='destroyed'||elapsed>=Z_MAX_MS)
    return cleanupZephyr(db,token);
  return {state:'RUNNING',machine_state:state,exit_code:exit,elapsed_seconds:Math.floor(elapsed/1000)};
 }
 return {state:'NO_ACTION'};
}
