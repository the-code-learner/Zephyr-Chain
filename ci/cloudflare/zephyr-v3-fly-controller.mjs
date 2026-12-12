// Isolated, opt-in Zephyr V3 Fly Machines **source-only** smoke controller.
// The only Fly credential must be FLY_V3_TOKEN on THIS Worker, never CORTEX.
// Not a live validator, consensus bridge, independent trust root or mainnet.
const AUD='zephyr-v3-fly-source-smoke-v1';
const REPO='the-code-learner/Zephyr-Chain';
const WORKFLOW=REPO+'/.github/workflows/v3-fly-machine-source.yml@refs/heads/main';
const API='https://api.machines.dev/v1/apps';
const PREFIX='/_zephyr/v3/fly/v1/';
const JWKS='https://token.actions.githubusercontent.com/.well-known/jwks';
const SHA=/^[a-f0-9]{40}$/, NONCE=/^[a-f0-9]{32}$/, NUM=/^[1-9][0-9]{0,17}$/;
const MID=/^[a-f0-9]{10,36}$/;
const ACTIVE=['CREATING_APP','CREATE_APP_UNCERTAIN','APP_CREATED','RUNNING','CLEANUP_PENDING'];
const LIMIT_MS=12*60*1000;
const headers={'content-type':'application/json; charset=utf-8','cache-control':'no-store','x-content-type-options':'nosniff'};
function reply(status,state,extra={}){
  return new Response(JSON.stringify({state,protocol:'zephyr/v3/fly/source-only',source_only:true,
    fly_signer_authenticated:false,independent_operators_verified:false,
    direct_peer_hybrid_tls_verified:false,executed_bft_finality_verified:false,
    mainnet_authorized:false,...extra}),{status,headers});
}
async function limitedBodyText(stream,maxBytes){
  if(!stream)throw Error('BODY_MISSING');
  const chunks=[];let total=0;
  const reader=stream.getReader();
  try{
    while(true){
      const next=await reader.read();
      if(next.done)break;
      total+=next.value.byteLength;
      if(total>maxBytes)throw Error('BODY_LIMIT_EXCEEDED');
      chunks.push(next.value);
    }
  }catch(e){try{await reader.cancel();}catch{}throw e;}
  const bytes=new Uint8Array(total);let offset=0;
  for(const chunk of chunks){bytes.set(chunk,offset);offset+=chunk.length;}
  return new TextDecoder('utf-8',{fatal:true}).decode(bytes);
}
function b64(part) {
  if(typeof part!=='string'||part.length>14000||!/^[A-Za-z0-9_-]+$/.test(part)) throw Error('untrusted JWT');
  const raw=atob(part.replace(/-/g,'+').replace(/_/g,'/'));
  if(raw.length>8192)throw Error('oversize JWT');
  return Uint8Array.from(raw,c=>c.charCodeAt(0));
}
function claimsAllowed(c,now){
  if(!c||typeof c!=='object')return false;
  return c.iss==='https://token.actions.githubusercontent.com' && c.aud===AUD &&
    c.repository===REPO && String(c.repository_id)==='1014484821' &&
    String(c.repository_owner_id)==='142033899' && c.repository_visibility==='public' &&
    c.runner_environment==='github-hosted' &&
    c.workflow_ref===WORKFLOW && c.ref==='refs/heads/main' &&
    c.event_name==='workflow_dispatch' && SHA.test(c.sha||'') &&
    NUM.test(String(c.run_id)) && NUM.test(String(c.run_attempt)) &&
    (c.sub==='repo:'+REPO+':ref:refs/heads/main' ||
      (typeof c.sub==='string'&&c.sub.startsWith('repo:the-code-learner@142033899/Zephyr-Chain@1014484821:ref:refs/heads/main'))) &&
    [c.iat,c.nbf,c.exp].every(Number.isSafeInteger) &&
    now-c.iat>=-30&&now-c.iat<=300&&c.nbf<=now+30&&c.exp>now&&
    c.exp<=now+900&&c.exp>c.iat;
}
async function authenticate(header,fetcher,now){
  try{
    if(!/^Bearer [A-Za-z0-9._-]{300,14000}$/.test(header||''))return null;
    const token=header.slice(7),parts=token.split('.');
    if(parts.length!==3)return null;
    const head=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(b64(parts[0])));
    const claims=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(b64(parts[1])));
    if(head.alg!=='RS256'||typeof head.kid!=='string'||head.kid.length>120||
      !/^[A-Za-z0-9._-]+$/.test(head.kid)||!claimsAllowed(claims,now))return null;
    const r=await fetcher(JWKS,{method:'GET',redirect:'manual',
      signal:AbortSignal.timeout(6000),headers:{Accept:'application/json'}});
    if(r.status!==200||r.redirected)return null;
    const raw=await limitedBodyText(r.body,65536);
    if(raw.length<2)return null;
    const keys=JSON.parse(raw).keys;
    if(!Array.isArray(keys)||keys.length>30)return null;
    const matches=keys.filter(k=>k.kid===head.kid&&k.kty==='RSA'&&
      (!k.alg||k.alg==='RS256')&&k.use==='sig'&&typeof k.n==='string'&&typeof k.e==='string');
    if(matches.length!==1)return null;
    const key=await crypto.subtle.importKey('jwk',matches[0],
      {name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['verify']);
    if(!await crypto.subtle.verify('RSASSA-PKCS1-v1_5',key,b64(parts[2]),
      new TextEncoder().encode(parts[0]+'.'+parts[1])))return null;
    return {sha:claims.sha,run:String(claims.run_id),attempt:String(claims.run_attempt)};
  }catch{return null;}
}
function appName(c,nonce){
  return 'zephyr-v3-fly-'+c.run.slice(-10)+'-'+nonce.slice(0,8);
}
function inputAllowed(o,c){
  return !!o&&typeof o==='object'&&!Array.isArray(o)&&
    Object.keys(o).sort().join(',')==='nonce,runAttempt,runID,sourceSHA'&&
    o.sourceSHA===c.sha&&o.runID===c.run&&o.runAttempt===c.attempt&&
    NONCE.test(o.nonce||'');
}
function machinePayload(sha){
  if(!SHA.test(sha))throw Error('untrusted source sha');
  // No arbitrary arguments, no supplied code, credentials, public ports, key files or volume.
  // The GIT SHA must still be HEAD after a shallow main checkout. If main moves, refuse.
  const sh='set -eu; export PATH=/usr/local/go/bin:$PATH; export GOTOOLCHAIN=local; '+
    'command -v git; command -v go; '+
    'git clone --quiet --depth 1 --single-branch --branch main '+
    'https://github.com/the-code-learner/Zephyr-Chain.git /tmp/zephyr; '+
    'cd /tmp/zephyr; test "$(git rev-parse HEAD)" = "'+sha+'"; '+
    'cd v3/pq-go127; '+
    'go run ./cmd/zephyr-v3-sourceguard -root .; '+
    "go test -count=1 -run '^TestV3(RoundTripAndExactWireSize|RealMLDSATwoPhaseQuorumsAndCanonicalWire|HybridTLSRealHandshakeAndExporterSymmetry|HybridTLSClassicalOnlyServerNoFallback|HybridTLSRefusesUnpinnedTrustAndUnsafeNegotiatedGroups)
    'echo ZEPHYR_V3_FLY_SOURCE_ONLY_TESTS_EXIT_0_'+sha;
  return {name:'zephyr-v3-pq-lab-source-probe',region:'iad',
    skip_launch:false,skip_service_registration:true,
    config:{image:'registry-1.docker.io/library/golang:1.27.4-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34',
      init:{exec:['/usr/bin/timeout','420','/bin/sh','-c',sh]},
      guest:{cpu_kind:'shared',cpus:2,memory_mb:4096},
      restart:{policy:'no'},auto_destroy:false,services:[]}};
}
async function fly(token,fetcher,method,path,body){
  const init={method,redirect:'manual',signal:AbortSignal.timeout(18000),
    headers:{Authorization:token,Accept:'application/json'}};
  if(body!==undefined){
    init.headers['Content-Type']='application/json';
    init.body=JSON.stringify(body);
  }
  let r;
  try{r=await fetcher(API+path,init);}catch{return {status:null,json:null};}
  if(r.redirected)return {status:null,json:null};
  let json=null;
  if(r.status>=200&&r.status<300){
    try{
      const data=await limitedBodyText(r.body,65536);
      if(data.length>0)json=JSON.parse(data);
    }catch{}
  }
  return {status:r.status,json};
}
async function row(env,id){
  return env.FLY_V3_DB.prepare('SELECT * FROM zephyr_v3_fly_jobs WHERE id=?').bind(id).first();
}
async function patch(env,id,fields){
  const allow=new Set(['state','create_app_http','create_machine_http','machine_id',
    'machine_state','exit_code','destroy_app_http','cleanup_http','checked_ms']);
  const names=Object.keys(fields);
  if(!names.length||names.some(k=>!allow.has(k)))throw Error('bad job patch');
  const result=await env.FLY_V3_DB.prepare('UPDATE zephyr_v3_fly_jobs SET '+
    names.map(k=>k+'=?').join(',')+' WHERE id=?')
    .bind(...names.map(k=>fields[k]),id).run();
  if(result?.meta?.changes!==1)throw Error('lost D1 job');
}
function exitCode(machine){
  const events=Array.isArray(machine?.events)?machine.events:[];
  for(const e of [...events].reverse()){
    const n=e?.request?.exit_event?.exit_code;
    if(Number.isInteger(n)&&n>=0&&n<=255)return n;
  }
  return null;
}
async function clean(env,job,fetcher,now){
  if(job.create_app_http!==201||job.app_name!==appName({run:job.run_id},job.nonce))
    return reply(409,'FLY_V3_NO_PROVEN_APP_OWNERSHIP');
  await patch(env,job.id,{state:'CLEANUP_PENDING',checked_ms:now});
  const base='/'+job.app_name;
  const del=await fly(env.FLY_V3_TOKEN,fetcher,'DELETE',base+'?force=true');
  const check=await fly(env.FLY_V3_TOKEN,fetcher,'GET',base);
  if(check.status===404){
    await patch(env,job.id,{state:'CLEANED',destroy_app_http:del.status,cleanup_http:404,checked_ms:now});
    return reply(200,'FLY_V3_APP_ABSENT_404_VERIFIED',{app_deleted_verified:true});
  }
  await patch(env,job.id,{state:'CLEANUP_PENDING',destroy_app_http:del.status,cleanup_http:check.status,checked_ms:now});
  return reply(503,'FLY_V3_CLEANUP_UNVERIFIED');
}
async function handle(request,env,{fetcher=fetch,now=Date.now()}={}){
  let suffix;
  try{
    const url=new URL(request.url);
    if(url.search||url.hash||!url.pathname.startsWith(PREFIX))return reply(404,'ZEPHYR_V3_FLY_ROUTE_NOT_FOUND');
    suffix=url.pathname.slice(PREFIX.length);
  }catch{return reply(404,'ZEPHYR_V3_FLY_ROUTE_NOT_FOUND');}
  if(suffix==='health'&&request.method==='GET'){
    return reply(200,'ZEPHYR_V3_FLY_SOURCE_CONTROLLER_PREPRODUCTION',
      {fly_machine_launched:false,app_credentials_exposed:false});
  }
  if(!['start','status','cleanup'].includes(suffix)||request.method!=='POST')
    return reply(404,'ZEPHYR_V3_FLY_ROUTE_NOT_FOUND');
  if(request.headers.get('content-type')?.split(';')[0].trim()!=='application/json')
    return reply(415,'ZEPHYR_V3_FLY_JSON_ONLY');
  const c=await authenticate(request.headers.get('authorization'),fetcher,Math.floor(now/1000));
  if(!c)return reply(401,'ZEPHYR_V3_FLY_GITHUB_OIDC_REQUIRED');
  const len=request.headers.get('content-length');
  if(len!==null&&(!/^[0-9]+$/.test(len)||Number(len)>1024))
    return reply(413,'ZEPHYR_V3_FLY_BODY_TOO_LARGE');
  let o;
  try{
    const raw=await limitedBodyText(request.body,1024);
    o=JSON.parse(raw);
  }catch(e){
    return String(e?.message)==='BODY_LIMIT_EXCEEDED'?
      reply(413,'ZEPHYR_V3_FLY_BODY_TOO_LARGE'):
      reply(400,'ZEPHYR_V3_FLY_BAD_SOURCE_CONTEXT');
  }
  if(!inputAllowed(o,c))return reply(400,'ZEPHYR_V3_FLY_BAD_SOURCE_CONTEXT');
  // No fallback to shared Postmaster/CORTEX Worker, V2 gateway or GH secrets.
  if(typeof env?.FLY_V3_TOKEN!=='string'||!env.FLY_V3_TOKEN.startsWith('FlyV1 fm2_')||
     env.FLY_V3_TOKEN.length<30||env.FLY_V3_TOKEN.length>2048||
     typeof env?.FLY_V3_DB?.prepare!=='function')
    return reply(503,'ZEPHYR_V3_FLY_DEDICATED_CREDENTIALS_OR_DB_UNAVAILABLE');
  const name=appName(c,o.nonce),id=c.run+'-'+c.attempt+'-'+o.nonce.slice(0,16);
  try{
    if(suffix==='start'){
      const limit=now+LIMIT_MS;
      // The UNIQUE one-active-job index prevents another controller invocation
      // from creating a second paid VM; create uncertainty blocks all retries.
      try{
        await env.FLY_V3_DB.prepare(
          "INSERT INTO zephyr_v3_fly_jobs (id,source_sha,run_id,attempt,nonce,app_name,state,created_ms,deadline_ms) VALUES (?,?,?,?,?,?,'CREATING_APP',?,?)")
          .bind(id,c.sha,c.run,c.attempt,o.nonce,name,now,limit).run();
      }catch{return reply(409,'ZEPHYR_V3_FLY_ALREADY_CLAIMED_OR_ACTIVE');}
      const created=await fly(env.FLY_V3_TOKEN,fetcher,'POST','',{name,org_slug:'personal'});
      if(created.status!==201){
        await patch(env,id,{state:'CREATE_APP_UNCERTAIN',create_app_http:created.status,checked_ms:now});
        return reply(503,'ZEPHYR_V3_FLY_APP_CREATE_NOT_PROVEN');
      }
      await patch(env,id,{state:'APP_CREATED',create_app_http:201,checked_ms:now});
      const made=await fly(env.FLY_V3_TOKEN,fetcher,'POST','/'+name+'/machines',machinePayload(c.sha));
      const machine=typeof made.json?.id==='string'&&MID.test(made.json.id)?made.json.id:null;
      if(![200,201].includes(made.status)||!machine){
        await patch(env,id,{state:'CLEANUP_PENDING',create_machine_http:made.status,checked_ms:now});
        return await clean(env,await row(env,id),fetcher,now);
      }
      await patch(env,id,{state:'RUNNING',machine_id:machine,
        machine_state:'pending',create_machine_http:made.status,checked_ms:now});
      return reply(200,'ZEPHYR_V3_FLY_MACHINE_CREATED_API',{machine_created_verified:true,
        app_name:name,machine_id:machine});
    }
    const job=await row(env,id);
    if(!job||job.source_sha!==c.sha||job.run_id!==c.run||
       job.attempt!==c.attempt||job.nonce!==o.nonce||job.app_name!==name)
      return reply(404,'ZEPHYR_V3_FLY_RUN_NOT_FOUND');
    if(suffix==='cleanup'){
      if(job.state==='CLEANED'){
        const check=await fly(env.FLY_V3_TOKEN,fetcher,'GET','/'+name);
        return check.status===404?reply(200,'FLY_V3_APP_ABSENT_404_VERIFIED',{app_deleted_verified:true}):
          reply(503,'FLY_V3_CLEANUP_HISTORY_UNTRUSTED');
      }
      return clean(env,job,fetcher,now);
    }
    if(job.state!=='RUNNING')return reply(409,'ZEPHYR_V3_FLY_NOT_RUNNING');
    if(now>job.deadline_ms)return reply(409,'ZEPHYR_V3_FLY_LEASE_EXPIRED_CLEANUP_REQUIRED');
    const info=await fly(env.FLY_V3_TOKEN,fetcher,'GET','/'+name+'/machines/'+job.machine_id);
    if(info.status!==200||info.json?.id!==job.machine_id)
      return reply(503,'ZEPHYR_V3_FLY_MACHINE_API_UNVERIFIED');
    // Exit 0 without an API-backed exact source/image/command/config check
    // is NOT proof that the reviewed V3 binary was run on Fly.
    const expected=machinePayload(c.sha);
    const config=info.json?.config;
    if(info.json.name!==expected.name||info.json.region!==expected.region||
      config?.image!==expected.config.image||
      JSON.stringify(config?.init?.exec)!==JSON.stringify(expected.config.init.exec)||
      config?.restart?.policy!=='no'||config?.auto_destroy!==false||
      (config?.services!==undefined && (!Array.isArray(config.services)||config.services.length!==0))||
      config?.guest?.cpu_kind!=='shared'||config?.guest?.cpus!==2||
      config?.guest?.memory_mb!==4096)
      return reply(503,'ZEPHYR_V3_FLY_SOURCE_CONFIG_UNVERIFIED');
    const status=info.json.state,exit=exitCode(info.json);
    await patch(env,id,{machine_state:typeof status==='string'?status.slice(0,40):null,
      exit_code:exit,checked_ms:now});
    return reply(200, status==='stopped'&&exit===0?'ZEPHYR_V3_FLY_SOURCE_EXIT_0_API_VERIFIED':
      'ZEPHYR_V3_FLY_MACHINE_OBSERVED',{machine_api_verified:true,
      machine_state:status,machine_exit_code:exit,source_tests_exit_zero:status==='stopped'&&exit===0});
  }catch{return reply(503,'ZEPHYR_V3_FLY_PROVIDER_OR_DB_UNCERTAIN');}
}
export default {fetch:handle};
export {handle,claimsAllowed,machinePayload,appName,exitCode};
 ./pqwire -timeout=150s; "+
    "go test -count=1 -run '^TestV3(TwoRealOSProcessMutualPeerIdentityWireAndReplayRefusal|PeerLabRejectsPublicListeningAndInvalidUnconfiguredRequest)
    'echo ZEPHYR_V3_FLY_SOURCE_ONLY_TESTS_EXIT_0_'+sha;
  return {name:'zephyr-v3-pq-lab-source-probe',region:'iad',
    skip_launch:false,skip_service_registration:true,
    config:{image:'registry-1.docker.io/library/golang:1.27.4-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34',
      init:{exec:['/usr/bin/timeout','420','/bin/sh','-c',sh]},
      guest:{cpu_kind:'shared',cpus:2,memory_mb:4096},
      restart:{policy:'no'},auto_destroy:false,services:[]}};
}
async function fly(token,fetcher,method,path,body){
  const init={method,redirect:'manual',signal:AbortSignal.timeout(18000),
    headers:{Authorization:token,Accept:'application/json'}};
  if(body!==undefined){
    init.headers['Content-Type']='application/json';
    init.body=JSON.stringify(body);
  }
  let r;
  try{r=await fetcher(API+path,init);}catch{return {status:null,json:null};}
  if(r.redirected)return {status:null,json:null};
  let json=null;
  if(r.status>=200&&r.status<300){
    try{
      const data=await limitedBodyText(r.body,65536);
      if(data.length>0)json=JSON.parse(data);
    }catch{}
  }
  return {status:r.status,json};
}
async function row(env,id){
  return env.FLY_V3_DB.prepare('SELECT * FROM zephyr_v3_fly_jobs WHERE id=?').bind(id).first();
}
async function patch(env,id,fields){
  const allow=new Set(['state','create_app_http','create_machine_http','machine_id',
    'machine_state','exit_code','destroy_app_http','cleanup_http','checked_ms']);
  const names=Object.keys(fields);
  if(!names.length||names.some(k=>!allow.has(k)))throw Error('bad job patch');
  const result=await env.FLY_V3_DB.prepare('UPDATE zephyr_v3_fly_jobs SET '+
    names.map(k=>k+'=?').join(',')+' WHERE id=?')
    .bind(...names.map(k=>fields[k]),id).run();
  if(result?.meta?.changes!==1)throw Error('lost D1 job');
}
function exitCode(machine){
  const events=Array.isArray(machine?.events)?machine.events:[];
  for(const e of [...events].reverse()){
    const n=e?.request?.exit_event?.exit_code;
    if(Number.isInteger(n)&&n>=0&&n<=255)return n;
  }
  return null;
}
async function clean(env,job,fetcher,now){
  if(job.create_app_http!==201||job.app_name!==appName({run:job.run_id},job.nonce))
    return reply(409,'FLY_V3_NO_PROVEN_APP_OWNERSHIP');
  await patch(env,job.id,{state:'CLEANUP_PENDING',checked_ms:now});
  const base='/'+job.app_name;
  const del=await fly(env.FLY_V3_TOKEN,fetcher,'DELETE',base+'?force=true');
  const check=await fly(env.FLY_V3_TOKEN,fetcher,'GET',base);
  if(check.status===404){
    await patch(env,job.id,{state:'CLEANED',destroy_app_http:del.status,cleanup_http:404,checked_ms:now});
    return reply(200,'FLY_V3_APP_ABSENT_404_VERIFIED',{app_deleted_verified:true});
  }
  await patch(env,job.id,{state:'CLEANUP_PENDING',destroy_app_http:del.status,cleanup_http:check.status,checked_ms:now});
  return reply(503,'FLY_V3_CLEANUP_UNVERIFIED');
}
async function handle(request,env,{fetcher=fetch,now=Date.now()}={}){
  let suffix;
  try{
    const url=new URL(request.url);
    if(url.search||url.hash||!url.pathname.startsWith(PREFIX))return reply(404,'ZEPHYR_V3_FLY_ROUTE_NOT_FOUND');
    suffix=url.pathname.slice(PREFIX.length);
  }catch{return reply(404,'ZEPHYR_V3_FLY_ROUTE_NOT_FOUND');}
  if(suffix==='health'&&request.method==='GET'){
    return reply(200,'ZEPHYR_V3_FLY_SOURCE_CONTROLLER_PREPRODUCTION',
      {fly_machine_launched:false,app_credentials_exposed:false});
  }
  if(!['start','status','cleanup'].includes(suffix)||request.method!=='POST')
    return reply(404,'ZEPHYR_V3_FLY_ROUTE_NOT_FOUND');
  if(request.headers.get('content-type')?.split(';')[0].trim()!=='application/json')
    return reply(415,'ZEPHYR_V3_FLY_JSON_ONLY');
  const c=await authenticate(request.headers.get('authorization'),fetcher,Math.floor(now/1000));
  if(!c)return reply(401,'ZEPHYR_V3_FLY_GITHUB_OIDC_REQUIRED');
  const len=request.headers.get('content-length');
  if(len!==null&&(!/^[0-9]+$/.test(len)||Number(len)>1024))
    return reply(413,'ZEPHYR_V3_FLY_BODY_TOO_LARGE');
  let o;
  try{
    const raw=await limitedBodyText(request.body,1024);
    o=JSON.parse(raw);
  }catch(e){
    return String(e?.message)==='BODY_LIMIT_EXCEEDED'?
      reply(413,'ZEPHYR_V3_FLY_BODY_TOO_LARGE'):
      reply(400,'ZEPHYR_V3_FLY_BAD_SOURCE_CONTEXT');
  }
  if(!inputAllowed(o,c))return reply(400,'ZEPHYR_V3_FLY_BAD_SOURCE_CONTEXT');
  // No fallback to shared Postmaster/CORTEX Worker, V2 gateway or GH secrets.
  if(typeof env?.FLY_V3_TOKEN!=='string'||!env.FLY_V3_TOKEN.startsWith('FlyV1 fm2_')||
     env.FLY_V3_TOKEN.length<30||env.FLY_V3_TOKEN.length>2048||
     typeof env?.FLY_V3_DB?.prepare!=='function')
    return reply(503,'ZEPHYR_V3_FLY_DEDICATED_CREDENTIALS_OR_DB_UNAVAILABLE');
  const name=appName(c,o.nonce),id=c.run+'-'+c.attempt+'-'+o.nonce.slice(0,16);
  try{
    if(suffix==='start'){
      const limit=now+LIMIT_MS;
      // The UNIQUE one-active-job index prevents another controller invocation
      // from creating a second paid VM; create uncertainty blocks all retries.
      try{
        await env.FLY_V3_DB.prepare(
          "INSERT INTO zephyr_v3_fly_jobs (id,source_sha,run_id,attempt,nonce,app_name,state,created_ms,deadline_ms) VALUES (?,?,?,?,?,?,'CREATING_APP',?,?)")
          .bind(id,c.sha,c.run,c.attempt,o.nonce,name,now,limit).run();
      }catch{return reply(409,'ZEPHYR_V3_FLY_ALREADY_CLAIMED_OR_ACTIVE');}
      const created=await fly(env.FLY_V3_TOKEN,fetcher,'POST','',{name,org_slug:'personal'});
      if(created.status!==201){
        await patch(env,id,{state:'CREATE_APP_UNCERTAIN',create_app_http:created.status,checked_ms:now});
        return reply(503,'ZEPHYR_V3_FLY_APP_CREATE_NOT_PROVEN');
      }
      await patch(env,id,{state:'APP_CREATED',create_app_http:201,checked_ms:now});
      const made=await fly(env.FLY_V3_TOKEN,fetcher,'POST','/'+name+'/machines',machinePayload(c.sha));
      const machine=typeof made.json?.id==='string'&&MID.test(made.json.id)?made.json.id:null;
      if(![200,201].includes(made.status)||!machine){
        await patch(env,id,{state:'CLEANUP_PENDING',create_machine_http:made.status,checked_ms:now});
        return await clean(env,await row(env,id),fetcher,now);
      }
      await patch(env,id,{state:'RUNNING',machine_id:machine,
        machine_state:'pending',create_machine_http:made.status,checked_ms:now});
      return reply(200,'ZEPHYR_V3_FLY_MACHINE_CREATED_API',{machine_created_verified:true,
        app_name:name,machine_id:machine});
    }
    const job=await row(env,id);
    if(!job||job.source_sha!==c.sha||job.run_id!==c.run||
       job.attempt!==c.attempt||job.nonce!==o.nonce||job.app_name!==name)
      return reply(404,'ZEPHYR_V3_FLY_RUN_NOT_FOUND');
    if(suffix==='cleanup'){
      if(job.state==='CLEANED'){
        const check=await fly(env.FLY_V3_TOKEN,fetcher,'GET','/'+name);
        return check.status===404?reply(200,'FLY_V3_APP_ABSENT_404_VERIFIED',{app_deleted_verified:true}):
          reply(503,'FLY_V3_CLEANUP_HISTORY_UNTRUSTED');
      }
      return clean(env,job,fetcher,now);
    }
    if(job.state!=='RUNNING')return reply(409,'ZEPHYR_V3_FLY_NOT_RUNNING');
    if(now>job.deadline_ms)return reply(409,'ZEPHYR_V3_FLY_LEASE_EXPIRED_CLEANUP_REQUIRED');
    const info=await fly(env.FLY_V3_TOKEN,fetcher,'GET','/'+name+'/machines/'+job.machine_id);
    if(info.status!==200||info.json?.id!==job.machine_id)
      return reply(503,'ZEPHYR_V3_FLY_MACHINE_API_UNVERIFIED');
    // Exit 0 without an API-backed exact source/image/command/config check
    // is NOT proof that the reviewed V3 binary was run on Fly.
    const expected=machinePayload(c.sha);
    const config=info.json?.config;
    if(info.json.name!==expected.name||info.json.region!==expected.region||
      config?.image!==expected.config.image||
      JSON.stringify(config?.init?.exec)!==JSON.stringify(expected.config.init.exec)||
      config?.restart?.policy!=='no'||config?.auto_destroy!==false||
      (config?.services!==undefined && (!Array.isArray(config.services)||config.services.length!==0))||
      config?.guest?.cpu_kind!=='shared'||config?.guest?.cpus!==2||
      config?.guest?.memory_mb!==4096)
      return reply(503,'ZEPHYR_V3_FLY_SOURCE_CONFIG_UNVERIFIED');
    const status=info.json.state,exit=exitCode(info.json);
    await patch(env,id,{machine_state:typeof status==='string'?status.slice(0,40):null,
      exit_code:exit,checked_ms:now});
    return reply(200, status==='stopped'&&exit===0?'ZEPHYR_V3_FLY_SOURCE_EXIT_0_API_VERIFIED':
      'ZEPHYR_V3_FLY_MACHINE_OBSERVED',{machine_api_verified:true,
      machine_state:status,machine_exit_code:exit,source_tests_exit_zero:status==='stopped'&&exit===0});
  }catch{return reply(503,'ZEPHYR_V3_FLY_PROVIDER_OR_DB_UNCERTAIN');}
}
export default {fetch:handle};
export {handle,claimsAllowed,machinePayload,appName,exitCode};
 ./cmd/zephyr-v3-peer-lab -timeout=110s; "+
    'echo ZEPHYR_V3_FLY_SOURCE_ONLY_TESTS_EXIT_0_'+sha;
  return {name:'zephyr-v3-pq-lab-source-probe',region:'iad',
    skip_launch:false,skip_service_registration:true,
    config:{image:'registry-1.docker.io/library/golang:1.27.4-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34',
      init:{exec:['/usr/bin/timeout','420','/bin/sh','-c',sh]},
      guest:{cpu_kind:'shared',cpus:2,memory_mb:4096},
      restart:{policy:'no'},auto_destroy:false,services:[]}};
}
async function fly(token,fetcher,method,path,body){
  const init={method,redirect:'manual',signal:AbortSignal.timeout(18000),
    headers:{Authorization:token,Accept:'application/json'}};
  if(body!==undefined){
    init.headers['Content-Type']='application/json';
    init.body=JSON.stringify(body);
  }
  let r;
  try{r=await fetcher(API+path,init);}catch{return {status:null,json:null};}
  if(r.redirected)return {status:null,json:null};
  let json=null;
  if(r.status>=200&&r.status<300){
    try{
      const data=await limitedBodyText(r.body,65536);
      if(data.length>0)json=JSON.parse(data);
    }catch{}
  }
  return {status:r.status,json};
}
async function row(env,id){
  return env.FLY_V3_DB.prepare('SELECT * FROM zephyr_v3_fly_jobs WHERE id=?').bind(id).first();
}
async function patch(env,id,fields){
  const allow=new Set(['state','create_app_http','create_machine_http','machine_id',
    'machine_state','exit_code','destroy_app_http','cleanup_http','checked_ms']);
  const names=Object.keys(fields);
  if(!names.length||names.some(k=>!allow.has(k)))throw Error('bad job patch');
  const result=await env.FLY_V3_DB.prepare('UPDATE zephyr_v3_fly_jobs SET '+
    names.map(k=>k+'=?').join(',')+' WHERE id=?')
    .bind(...names.map(k=>fields[k]),id).run();
  if(result?.meta?.changes!==1)throw Error('lost D1 job');
}
function exitCode(machine){
  const events=Array.isArray(machine?.events)?machine.events:[];
  for(const e of [...events].reverse()){
    const n=e?.request?.exit_event?.exit_code;
    if(Number.isInteger(n)&&n>=0&&n<=255)return n;
  }
  return null;
}
async function clean(env,job,fetcher,now){
  if(job.create_app_http!==201||job.app_name!==appName({run:job.run_id},job.nonce))
    return reply(409,'FLY_V3_NO_PROVEN_APP_OWNERSHIP');
  await patch(env,job.id,{state:'CLEANUP_PENDING',checked_ms:now});
  const base='/'+job.app_name;
  const del=await fly(env.FLY_V3_TOKEN,fetcher,'DELETE',base+'?force=true');
  const check=await fly(env.FLY_V3_TOKEN,fetcher,'GET',base);
  if(check.status===404){
    await patch(env,job.id,{state:'CLEANED',destroy_app_http:del.status,cleanup_http:404,checked_ms:now});
    return reply(200,'FLY_V3_APP_ABSENT_404_VERIFIED',{app_deleted_verified:true});
  }
  await patch(env,job.id,{state:'CLEANUP_PENDING',destroy_app_http:del.status,cleanup_http:check.status,checked_ms:now});
  return reply(503,'FLY_V3_CLEANUP_UNVERIFIED');
}
async function handle(request,env,{fetcher=fetch,now=Date.now()}={}){
  let suffix;
  try{
    const url=new URL(request.url);
    if(url.search||url.hash||!url.pathname.startsWith(PREFIX))return reply(404,'ZEPHYR_V3_FLY_ROUTE_NOT_FOUND');
    suffix=url.pathname.slice(PREFIX.length);
  }catch{return reply(404,'ZEPHYR_V3_FLY_ROUTE_NOT_FOUND');}
  if(suffix==='health'&&request.method==='GET'){
    return reply(200,'ZEPHYR_V3_FLY_SOURCE_CONTROLLER_PREPRODUCTION',
      {fly_machine_launched:false,app_credentials_exposed:false});
  }
  if(!['start','status','cleanup'].includes(suffix)||request.method!=='POST')
    return reply(404,'ZEPHYR_V3_FLY_ROUTE_NOT_FOUND');
  if(request.headers.get('content-type')?.split(';')[0].trim()!=='application/json')
    return reply(415,'ZEPHYR_V3_FLY_JSON_ONLY');
  const c=await authenticate(request.headers.get('authorization'),fetcher,Math.floor(now/1000));
  if(!c)return reply(401,'ZEPHYR_V3_FLY_GITHUB_OIDC_REQUIRED');
  const len=request.headers.get('content-length');
  if(len!==null&&(!/^[0-9]+$/.test(len)||Number(len)>1024))
    return reply(413,'ZEPHYR_V3_FLY_BODY_TOO_LARGE');
  let o;
  try{
    const raw=await limitedBodyText(request.body,1024);
    o=JSON.parse(raw);
  }catch(e){
    return String(e?.message)==='BODY_LIMIT_EXCEEDED'?
      reply(413,'ZEPHYR_V3_FLY_BODY_TOO_LARGE'):
      reply(400,'ZEPHYR_V3_FLY_BAD_SOURCE_CONTEXT');
  }
  if(!inputAllowed(o,c))return reply(400,'ZEPHYR_V3_FLY_BAD_SOURCE_CONTEXT');
  // No fallback to shared Postmaster/CORTEX Worker, V2 gateway or GH secrets.
  if(typeof env?.FLY_V3_TOKEN!=='string'||!env.FLY_V3_TOKEN.startsWith('FlyV1 fm2_')||
     env.FLY_V3_TOKEN.length<30||env.FLY_V3_TOKEN.length>2048||
     typeof env?.FLY_V3_DB?.prepare!=='function')
    return reply(503,'ZEPHYR_V3_FLY_DEDICATED_CREDENTIALS_OR_DB_UNAVAILABLE');
  const name=appName(c,o.nonce),id=c.run+'-'+c.attempt+'-'+o.nonce.slice(0,16);
  try{
    if(suffix==='start'){
      const limit=now+LIMIT_MS;
      // The UNIQUE one-active-job index prevents another controller invocation
      // from creating a second paid VM; create uncertainty blocks all retries.
      try{
        await env.FLY_V3_DB.prepare(
          "INSERT INTO zephyr_v3_fly_jobs (id,source_sha,run_id,attempt,nonce,app_name,state,created_ms,deadline_ms) VALUES (?,?,?,?,?,?,'CREATING_APP',?,?)")
          .bind(id,c.sha,c.run,c.attempt,o.nonce,name,now,limit).run();
      }catch{return reply(409,'ZEPHYR_V3_FLY_ALREADY_CLAIMED_OR_ACTIVE');}
      const created=await fly(env.FLY_V3_TOKEN,fetcher,'POST','',{name,org_slug:'personal'});
      if(created.status!==201){
        await patch(env,id,{state:'CREATE_APP_UNCERTAIN',create_app_http:created.status,checked_ms:now});
        return reply(503,'ZEPHYR_V3_FLY_APP_CREATE_NOT_PROVEN');
      }
      await patch(env,id,{state:'APP_CREATED',create_app_http:201,checked_ms:now});
      const made=await fly(env.FLY_V3_TOKEN,fetcher,'POST','/'+name+'/machines',machinePayload(c.sha));
      const machine=typeof made.json?.id==='string'&&MID.test(made.json.id)?made.json.id:null;
      if(![200,201].includes(made.status)||!machine){
        await patch(env,id,{state:'CLEANUP_PENDING',create_machine_http:made.status,checked_ms:now});
        return await clean(env,await row(env,id),fetcher,now);
      }
      await patch(env,id,{state:'RUNNING',machine_id:machine,
        machine_state:'pending',create_machine_http:made.status,checked_ms:now});
      return reply(200,'ZEPHYR_V3_FLY_MACHINE_CREATED_API',{machine_created_verified:true,
        app_name:name,machine_id:machine});
    }
    const job=await row(env,id);
    if(!job||job.source_sha!==c.sha||job.run_id!==c.run||
       job.attempt!==c.attempt||job.nonce!==o.nonce||job.app_name!==name)
      return reply(404,'ZEPHYR_V3_FLY_RUN_NOT_FOUND');
    if(suffix==='cleanup'){
      if(job.state==='CLEANED'){
        const check=await fly(env.FLY_V3_TOKEN,fetcher,'GET','/'+name);
        return check.status===404?reply(200,'FLY_V3_APP_ABSENT_404_VERIFIED',{app_deleted_verified:true}):
          reply(503,'FLY_V3_CLEANUP_HISTORY_UNTRUSTED');
      }
      return clean(env,job,fetcher,now);
    }
    if(job.state!=='RUNNING')return reply(409,'ZEPHYR_V3_FLY_NOT_RUNNING');
    if(now>job.deadline_ms)return reply(409,'ZEPHYR_V3_FLY_LEASE_EXPIRED_CLEANUP_REQUIRED');
    const info=await fly(env.FLY_V3_TOKEN,fetcher,'GET','/'+name+'/machines/'+job.machine_id);
    if(info.status!==200||info.json?.id!==job.machine_id)
      return reply(503,'ZEPHYR_V3_FLY_MACHINE_API_UNVERIFIED');
    // Exit 0 without an API-backed exact source/image/command/config check
    // is NOT proof that the reviewed V3 binary was run on Fly.
    const expected=machinePayload(c.sha);
    const config=info.json?.config;
    if(info.json.name!==expected.name||info.json.region!==expected.region||
      config?.image!==expected.config.image||
      JSON.stringify(config?.init?.exec)!==JSON.stringify(expected.config.init.exec)||
      config?.restart?.policy!=='no'||config?.auto_destroy!==false||
      (config?.services!==undefined && (!Array.isArray(config.services)||config.services.length!==0))||
      config?.guest?.cpu_kind!=='shared'||config?.guest?.cpus!==2||
      config?.guest?.memory_mb!==4096)
      return reply(503,'ZEPHYR_V3_FLY_SOURCE_CONFIG_UNVERIFIED');
    const status=info.json.state,exit=exitCode(info.json);
    await patch(env,id,{machine_state:typeof status==='string'?status.slice(0,40):null,
      exit_code:exit,checked_ms:now});
    return reply(200, status==='stopped'&&exit===0?'ZEPHYR_V3_FLY_SOURCE_EXIT_0_API_VERIFIED':
      'ZEPHYR_V3_FLY_MACHINE_OBSERVED',{machine_api_verified:true,
      machine_state:status,machine_exit_code:exit,source_tests_exit_zero:status==='stopped'&&exit===0});
  }catch{return reply(503,'ZEPHYR_V3_FLY_PROVIDER_OR_DB_UNCERTAIN');}
}
export default {fetch:handle};
export {handle,claimsAllowed,machinePayload,appName,exitCode};
