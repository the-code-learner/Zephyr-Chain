// Isolated, opt-in Zephyr V3 Fly Machines **source-only** smoke controller.
// Reuse the existing Fly credential ONLY through a private, version-gated same-account Worker service binding.
// This V3 Worker never reads or copies the shared Fly secret; there is no V3 broker in Postmaster yet.
// Not a live validator, consensus bridge, independent trust root or mainnet.
const AUD='zephyr-v3-fly-source-smoke-v1';
const REPO='the-code-learner/Zephyr-Chain';
const WORKFLOW=REPO+'/.github/workflows/v3-fly-machine-source.yml@refs/heads/main';
const DIRECT_WORKFLOW=REPO+'/.github/workflows/v3-gh-fly-direct.yml@refs/heads/main';
// A separately pinned main-push workflow can ONLY read one fixed Fly org plan flag.
// It may not create Apps, Machines, IPs, WireGuard peers or D1 jobs.
const NETWORK_READONLY_WORKFLOW=REPO+'/.github/workflows/v3-fly-6pn-readonly.yml@refs/heads/main';
const API='https://api.machines.dev/v1/apps';
const PREFIX='/_zephyr/v3/fly/v1/';
const SHARED_CAPABILITY_PATH='/_zephyr/v3/fly/v1/capabilities';
const SHARED_CAPABILITY_KIND='zephyr-v3-fly-existing-token-broker-v1';
const JWKS='https://token.actions.githubusercontent.com/.well-known/jwks';
const SHA=/^[a-f0-9]{40}$/, NONCE=/^[a-f0-9]{32}$/, NUM=/^[1-9][0-9]{0,17}$/;
const MID=/^[a-f0-9]{10,36}$/;
const ACTIVE=['CREATING_APP','CREATE_APP_UNCERTAIN','APP_CREATED','RUNNING','CLEANUP_PENDING'];
// Only exact, nonsecret BROKER failure categories may appear in public GH
// audit logs; never leak Fly app, private network, peer, org ID or raw body.
const SAFE_6PN_POSTCREATE_FAILURES=new Set([
  'ZEPHYR_V3_FLY_6PN_APP_INVENTORY_UNVERIFIED',
  'ZEPHYR_V3_FLY_6PN_SCOPED_APP_COLLISION',
  'ZEPHYR_V3_FLY_6PN_PEER_INVENTORY_UNVERIFIED',
  'ZEPHYR_V3_FLY_6PN_SCOPED_PEER_COLLISION',
  'ZEPHYR_V3_FLY_6PN_ORG_READ_UNVERIFIED'
]);
// Re-read only the independently authenticated provider inventories. This
// is NEVER a second create/IP/Machine attempt; all four snapshots must fail
// closed if the provider cannot ultimately prove exact private membership.
const POSTCREATE_6PN_READ_DELAYS_MS=[0,250,750,1750];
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
    (c.workflow_ref===WORKFLOW||c.workflow_ref===DIRECT_WORKFLOW||
      c.workflow_ref===NETWORK_READONLY_WORKFLOW) && c.ref==='refs/heads/main' &&
    c.event_name===(c.workflow_ref===NETWORK_READONLY_WORKFLOW?'push':'workflow_dispatch') &&
    SHA.test(c.sha||'') &&
    NUM.test(String(c.run_id)) && NUM.test(String(c.run_attempt)) &&
    (c.sub==='repo:'+REPO+':ref:refs/heads/main' ||
      (typeof c.sub==='string'&&c.sub.startsWith('repo:the-code-learner@142033899/Zephyr-Chain@1014484821:ref:refs/heads/main'))) &&
    [c.iat,c.nbf,c.exp].every(Number.isSafeInteger) &&
    now-c.iat>=-30&&now-c.iat<=300&&c.nbf<=now+30&&c.exp>now&&
    c.exp<=now+900&&c.exp>c.iat;
}
async function authenticate(header,fetcher,now,policy=claimsAllowed){
  try{
    if(!/^Bearer [A-Za-z0-9._-]{300,14000}$/.test(header||''))return null;
    const token=header.slice(7),parts=token.split('.');
    if(parts.length!==3)return null;
    const head=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(b64(parts[0])));
    const claims=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(b64(parts[1])));
    if(head.alg!=='RS256'||typeof head.kid!=='string'||head.kid.length>120||
      !/^[A-Za-z0-9._-]+$/.test(head.kid)||!policy(claims,now))return null;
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
    return {sha:claims.sha,run:String(claims.run_id),attempt:String(claims.run_attempt),
      // Signed OIDC expiry is PRIVATE verifier metadata, not client time.
      // Source-only H2 admission must recheck it after Go verification.
      expiresAtUnix:claims.exp,
      direct:claims.workflow_ref===DIRECT_WORKFLOW,
      networkReadOnly:claims.workflow_ref===NETWORK_READONLY_WORKFLOW};
  }catch{return null;}
}
function appName(c,nonce){
  return 'zephyr-v3-fly-'+c.run.slice(-10)+'-'+nonce.slice(0,8);
}
// Bind an ORIGINAL app creation to an explicit per-GitHub-run private Fly 6PN.
// No Fly app, even a source-only one, may silently join the default personal
// organization network (which may contain unrelated CORTEX applications).
// Keep existing historical appName() for D1 cleanup compatibility.
function exactRunPrivateNetwork(c,nonce){
  if(!c||!SHA.test(c.sha)||!NUM.test(String(c.run))||
     !NUM.test(String(c.attempt))||!NONCE.test(nonce))
    throw Error('V3_6PN_NO_GO_BAD_ORIGINAL_RUN_SCOPE');
  const scope=[
    c.sha.slice(0,12),String(c.run).slice(-10),
    String(c.attempt).slice(-6),nonce.slice(0,16)
  ].join('-');
  const network='zephyr-v3-6pn-'+scope;
  if(network.length>63||!/^[a-z][a-z0-9-]*$/.test(network))
    throw Error('V3_6PN_NO_GO_BAD_EXACT_PRIVATE_NETWORK');
  return network;
}
function inputAllowed(o,c){
  if(!o||typeof o!=='object'||Array.isArray(o)||
     o.sourceSHA!==c.sha||o.runID!==c.run||o.runAttempt!==c.attempt||
     !NONCE.test(o.nonce||''))return false;
  const keys=Object.keys(o).sort().join(',');
  if(c.networkReadOnly===true)
    return keys==='mode,nonce,runAttempt,runID,sourceSHA'&&o.mode==='6pn-readonly';
  if(c.direct===true)return keys==='cert_b64,key_b64,mode,nonce,runAttempt,runID,sourceSHA'&&
    o.mode==='direct'&&typeof o.cert_b64==='string'&&
    typeof o.key_b64==='string'&&
    /^[A-Za-z0-9+/]+={0,2}$/.test(o.cert_b64)&&
    /^[A-Za-z0-9+/]+={0,2}$/.test(o.key_b64)&&
    o.cert_b64.length>=300&&o.cert_b64.length<=6000&&
    o.key_b64.length>=80&&o.key_b64.length<=6000;
  return c.direct===false&&keys==='nonce,runAttempt,runID,sourceSHA';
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
    "go test -count=1 -run '^TestV3(RoundTripAndExactWireSize|RealMLDSATwoPhaseQuorumsAndCanonicalWire|HybridTLSRealHandshakeAndExporterSymmetry|HybridTLSClassicalOnlyServerNoFallback|HybridTLSRefusesUnpinnedTrustAndUnsafeNegotiatedGroups)$' ./pqwire -timeout=150s; "+
    "go test -count=1 -run '^TestV3(TwoRealOSProcessMutualPeerIdentityWireAndReplayRefusal|PeerLabRejectsPublicListeningAndInvalidUnconfiguredRequest)$' ./cmd/zephyr-v3-peer-lab -timeout=110s; "+
    'echo ZEPHYR_V3_FLY_SOURCE_ONLY_TESTS_EXIT_0_'+sha;
  return {name:'zephyr-v3-pq-lab-source-probe',region:'iad',
    skip_launch:false,skip_service_registration:true,
    config:{image:'registry-1.docker.io/library/golang:1.27.4-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34',
      init:{exec:['/usr/bin/timeout','420','/bin/sh','-c',sh]},
      guest:{cpu_kind:'shared',cpus:2,memory_mb:4096},
      restart:{policy:'no'},auto_destroy:false,services:[]}};
}
// New, strictly opt-in, ONLY source-bound GH-to-Fly nested hybrid TLS research
// machine via Fly Proxy shared IPv4 outer TLS with a separate GH-Fly
// end-to-end INNER TLS exporter. Original no-listener source-smoke unchanged.
// Seed is an ephemeral GH-generated test TLS deployment secret passed only
// over administrative GitHub OIDC->CF private broker->Fly Machines API.
// NEVER interpret this classical test x509 key as PQ production custody.
function directMachinePayload(sha,run,attempt,certB64,keyB64){
  if(!SHA.test(sha)||!NUM.test(String(run))||!NUM.test(String(attempt))||
     typeof certB64!=='string'||typeof keyB64!=='string'||
     !/^[A-Za-z0-9+/]+={0,2}$/.test(certB64)||
     !/^[A-Za-z0-9+/]+={0,2}$/.test(keyB64)||
     certB64.length<300||certB64.length>6000||
     keyB64.length<80||keyB64.length>6000)
    throw Error('untrusted V3 GH Fly direct deployment identity');
  const cmd='set -eu; export PATH=/usr/local/go/bin:$PATH; export GOTOOLCHAIN=local; '+
    'git clone --quiet --depth 1 --single-branch --branch main '+
    'https://github.com/the-code-learner/Zephyr-Chain.git /tmp/zephyr; '+
    'cd /tmp/zephyr; test "$(git rev-parse HEAD)" = "'+sha+'"; '+
    'cd v3/pq-go127; '+
    'go run ./cmd/zephyr-v3-sourceguard -root .; '+
    'go run ./cmd/zephyr-v3-gh-fly-direct -mode=serve '+
    '-sha='+sha+' -run='+run+' -attempt='+attempt+'; ';
  return {name:'zephyr-v3-direct-gh-fly-source-peer',region:'iad',
    skip_launch:false,skip_service_registration:false,
    config:{image:'registry-1.docker.io/library/golang:1.27.4-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34',
      init:{exec:['/usr/bin/timeout','480','/bin/sh','-c',cmd]},
      env:{ZEPHYR_V3_DIRECT_CERT_B64:certB64,ZEPHYR_V3_DIRECT_KEY_B64:keyB64,
        ZEPHYR_V3_DIRECT_SOURCE_SHA:sha,ZEPHYR_V3_DIRECT_RUN_ID:String(run),
        ZEPHYR_V3_DIRECT_ATTEMPT:String(attempt)},
      guest:{cpu_kind:'shared',cpus:2,memory_mb:4096},
      restart:{policy:'no'},auto_destroy:false,
      services:[{protocol:'tcp',internal_port:8080,ports:[{port:443,handlers:['tls']}]}]}};
}
// Private same-account service binding: the Fly secret lives ONLY inside
// postmaster-v10-kaggle-autolaunch, never this V3 controller or GitHub.
async function fly(env,authorization,claims,nonce,method,path,body,options=null){
  if(typeof env?.FLY_SHARED_INTERNAL?.fetch!=='function')return {status:null,json:null};
  // This is NOT a generic HTTP/Fly proxy. The shared broker independently
  // checks OIDC, deterministic V3 app ownership and exact machine command.
  const allowedBase='/'+appName(claims,nonce);
  const midPrefix=allowedBase+'/machines/';
  const permitted=(method==='POST'&&path==='')||
    (options?.mode==='direct'&&method==='POST'&&path===allowedBase+'/ip_assignments')||
    (method==='POST'&&path===midPrefix.slice(0,-1))||
    (method==='GET'&&path===allowedBase)||
    (method==='DELETE'&&path===allowedBase+'?force=true')||
    (method==='GET'&&path.startsWith(midPrefix)&&
      MID.test(path.slice(midPrefix.length)));
  if(!permitted)return {status:null,json:null};
  const command={sourceSHA:claims.sha,runID:claims.run,runAttempt:claims.attempt,
    nonce,method,path,body:body===undefined?null:body};
  if(options?.mode==='direct'){
    command.mode='direct';command.cert_b64=options.cert_b64;command.key_b64=options.key_b64;
  }
  try{
    const r=await env.FLY_SHARED_INTERNAL.fetch(new Request(
      'https://zephyr-v3-private.invalid/_zephyr/v3/fly/v1/execute',{
      method:'POST',headers:{authorization,'content-type':'application/json'},
      body:JSON.stringify(command),signal:AbortSignal.timeout(18000)}));
    if(r.status===503&&options?.mode==='direct'&&method==='POST'&&
       path===allowedBase+'/ip_assignments'){
      // The private broker may classify a GraphQL error without exposing
      // provider error text, token, allocated IP, or Fly app details.
      // Status remains UNCERTAIN; no source can bypass fail-closed cleanup.
      let diagnostic;
      try{diagnostic=JSON.parse(await limitedBodyText(r.body,4096));}
      catch{return {status:null,json:null};}
      const allowed=new Set([
        'GRAPHQL_NETWORK_UNAVAILABLE','GRAPHQL_REDIRECT_OR_HTTP',
        'GRAPHQL_BODY_INVALID','GRAPHQL_SCHEMA_MISMATCH',
        'GRAPHQL_AUTHORIZATION_DENIED','GRAPHQL_BILLING_OR_ACCOUNT',
        'GRAPHQL_IP_CAPACITY_OR_QUOTA','GRAPHQL_VALIDATION_REJECTED',
        'GRAPHQL_PROVIDER_ERROR','GRAPHQL_ALLOCATION_RESULT_UNVERIFIED',
         'GRAPHQL_APP_VISIBILITY_UNVERIFIED'
      ]);
      if(diagnostic?.kind==='ZEPHYR_V3_BROKER_PROVIDER_UNVERIFIED'&&
         allowed.has(diagnostic.ip_failure_class)&&
         (diagnostic.ip_provider_http_status===null||
           (Number.isInteger(diagnostic.ip_provider_http_status)&&
            diagnostic.ip_provider_http_status>=200&&
            diagnostic.ip_provider_http_status<=599))){
        return {status:null,json:{safe_failure_class:diagnostic.ip_failure_class,
          provider_http_status:diagnostic.ip_provider_http_status}};
      }
      return {status:null,json:null};
    }
    if(r.status!==200)return {status:null,json:null};
    const packet=JSON.parse(await limitedBodyText(r.body,65536));
    if(packet?.kind!=='zephyr-v3-fly-existing-token-broker-result-v1'||
       packet.sourceSHA!==claims.sha||packet.runID!==claims.run||
       packet.runAttempt!==claims.attempt||packet.method!==method||
       packet.path!==path||!Number.isInteger(packet.fly_http_status)||
       packet.fly_http_status<200||packet.fly_http_status>599)
      return {status:null,json:null};
    return {status:packet.fly_http_status,json:packet.fly_result||null};
  }catch{return {status:null,json:null};}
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
async function clean(env,job,authorization,claims,now,options=null){
  if(job.create_app_http!==201||job.app_name!==appName({run:job.run_id},job.nonce))
    return reply(409,'FLY_V3_NO_PROVEN_APP_OWNERSHIP');
  await patch(env,job.id,{state:'CLEANUP_PENDING',checked_ms:now});
  const base='/'+job.app_name;
  const del=await fly(env,authorization,claims,job.nonce,'DELETE',base+'?force=true',undefined,options);
  const check=await fly(env,authorization,claims,job.nonce,'GET',base,undefined,options);
  if(check.status===404){
    await patch(env,job.id,{state:'CLEANED',destroy_app_http:del.status,cleanup_http:404,checked_ms:now});
    return reply(200,'FLY_V3_APP_ABSENT_404_VERIFIED',{app_deleted_verified:true});
  }
  await patch(env,job.id,{state:'CLEANUP_PENDING',destroy_app_http:del.status,cleanup_http:check.status,checked_ms:now});
  return reply(503,'FLY_V3_CLEANUP_UNVERIFIED');
}
async function checkSharedBrokerCapability(env,authorization,c,o){
    // Strict probe: no Fly API request, no machine, no replayable backend authority.
    // The existing private Worker must independently validate the same GitHub OIDC
    // and explicitly advertise the V3-only capability. V2 endpoints NEVER count.
    if(typeof env?.FLY_SHARED_INTERNAL?.fetch!=='function')
      return reply(503,'ZEPHYR_V3_FLY_SHARED_WORKER_NOT_BOUND');
    let r;
    try{
      r=await env.FLY_SHARED_INTERNAL.fetch(new Request(
        'https://zephyr-v3-private.invalid'+SHARED_CAPABILITY_PATH,{
        method:'POST',headers:{authorization:authorization,
          'content-type':'application/json'},body:JSON.stringify(o),
        signal:AbortSignal.timeout(6000)}));
    }catch{return reply(503,'ZEPHYR_V3_FLY_SHARED_BROKER_UNREACHABLE');}
    if(r.status!==200)return reply(503,'ZEPHYR_V3_FLY_SHARED_BROKER_ROUTE_UNAVAILABLE',
      {backend_http_status:Number.isInteger(r.status)?r.status:null});
    let capability;
    try{capability=JSON.parse(await limitedBodyText(r.body,4096));}
    catch{return reply(503,'ZEPHYR_V3_FLY_SHARED_BROKER_INVALID_RESPONSE');}
    if(capability?.kind!==SHARED_CAPABILITY_KIND||capability?.v3_source_smoke!==true||
       (c.direct===true&&capability?.v3_direct_tcp_lab!==true)||
       capability?.sourceSHA!==c.sha||capability?.runID!==c.run||
       capability?.runAttempt!==c.attempt||capability?.fly_api_proxy_ready!==true||
       capability?.fly_6pn_source_contract_v1_ready!==true||
       capability?.mainnetAuthorized!==false)
      return reply(503,'ZEPHYR_V3_FLY_SHARED_BROKER_INVALID_RESPONSE');
    return reply(200,'ZEPHYR_V3_FLY_SHARED_BROKER_CAPABILITY_VERIFIED',
      {shared_fly_broker_v3_verified:true,fly_6pn_source_contract_v1_ready:true,
       fly_machine_launched:false});
}
// Independently authenticated, source/run/attempt/nonce-pinned provider
// inventory *readback*. All names are derived in the private broker; never
// accept a caller app/network/peer. The result is deliberately NOT a receipt
// for a WireGuard tunnel, a trust root, or independent BFT. Before-create
// check is done before any D1 job claim or paid mutation; after-create check
// runs after exact app GET, before any Machine/public-IP allocation.
async function checkScoped6PNMembership(env,authorization,c,o,phase){
  if(typeof env?.FLY_SHARED_INTERNAL?.fetch!=='function')
    return reply(503,'ZEPHYR_V3_FLY_SHARED_WORKER_NOT_BOUND');
  if(phase!=='before-create'&&phase!=='after-create')
    return reply(503,'ZEPHYR_V3_FLY_6PN_SCOPED_PHASE_REFUSED');
  let response;
  try{
    response=await env.FLY_SHARED_INTERNAL.fetch(new Request(
      'https://zephyr-v3-private.invalid/_zephyr/v3/fly/v1/network-inspect',{
        method:'POST',headers:{authorization,'content-type':'application/json'},
        body:JSON.stringify({...o,phase}),signal:AbortSignal.timeout(14500)
      }));
  }catch{return reply(503,'ZEPHYR_V3_FLY_6PN_SCOPED_PROVIDER_UNVERIFIED');}
  if(response.status!==200){
    let safe='UNCLASSIFIED_PROVIDER_RESPONSE';
    try{
      const data=JSON.parse(await limitedBodyText(response.body,4096));
      if(data?.mainnetAuthorized===false&&
         data?.executedBFTFinalityVerified===false&&
         SAFE_6PN_POSTCREATE_FAILURES.has(data.kind))safe=data.kind;
    }catch{}
    return reply(503,'ZEPHYR_V3_FLY_6PN_SCOPED_PROVIDER_UNVERIFIED',
      {safe_failure_class:safe});
  }
  let packet;
  try{packet=JSON.parse(await limitedBodyText(response.body,4096));}
  catch{return reply(503,'ZEPHYR_V3_FLY_6PN_SCOPED_PROVIDER_UNVERIFIED');}
  if(packet?.kind!=='zephyr-v3-fly-6pn-scoped-membership-readonly-v1'||
     packet.sourceSHA!==c.sha||packet.runID!==c.run||
     packet.runAttempt!==c.attempt||packet.phase!==phase||
     packet.exact_owned_app_count!==(phase==='before-create'?0:1)||
     packet.fly_6pn_org_global_id_crosscheck_verified!==true||
     packet.exact_network_foreign_apps_absent!==true||
     packet.exact_network_wireguard_peers_absent!==true||
     packet.mainnetAuthorized!==false||
     packet.executedBFTFinalityVerified!==false)
    return reply(503,'ZEPHYR_V3_FLY_6PN_SCOPED_PROVIDER_UNVERIFIED');
  return reply(200,'ZEPHYR_V3_FLY_6PN_SCOPED_PROVIDER_VERIFIED',{
    phase,exact_owned_app_count:packet.exact_owned_app_count,
    fly_6pn_org_global_id_crosscheck_verified:true,
    exact_network_foreign_apps_absent:true,
    exact_network_wireguard_peers_absent:true,
    fly_machine_launched:false
  });
}
// A provider inventory may not become visible in the SAME microsecond as
// the acknowledged app POST/GET. Bounded *read-only* retries preserve every
// independently pinned 6PN, org and WireGuard-peer check, without minting
// a second app/VM or trusting a missing/foreign network as correct.
async function retryPostcreate6PNMembership(
  env,authorization,c,o,pause=ms=>new Promise(resolve=>setTimeout(resolve,ms))
){
  let membership;
  for(let i=0;i<POSTCREATE_6PN_READ_DELAYS_MS.length;i++){
    if(i)await pause(POSTCREATE_6PN_READ_DELAYS_MS[i]);
    membership=await checkScoped6PNMembership(env,authorization,c,o,'after-create');
    if(membership.status===200)return {membership,attempts:i+1};
  }
  return {membership,attempts:POSTCREATE_6PN_READ_DELAYS_MS.length};
}
// Signed original workflow and dedicated original-run RUNNING D1 job only.
// Independent provider queries are fixed and strictly bounded inside the
// existing shared Fly broker. The broker sees the submitted GH CLIENT public
// key solely for equality to the saved provider peer, never for a mutation.
function validOriginalGHWireGuardPublicKey(x){
  if(typeof x!=='string'||!/^[A-Za-z0-9+/]{43}=$/.test(x))return false;
  try{
    const b=atob(x);
    return b.length===32&&btoa(b)===x&&[...b].some(c=>c.charCodeAt(0)!==0);
  }catch{return false;}
}
async function checkScopedOriginalRunClientPeer(env,authorization,c,o){
  if(typeof env?.FLY_SHARED_INTERNAL?.fetch!=='function')
    return reply(503,'ZEPHYR_V3_FLY_SHARED_WORKER_NOT_BOUND');
  let r;
  try{
    r=await env.FLY_SHARED_INTERNAL.fetch(new Request(
      'https://zephyr-v3-private.invalid/_zephyr/v3/fly/v1/peer-inspect',{
        method:'POST',headers:{authorization,'content-type':'application/json'},
        body:JSON.stringify(o),signal:AbortSignal.timeout(14500)
      }));
  }catch{return reply(503,'ZEPHYR_V3_FLY_ORIGINAL_PEER_PROVIDER_UNVERIFIED');}
  if(r.status!==200)return reply(503,'ZEPHYR_V3_FLY_ORIGINAL_PEER_PROVIDER_UNVERIFIED');
  let packet;
  try{packet=JSON.parse(await limitedBodyText(r.body,4096));}
  catch{return reply(503,'ZEPHYR_V3_FLY_ORIGINAL_PEER_PROVIDER_UNVERIFIED');}
  const added=o.phase==='after-add';
  if(packet?.kind!=='zephyr-v3-fly-original-client-peer-inventory-readonly-v1'||
     packet.sourceSHA!==c.sha||packet.runID!==c.run||
     packet.runAttempt!==c.attempt||packet.phase!==o.phase||
     packet.exact_owned_app_count!==1||
     packet.fly_6pn_org_global_id_crosscheck_verified!==true||
     packet.exact_network_foreign_apps_absent!==true||
     (added?packet.original_run_client_peer_readback_verified!==true:
       packet.original_run_client_peer_absent_verified!==true)||
     packet.mainnetAuthorized!==false||
     packet.executedBFTFinalityVerified!==false)
    return reply(503,'ZEPHYR_V3_FLY_ORIGINAL_PEER_PROVIDER_UNVERIFIED');
  return reply(200,added?
    'ZEPHYR_V3_FLY_ORIGINAL_CLIENT_PEER_READBACK_VERIFIED':
    'ZEPHYR_V3_FLY_ORIGINAL_CLIENT_PEER_ABSENT_VERIFIED',{
      phase:o.phase,
      original_run_client_peer_readback_verified:added,
      original_run_client_peer_absent_verified:!added,
      original_gh_client_key_custody_verified:false,
      actual_wireguard_udp_handshake_verified:false,
      fly_6pn_org_global_id_crosscheck_verified:true,
      fly_resources_created:false
    });
}
// No D1 state or mutating Fly action: the protected push workflow asks for
// only one scoped, read-only GraphQL organisation plan flag. No org ID,
 // token, inventory or arbitrary provider body ever leaves the broker.
async function checkNetworkReadOnlyCapability(env,authorization,c,o){
  if(typeof env?.FLY_SHARED_INTERNAL?.fetch!=='function')
    return reply(503,'ZEPHYR_V3_FLY_SHARED_WORKER_NOT_BOUND');
  let r;
  try{
    r=await env.FLY_SHARED_INTERNAL.fetch(new Request(
      'https://zephyr-v3-private.invalid/_zephyr/v3/fly/v1/network-readonly',{
      method:'POST',headers:{authorization,'content-type':'application/json'},
      body:JSON.stringify(o),signal:AbortSignal.timeout(7000)
    }));
  }catch{return reply(503,'ZEPHYR_V3_FLY_6PN_PROVIDER_READ_UNVERIFIED');}
  if(r.status!==200)return reply(503,'ZEPHYR_V3_FLY_6PN_PROVIDER_READ_UNVERIFIED');
  let p;
  try{p=JSON.parse(await limitedBodyText(r.body,4096));}
  catch{return reply(503,'ZEPHYR_V3_FLY_6PN_PROVIDER_READ_UNVERIFIED');}
  if(p?.kind!=='zephyr-v3-fly-6pn-org-readonly-v1'||
     p.sourceSHA!==c.sha||p.runID!==c.run||
     p.runAttempt!==c.attempt||typeof p.fly_paid_plan_flag!=='boolean'||
     p.fly_6pn_app_inventory_shape_verified!==true||
     p.fly_6pn_org_global_id_crosscheck_verified!==true||
     p.fly_6pn_peer_inventory_shape_verified!==true||
     p.fly_6pn_original_scope_vacant!==true||
     p.mainnetAuthorized!==false||p.executedBFTFinalityVerified!==false||
     p.fly_resources_created!==false)
    return reply(503,'ZEPHYR_V3_FLY_6PN_PROVIDER_READ_UNVERIFIED');
  return reply(200,'ZEPHYR_V3_FLY_6PN_ORG_READ_ONLY_VERIFIED',{
    fly_paid_plan_flag:p.fly_paid_plan_flag,
    fly_6pn_app_inventory_shape_verified:true,
    fly_6pn_org_global_id_crosscheck_verified:true,
    fly_6pn_peer_inventory_shape_verified:true,
    fly_6pn_original_scope_vacant:true,
    fly_account_is_in_trial_verified:false,
    fly_dedicated_ipv4_permission_verified:false,
    custom_6pn_permission_verified:false,
    fly_resources_created:false
  });
}
// Dedicated WAN audience and workflow; never widen the legacy route policy.
const WAN_AUD='zephyr-v3-fly-floor-peer-v1';
const WAN_WORKFLOW=REPO+'/.github/workflows/v3-fly-floor-wan.yml@refs/heads/main';
function wanClaimsAllowed(c,now){
  return c?.aud===WAN_AUD&&c.workflow_ref===WAN_WORKFLOW&&
    claimsAllowed({...c,aud:AUD,workflow_ref:WORKFLOW},now);
}
// Separate non-mutating identity preflight. It has no env parameter,
// service binding, database, Fly API access or provisioning path.
// Only GitHub's JWKS is fetched by authenticate.
async function handleWANPreflight(request,fetcher,now){
  if(request.method!=='POST')return reply(404,'ZEPHYR_V3_FLY_ROUTE_NOT_FOUND');
  if(request.headers.get('content-type')?.split(';')[0].trim()!=='application/json')
    return reply(415,'ZEPHYR_V3_FLY_JSON_ONLY');
  const c=await authenticate(request.headers.get('authorization'),fetcher,Math.floor(now/1000),wanClaimsAllowed);
  if(!c||!Number.isSafeInteger(c.expiresAtUnix)||Date.now()>=c.expiresAtUnix*1000)
    return reply(401,'ZEPHYR_V3_FLY_GITHUB_OIDC_REQUIRED');
  const len=request.headers.get('content-length');
  if(len!==null&&(!/^[0-9]+$/.test(len)||Number(len)>1024))return reply(413,'ZEPHYR_V3_FLY_BODY_TOO_LARGE');
  let o;
  try{o=JSON.parse(await limitedBodyText(request.body,1024));}
  catch(e){return reply(e?.message==='BODY_LIMIT_EXCEEDED'?413:400,'ZEPHYR_V3_WAN_INPUT_REFUSED');}
  if(!o||typeof o!=='object'||Array.isArray(o)||Object.keys(o).sort().join(',')!=='nonce,runAttempt,runID,sourceSHA'||
     o.sourceSHA!==c.sha||o.sourceSHA==='0'.repeat(40)||o.runID!==c.run||o.runAttempt!==c.attempt||!NONCE.test(o.nonce||''))
    return reply(400,'ZEPHYR_V3_WAN_INPUT_REFUSED');
  if(Date.now()>=c.expiresAtUnix*1000)return reply(401,'ZEPHYR_V3_FLY_GITHUB_OIDC_REQUIRED');
  return reply(200,'ZEPHYR_V3_WAN_ORIGINAL_RUN_OIDC_VERIFIED',{
    original_run_oidc_verified:true,fly_resources_created:false,provider_access_attempted:false,
    private_rpc_invoked:false,source_sha:c.sha,run_id:c.run,run_attempt:c.attempt,nonce:o.nonce});
}
// Read-only rendezvous for an original runner awaiting an independently
// installed exact launch-material review. Never grants launch authority:
// the private launcher still requires its own separate switch and digest.
// No database, service binding, Fly request, or automatic pin installation.
async function handleWANReview(request,env,fetcher,now){
  const deny=(status,state)=>reply(status,state);
  if(request.method!=='POST'||env?.ZEPHYR_V3_WAN_REVIEW_STATUS_ENABLED!=='reviewed-status-v1')
    return deny(404,'ZEPHYR_V3_FLY_ROUTE_NOT_FOUND');
  if(request.headers.get('content-type')?.split(';')[0].trim()!=='application/json')
    return deny(415,'ZEPHYR_V3_FLY_JSON_ONLY');
  const c=await authenticate(request.headers.get('authorization'),fetcher,Math.floor(now/1000),wanClaimsAllowed);
  if(!c||Date.now()>=c.expiresAtUnix*1000)return deny(401,'ZEPHYR_V3_FLY_GITHUB_OIDC_REQUIRED');
  const len=request.headers.get('content-length');
  if(len!==null&&(!/^[0-9]+$/.test(len)||Number(len)>1024))return deny(413,'ZEPHYR_V3_FLY_BODY_TOO_LARGE');
  let o;
  try{o=JSON.parse(await limitedBodyText(request.body,1024));}
  catch(e){return deny(e?.message==='BODY_LIMIT_EXCEEDED'?413:400,'ZEPHYR_V3_WAN_INPUT_REFUSED');}
  const keys='materialDigest,nonce,runAttempt,runID,sourceSHA';
  if(!o||typeof o!=='object'||Array.isArray(o)||Object.keys(o).sort().join(',')!==keys||
     o.sourceSHA!==c.sha||o.sourceSHA==='0'.repeat(40)||o.runID!==c.run||o.runAttempt!==c.attempt||
     typeof o.nonce!=='string'||!NONCE.test(o.nonce)||typeof o.materialDigest!=='string'||! /^[a-f0-9]{64}$/.test(o.materialDigest))
    return deny(400,'ZEPHYR_V3_WAN_INPUT_REFUSED');
  const pending=()=>deny(409,'WAN_REVIEW_NOT_CONFIRMED');
  const raw=env.ZEPHYR_V3_WAN_REVIEW_STATUS_PIN;
  if(typeof raw!=='string'||raw.length>512)return pending();
  let pin;
  try{pin=JSON.parse(raw);}catch{return pending();}
  if(!pin||typeof pin!=='object'||Array.isArray(pin)||
     Object.keys(pin).sort().join(',')!=='expiresAtUnix,materialDigest,nonce,runAttempt,runID,sourceSHA')return pending();
  // Exact configured scope only. No digest or other pin contents disclosed.
  const nowUnix=Math.floor(Date.now()/1000);
  if(!Number.isSafeInteger(pin.expiresAtUnix)||pin.expiresAtUnix<=nowUnix||
     pin.expiresAtUnix-nowUnix>720||nowUnix>=c.expiresAtUnix||
     !['sourceSHA','runID','runAttempt','nonce','materialDigest'].every(k=>pin[k]===o[k]))return pending();
  return reply(200,'WAN_REVIEW_PIN_MATCHED',{
    independent_review_pin_matched:true,launch_authorized:false,
    provider_access_attempted:false,private_rpc_invoked:false,fly_resources_created:false});
}
const WAN_STATES=Object.freeze({
  'wan-launch':['WAN_MACHINE_CONFIG_CONFIRMED','WAN_MACHINE_CONFIRMED_RESPONSE_EXPIRED','WAN_LAUNCH_UNCERTAIN','WAN_LAUNCH_REFUSED','PEER_RPC_DISABLED'],
  'wan-peer':['PEER_ACTIVE_CONFIRMED','PEER_ACTIVE_RESPONSE_EXPIRED','PEER_REVOKED_CONFIRMED','PEER_RPC_REFUSED','PEER_RPC_DISABLED','PEER_LEASE_REQUIRED','PEER_LEASE_REFUSED','PEER_PREFLIGHT_REFUSED','PEER_ADD_UNCERTAIN','PEER_REVOKE_PENDING','PEER_RECONCILIATION_REFUSED'],
  'wan-cleanup':['WAN_CLEANED_CONFIRMED','WAN_CLEANUP_PENDING','WAN_CLEANUP_REFUSED','PEER_RPC_DISABLED']
});
const WAN_LAUNCH_FAILURE_REASONS=new Set(["CLAIM_UNVERIFIED","APP_CREATE_REQUEST_UNVERIFIED","APP_CREATE_HTTP_UNVERIFIED","APP_CREATE_RECEIPT_SHAPE","APP_CREATE_ID_MISSING","APP_CREATE_ID_OTHER","APP_CREATE_TIMESTAMP_MISSING","APP_CREATE_TIMESTAMP_STRING","APP_CREATE_TIMESTAMP_OTHER","APP_CREATE_NAME_CONFLICT","APP_READBACK_UNVERIFIED","APP_ORG_UNVERIFIED","APP_NETWORK_UNVERIFIED","APP_SCOPED_INVENTORY_UNVERIFIED","APP_CAS_UNVERIFIED","MACHINE_CREATE_UNVERIFIED","MACHINE_READBACK_UNVERIFIED","MACHINE_SCOPED_INVENTORY_UNVERIFIED","MACHINE_CAS_UNVERIFIED"]);
async function handleWAN(request,env,suffix,fetcher,now){
  const deny=(status,state)=>reply(status,state);
  // No public capability discovery or access to the operator recovery RPC.
  if(request.method!=='POST'||env?.ZEPHYR_V3_WAN_HTTP_ENABLED!=='reviewed-wan-http-v1'||
     !SHA.test(env?.ZEPHYR_V3_WAN_HTTP_REVIEWED_SOURCE||'')||
     env.ZEPHYR_V3_WAN_HTTP_REVIEWED_SOURCE==='0'.repeat(40))
    return deny(404,'ZEPHYR_V3_FLY_ROUTE_NOT_FOUND');
  if(request.headers.get('content-type')?.split(';')[0].trim()!=='application/json')
    return deny(415,'ZEPHYR_V3_FLY_JSON_ONLY');
  const authorization=request.headers.get('authorization');
  const c=await authenticate(authorization,fetcher,Math.floor(now/1000),wanClaimsAllowed);
  if(!c||c.sha!==env.ZEPHYR_V3_WAN_HTTP_REVIEWED_SOURCE)
    return deny(401,'ZEPHYR_V3_FLY_GITHUB_OIDC_REQUIRED');
  const max=suffix==='wan-launch'?150000:1024;
  const len=request.headers.get('content-length');
  if(len!==null&&(!/^[0-9]+$/.test(len)||Number(len)>max))
    return deny(413,'ZEPHYR_V3_FLY_BODY_TOO_LARGE');
  let o;
  try{o=JSON.parse(await limitedBodyText(request.body,max));}
  catch(e){return deny(e?.message==='BODY_LIMIT_EXCEEDED'?413:400,'ZEPHYR_V3_WAN_INPUT_REFUSED');}
  if(!o||typeof o!=='object'||Array.isArray(o)||o.sourceSHA!==c.sha||
     o.runID!==c.run||o.runAttempt!==c.attempt||!NONCE.test(o.nonce||''))
    return deny(400,'ZEPHYR_V3_WAN_INPUT_REFUSED');
  const keys=Object.keys(o).sort().join(',');
  if(suffix==='wan-launch'){
    if(keys!=='material,nonce,runAttempt,runID,sourceSHA'||!o.material||
       typeof o.material!=='object'||Array.isArray(o.material)||
       Object.keys(o.material).sort().join(',')!=='clientPublicB64,historyB64,initialB64'||
       !['clientPublicB64','historyB64','initialB64'].every(k=>typeof o.material[k]==='string'))
      return deny(400,'ZEPHYR_V3_WAN_INPUT_REFUSED');
  }else if(suffix==='wan-peer'){
    if(keys!=='client_pubkey,nonce,operation,runAttempt,runID,sourceSHA'||
       !['add','remove','reconcile-remove'].includes(o.operation)||!validOriginalGHWireGuardPublicKey(o.client_pubkey))
      return deny(400,'ZEPHYR_V3_WAN_INPUT_REFUSED');
  }else if(keys!=='nonce,operation,runAttempt,runID,sourceSHA'||
      !['cleanup','reconcile-cleanup'].includes(o.operation))
    return deny(400,'ZEPHYR_V3_WAN_INPUT_REFUSED');
  const rpc=env.FLY_PEER_INTERNAL;
  // Only the named service binding, never the existing default shared
  // fetch, D1 mutation, provider token, public endpoint or operator entrypoint.
  const method=suffix==='wan-launch'?'launchFloor':suffix==='wan-peer'?'managePeer':'cleanupFloor';
  if(typeof rpc?.[method]!=='function'||Date.now()>=c.expiresAtUnix*1000)
    return deny(503,'ZEPHYR_V3_WAN_PRIVATE_RPC_UNAVAILABLE');
  let result;
  try{result=await rpc[method](authorization,o);}
  catch{return deny(503,'ZEPHYR_V3_WAN_RPC_OUTCOME_UNCERTAIN');}
  if(!result||!WAN_STATES[suffix].includes(result.state)||result.actualTunnelVerified!==false||
     result.executedBFTFinalityVerified!==false||result.mainnetAuthorized!==false)
    return deny(503,'ZEPHYR_V3_WAN_RPC_OUTCOME_UNCERTAIN');
  if(Date.now()>=c.expiresAtUnix*1000)
    return deny(503,'ZEPHYR_V3_WAN_RPC_RESPONSE_EXPIRED');
  if(result.state==='WAN_MACHINE_CONFIG_CONFIRMED'&&result.machineCreatedVerified===true&&result.guestReadyVerified===false)
    return reply(200,result.state,{machine_created_verified:true,guest_ready_verified:false});
  if(result.state==='WAN_CLEANED_CONFIRMED'&&result.appDeletedVerified===true&&result.exactPeerAbsent===true)
    return reply(200,result.state,{app_deleted_verified:true,exact_peer_absent:true});
  if(result.state==='PEER_REVOKED_CONFIRMED'&&result.exactPeerAbsent===true&&o.operation!=='add')
    return reply(200,result.state,{exact_peer_absent:true});
  if(result.state==='PEER_ACTIVE_CONFIRMED'&&o.operation==='add'){
    const p=result.parameters;
    if(!p||p.independentPeerReadbackVerified!==true||p.sourceOnly!==true||p.mainnetAuthorized!==false||
       !validOriginalGHWireGuardPublicKey(p.gatewayWireGuardPublicKey)||p.gatewayWireGuardPublicKey===o.client_pubkey||
       !/^fdaa(?::[a-f0-9]{1,4}){7}\/120$/.test(p.clientAssignedIPv6||'')||
       p.allowedIPs!==p.clientAssignedIPv6.split(':').slice(0,3).join(':')+'::/48'||
       !/^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.gateway\.6pn\.dev:51820$/.test(p.gatewayEndpoint||'')||
       p.gatewayEndpoint.length>259)
      return deny(503,'ZEPHYR_V3_WAN_RPC_OUTCOME_UNCERTAIN');
    return reply(200,result.state,{parameters:{
      clientAssignedIPv6:p.clientAssignedIPv6,gatewayWireGuardPublicKey:p.gatewayWireGuardPublicKey,
      gatewayEndpoint:p.gatewayEndpoint,allowedIPs:p.allowedIPs,independentPeerReadbackVerified:true
    }});
  }
  // Only an authenticated original launch can receive a finite failure
  // category. Never forward provider payload, IDs, strings, or unknown keys.
  if(suffix==='wan-launch'&&result.state==='WAN_LAUNCH_UNCERTAIN'&&WAN_LAUNCH_FAILURE_REASONS.has(result.reason))
    return reply(503,result.state,{launch_failure_reason:result.reason});
  // No raw provider/RPC response, retry, or inferred successful operation.
  if(['WAN_MACHINE_CONFIG_CONFIRMED','WAN_CLEANED_CONFIRMED','PEER_REVOKED_CONFIRMED','PEER_ACTIVE_CONFIRMED'].includes(result.state))
    return deny(503,'ZEPHYR_V3_WAN_RPC_OUTCOME_UNCERTAIN');
  return deny(503,result.state);
}
async function handle(request,env,{fetcher=fetch,now=Date.now(),
  pause=ms=>new Promise(resolve=>setTimeout(resolve,ms))}={}){
  let suffix;
  try{
    const url=new URL(request.url);
    if(url.search||url.hash||!url.pathname.startsWith(PREFIX))return reply(404,'ZEPHYR_V3_FLY_ROUTE_NOT_FOUND');
    suffix=url.pathname.slice(PREFIX.length);
  }catch{return reply(404,'ZEPHYR_V3_FLY_ROUTE_NOT_FOUND');}
  if(suffix==='wan-preflight')return handleWANPreflight(request,fetcher,now);
  if(suffix==='wan-review')return handleWANReview(request,env,fetcher,now);
  if(Object.hasOwn(WAN_STATES,suffix))return handleWAN(request,env,suffix,fetcher,now);
  if(suffix==='health'&&request.method==='GET'){
    return reply(200,'ZEPHYR_V3_FLY_SOURCE_CONTROLLER_PREPRODUCTION',
      {fly_machine_launched:false,app_credentials_exposed:false,
        shared_worker_service_binding_configured:typeof env?.FLY_SHARED_INTERNAL?.fetch==='function',
        shared_fly_broker_v3_verified:false});
  }
  if(!['start','status','cleanup','backend-capability','network-readonly',
       'peer-readonly'].includes(suffix)||request.method!=='POST')
    return reply(404,'ZEPHYR_V3_FLY_ROUTE_NOT_FOUND');
  if(request.headers.get('content-type')?.split(';')[0].trim()!=='application/json')
    return reply(415,'ZEPHYR_V3_FLY_JSON_ONLY');
  const c=await authenticate(request.headers.get('authorization'),fetcher,Math.floor(now/1000));
  if(!c)return reply(401,'ZEPHYR_V3_FLY_GITHUB_OIDC_REQUIRED');
  const len=request.headers.get('content-length');
  const maxInputBytes=c.direct===true?16384:1024;
  if(len!==null&&(!/^[0-9]+$/.test(len)||Number(len)>maxInputBytes))
    return reply(413,'ZEPHYR_V3_FLY_BODY_TOO_LARGE');
  let o;
  try{
    const raw=await limitedBodyText(request.body,maxInputBytes);
    o=JSON.parse(raw);
  }catch(e){
    return String(e?.message)==='BODY_LIMIT_EXCEEDED'?
      reply(413,'ZEPHYR_V3_FLY_BODY_TOO_LARGE'):
      reply(400,'ZEPHYR_V3_FLY_BAD_SOURCE_CONTEXT');
  }
  const originalContext=suffix==='peer-readonly'&&o&&typeof o==='object'&&
    !Array.isArray(o)?Object.fromEntries(Object.entries(o).filter(
      ([k])=>k!=='phase'&&k!=='client_pubkey')):o;
  if(!inputAllowed(originalContext,c))
    return reply(400,'ZEPHYR_V3_FLY_BAD_SOURCE_CONTEXT');
  if(suffix==='peer-readonly'){
    const exactKeys=c.direct===true?
      'cert_b64,client_pubkey,key_b64,mode,nonce,phase,runAttempt,runID,sourceSHA':
      'client_pubkey,nonce,phase,runAttempt,runID,sourceSHA';
    if(!o||Object.keys(o).sort().join(',')!==exactKeys||
       !['before-add','after-add','after-remove'].includes(o.phase)||
       !validOriginalGHWireGuardPublicKey(o.client_pubkey))
      return reply(403,'ZEPHYR_V3_FLY_ORIGINAL_PEER_INPUT_DENIED');
  }
  if(c.networkReadOnly===true){
    if(suffix!=='network-readonly')return reply(403,'ZEPHYR_V3_FLY_READ_ONLY_ACTION_REFUSED');
    return checkNetworkReadOnlyCapability(env,request.headers.get('authorization'),c,o);
  }
  if(suffix==='network-readonly')return reply(403,'ZEPHYR_V3_FLY_READ_ONLY_ACTION_REFUSED');
  if(suffix==='backend-capability')
    return checkSharedBrokerCapability(env,request.headers.get('authorization'),c,o);
  if(typeof env?.FLY_V3_DB?.prepare!=='function')
    return reply(503,'ZEPHYR_V3_FLY_DB_UNAVAILABLE');
  if(typeof env?.FLY_SHARED_INTERNAL?.fetch!=='function')
    return reply(503,'ZEPHYR_V3_FLY_SHARED_WORKER_NOT_BOUND');
  if(suffix==='start'){
    // Preserve original exact-run replay/one-active-job semantics. An
    // existing job must yield 409 before a new provider snapshot: the
    // original app may legitimately exist on this nonce's 6PN already.
    if(typeof env?.FLY_V3_DB?.prepare!=='function')
      return reply(503,'ZEPHYR_V3_FLY_DB_UNAVAILABLE');
    try{
      const existing=await row(env,c.run+'-'+c.attempt+'-'+o.nonce.slice(0,16));
      if(existing)return reply(409,'ZEPHYR_V3_FLY_ALREADY_CLAIMED_OR_ACTIVE');
    }catch{return reply(503,'ZEPHYR_V3_FLY_DB_UNAVAILABLE');}
    const authorization=request.headers.get('authorization');
    const cap=await checkSharedBrokerCapability(env,authorization,c,o);
    if(cap.status!==200)return cap; // Before any D1 job claim or billed VM!
    const vacant=await checkScoped6PNMembership(
      env,authorization,c,o,'before-create');
    if(vacant.status!==200)return vacant; // Zero write or D1 row on collision.
  }
  const name=appName(c,o.nonce),id=c.run+'-'+c.attempt+'-'+o.nonce.slice(0,16);
  const options=c.direct===true?o:null;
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
      const created=await fly(env,request.headers.get('authorization'),c,o.nonce,'POST','',
        {name,org_slug:'personal',network:exactRunPrivateNetwork(c,o.nonce)},options);
      if(created.status!==201){
        await patch(env,id,{state:'CREATE_APP_UNCERTAIN',create_app_http:created.status,checked_ms:now});
        return reply(503,'ZEPHYR_V3_FLY_APP_CREATE_NOT_PROVEN');
      }
      await patch(env,id,{state:'APP_CREATED',create_app_http:201,checked_ms:now});
      // Trust the *provider's actual saved network membership*, not only the
      // request body which an API version might ignore or normalize.
      // No IP allocation or Machine may follow an ambiguous 6PN response.
      // GET is exact-app-only, independently OIDC-validated by the broker;
      // its scrubbed response contains only name, network and org slug.
      const observed=await fly(env,request.headers.get('authorization'),c,o.nonce,
        'GET','/'+name,undefined,options);
      const network=exactRunPrivateNetwork(c,o.nonce);
      // Fly documents the COMPLETE app listing as the authority for
      // custom 6PN membership. Exact-app GET may omit the network field.
      // Absence is NOT proof: the mandatory independently authenticated
      // full org app + peer inventories immediately below must verify
      // exact original-run membership and zero CORTEX/foreign overlap
      // before ANY paid Machine or IPv4 allocation.
      const savedNetwork=observed.json?.network;
      // Finite *local* diagnostic only: redact original app, Fly org,
      // provider network, credentials, IP and underlying provider body.
      // The exact-app GET is NOT trusted as a substitute for the complete
      // independent org app+peer inventory below. No Machine on any error.
      // Fly's individual-app GET may omit organization as well as network.
      // Null is UNKNOWN, not accepted ownership: only the independently
      // authenticated COMPLETE personal-org app roster and separate Fly
      // GraphQL org/peer inventory after-create can authorize a Machine.
      // Any explicit non-personal org is refused immediately. This Worker
      // never invents or infers app membership from the GET omission.
      const savedOrg=observed.json?.organization_slug;
      const singleAppReadbackFailure=
        observed.status!==200?'GET_HTTP_UNVERIFIED':
        observed.json?.name!==name?'GET_EXACT_APP_NAME_UNVERIFIED':
        (savedNetwork!==null&&savedNetwork!==undefined&&savedNetwork!==network)?
          'GET_EXPLICIT_WRONG_6PN':
        (savedOrg!==null&&savedOrg!==undefined&&savedOrg!=='personal')?
          'GET_ORGANIZATION_SLUG_UNVERIFIED':null;
      if(singleAppReadbackFailure!==null){
        const cleanup=await clean(env,await row(env,id),request.headers.get('authorization'),c,now,options);
        return reply(503,'ZEPHYR_V3_FLY_APP_6PN_PROVIDER_READBACK_UNVERIFIED',{
          app_readback_failure_class:singleAppReadbackFailure,
          app_get_http_status:Number.isInteger(observed.status)?observed.status:null,
          app_cleanup_http_404_verified:cleanup.status===200,
          fly_machine_launched:false
        });
      }
      // Exact-app GET alone is NOT sufficient, especially if it omitted
      // network OR organization. A complete independently authenticated
      // original personal-org app inventory + global GraphQL org ID +
      // WireGuard peer roster is mandatory for BOTH missing GET fields.
      // before allocating a paid public IPv4 or creating any Machine.
      // In particular reject foreign CORTEX apps on this exact custom 6PN.
      const verification=await retryPostcreate6PNMembership(
        env,request.headers.get('authorization'),c,o,pause);
      if(verification.membership.status!==200){
        // The helper returned only an allowlisted, nonsecret diagnostic,
        // never the provider response or any CORTEX app/network identity.
        let safe='UNCLASSIFIED_PROVIDER_RESPONSE';
        try{
          const packet=await verification.membership.json();
          if(SAFE_6PN_POSTCREATE_FAILURES.has(packet.safe_failure_class))
            safe=packet.safe_failure_class;
        }catch{}
        const cleanup=await clean(env,await row(env,id),
          request.headers.get('authorization'),c,now,options);
        return reply(503,'ZEPHYR_V3_FLY_6PN_SCOPED_POSTCREATE_UNVERIFIED',{
          safe_6pn_failure_class:safe,
          scoped_read_attempts:verification.attempts,
          app_cleanup_http_404_verified:cleanup.status===200,
          fly_machine_launched:false
        });
      }
      if(c.direct===true){
        // Machines API requires explicit public IP allocation. The fixed
        // Fly shared_v4 is free and uses a TLS-terminating OUTER
        // Fly Proxy. Original GH and Fly endpoints independently establish
        // INNER TLS1.3 X25519MLKEM768 + exporter-bound ML-DSA.
        // Exactly ONE IP attempt: uncertainty triggers cleanup and
        // never a retry, dedicated IPv4, or second paid app.
        const ip=await fly(env,request.headers.get('authorization'),c,o.nonce,
          'POST','/'+name+'/ip_assignments',{type:'shared_v4'},options);
        if(ip.status!==201&&ip.status!==200){
          await patch(env,id,{state:'CLEANUP_PENDING',checked_ms:now});
          const cleanup=await clean(env,await row(env,id),request.headers.get('authorization'),c,now,options);
          return reply(503,'ZEPHYR_V3_FLY_DIRECT_IP_ALLOCATION_NOT_PROVEN',{
            // Provider HTTP status only, NEVER original provider body,
            // Fly token, underlying app config or IP assignment data.
            ip_provider_http_status:Number.isInteger(ip.status)?ip.status:
              Number.isInteger(ip.json?.provider_http_status)?ip.json.provider_http_status:null,
            ip_failure_class:typeof ip.json?.safe_failure_class==='string'?
              ip.json.safe_failure_class:'UNCLASSIFIED_PROVIDER_RESPONSE',
            app_cleanup_http_404_verified:cleanup.status===200
          });
        }
      }
      const payload=c.direct===true?
        directMachinePayload(c.sha,c.run,c.attempt,o.cert_b64,o.key_b64):machinePayload(c.sha);
      const made=await fly(env,request.headers.get('authorization'),c,o.nonce,
        'POST','/'+name+'/machines',payload,options);
      const machine=typeof made.json?.id==='string'&&MID.test(made.json.id)?made.json.id:null;
      if(![200,201].includes(made.status)||!machine){
        await patch(env,id,{state:'CLEANUP_PENDING',create_machine_http:made.status,checked_ms:now});
        return await clean(env,await row(env,id),request.headers.get('authorization'),c,now,options);
      }
      await patch(env,id,{state:'RUNNING',machine_id:machine,
        machine_state:'pending',create_machine_http:made.status,checked_ms:now});
      return reply(200,c.direct===true?'ZEPHYR_V3_FLY_DIRECT_MACHINE_CREATED_API':'ZEPHYR_V3_FLY_MACHINE_CREATED_API',{
        machine_created_verified:true,fly_raw_tcp_passthrough_configured:false,
        fly_proxy_outer_tls_handler_configured:c.direct===true,fly_shared_v4_configured:c.direct===true,
        app_name:name,machine_id:machine,public_app_hostname:c.direct===true?name+'.fly.dev':null});
    }
    const job=await row(env,id);
    if(!job||job.source_sha!==c.sha||job.run_id!==c.run||
       job.attempt!==c.attempt||job.nonce!==o.nonce||job.app_name!==name)
      return reply(404,'ZEPHYR_V3_FLY_RUN_NOT_FOUND');
    if(suffix==='peer-readonly'){
      if(job.state!=='RUNNING'||job.create_app_http!==201||
         ![200,201].includes(job.create_machine_http)||
         typeof job.machine_id!=='string'||!MID.test(job.machine_id)||
         now>job.deadline_ms)
        return reply(409,'ZEPHYR_V3_FLY_ORIGINAL_PEER_READBACK_JOB_NOT_ADMITTED');
      return checkScopedOriginalRunClientPeer(
        env,request.headers.get('authorization'),c,o);
    }
    if(suffix==='cleanup'){
      if(job.state==='CLEANED'){
        const check=await fly(env,request.headers.get('authorization'),c,o.nonce,'GET','/'+name,undefined,options);
        return check.status===404?reply(200,'FLY_V3_APP_ABSENT_404_VERIFIED',{app_deleted_verified:true}):
          reply(503,'FLY_V3_CLEANUP_HISTORY_UNTRUSTED');
      }
      return clean(env,job,request.headers.get('authorization'),c,now,options);
    }
    if(job.state!=='RUNNING')return reply(409,'ZEPHYR_V3_FLY_NOT_RUNNING');
    if(now>job.deadline_ms)return reply(409,'ZEPHYR_V3_FLY_LEASE_EXPIRED_CLEANUP_REQUIRED');
    const info=await fly(env,request.headers.get('authorization'),c,o.nonce,'GET','/'+name+'/machines/'+job.machine_id,undefined,options);
    if(info.status!==200||info.json?.id!==job.machine_id)
      return reply(503,'ZEPHYR_V3_FLY_MACHINE_API_UNVERIFIED');
    // Exit 0 without an API-backed exact source/image/command/config check
    // is NOT proof that the reviewed V3 binary was run on Fly.
    const expected=c.direct===true?directMachinePayload(c.sha,c.run,c.attempt,o.cert_b64,o.key_b64):machinePayload(c.sha);
    const config=info.json?.config;
    // Return only bounded field NAMES, never the provider's raw config,
    // command, environment, image credentials, logs or application secrets.
    // These labels allow source-only CI to diagnose provider normalization
    // without weakening any exact source/image/guest/no-service checks.
    const mismatches=[];
    if(info.json.name!==expected.name)mismatches.push('NAME');
    if(info.json.region!==expected.region)mismatches.push('REGION');
    if(config?.image!==expected.config.image)mismatches.push('IMAGE');
    if(JSON.stringify(config?.init?.exec)!==JSON.stringify(expected.config.init.exec))
      mismatches.push('INIT_EXEC');
    if(config?.restart?.policy!=='no')mismatches.push('RESTART_POLICY');
    // Fly Machines API documents auto_destroy as optional, default false.
    // The real API omits explicit false in GET machine config. Accept that
    // canonical absence ONLY; true, null and nonboolean remain forbidden.
    if(config?.auto_destroy!==undefined&&config?.auto_destroy!==false)
      mismatches.push(config.auto_destroy===true?'AUTO_DESTROY_ENABLED':
        config.auto_destroy===null?'AUTO_DESTROY_NULL':'AUTO_DESTROY_INVALID');
    if(c.direct===true){
      // Outer Fly Proxy may terminate TLS but may NEVER insert an HTTP
      // parser, proxy protocol, remove TLS, alter 443/8080 or expose
      // any second route. GH->Fly INNER TLS then owns app trust.
      const actual=config?.services;
      if(!Array.isArray(actual)||actual.length!==1||
         actual[0]?.protocol!=='tcp'||actual[0]?.internal_port!==8080||
         !Array.isArray(actual[0]?.ports)||actual[0].ports.length!==1||
         actual[0].ports[0]?.port!==443||
         !Array.isArray(actual[0].ports[0].handlers)||
         actual[0].ports[0].handlers.length!==1||
         actual[0].ports[0].handlers[0]!=='tls')
        mismatches.push('SERVICES');
    }else if(config?.services!==undefined &&
      (!Array.isArray(config.services)||config.services.length!==0))
      mismatches.push('SERVICES');
    if(config?.guest?.cpu_kind!=='shared')mismatches.push('GUEST_KIND');
    if(config?.guest?.cpus!==2)mismatches.push('GUEST_CPUS');
    if(config?.guest?.memory_mb!==4096)mismatches.push('GUEST_MEMORY');
    if(mismatches.length)
      return reply(503,'ZEPHYR_V3_FLY_SOURCE_CONFIG_UNVERIFIED_'+mismatches.join('_'),
        {config_mismatch_fields:mismatches});
    const status=info.json.state,exit=exitCode(info.json);
    await patch(env,id,{machine_state:typeof status==='string'?status.slice(0,40):null,
      exit_code:exit,checked_ms:now});
    return reply(200, status==='stopped'&&exit===0?'ZEPHYR_V3_FLY_SOURCE_EXIT_0_API_VERIFIED':
      'ZEPHYR_V3_FLY_MACHINE_OBSERVED',{machine_api_verified:true,
      machine_state:status,machine_exit_code:exit,source_tests_exit_zero:status==='stopped'&&exit===0});
  }catch{return reply(503,'ZEPHYR_V3_FLY_PROVIDER_OR_DB_UNCERTAIN');}
}
export default {fetch:handle};
// Internal source-only H2 CAS gate reuses EXACTLY this RS256 OIDC verifier;
// exporting it does not add a Worker HTTP route or an authorization action.
export {handle,claimsAllowed,authenticate,machinePayload,directMachinePayload,appName,exactRunPrivateNetwork,exitCode};
