// Optional ADDITIVE route for the EXISTING private Postmaster Worker only.
// Import into its existing router; never replace Postmaster's default handler.
// Uses exactly the already-bound FLY_READONLY_TOKEN; NEVER reveals/rebinds it.
// GH OIDC RS256 is checked independently of the public Zephyr V3 Worker.
// ONLY the immutable Zephyr V3 source-only crypto smoke API calls are allowed.
// No production V3, BFT/QC signer, P-256, mainnet, CORTEX route or database writes.
import {machinePayload,directMachinePayload,appName,claimsAllowed,exactRunPrivateNetwork} from './zephyr-v3-fly-controller.mjs';
import {exactPrivate6PNPlan,exactPrivateAppCreateBody,exactPrivatePeerMutationSpec,exactPrivatePeerRemovalSpec,
  exactPrivatePeerClientWireGuardParameters,verifyPrivatePeerRemovalReceipt}
  from './zephyr-v3-fly-6pn-private-contract.mjs';
import {reserveOriginalRunPeerLease,createOriginalRunPeerLeaseAuthority} from './zephyr-v3-fly-wg-lease-adapter.mjs';
import {exactWanFloorMachinePayload} from './zephyr-v3-wan-floor-machine-contract.mjs';

const PREFIX='/_zephyr/v3/fly/v1/';
const AUDIENCE='zephyr-v3-fly-source-smoke-v1';
const JWKS='https://token.actions.githubusercontent.com/.well-known/jwks';
const API='https://api.machines.dev/v1/apps';
const SHA=/^[a-f0-9]{40}$/,NONCE=/^[a-f0-9]{32}$/,MID=/^[a-f0-9]{10,36}$/;
const reply=(status,kind,fields={})=>new Response(JSON.stringify({
  kind,mainnetAuthorized:false,flySignerAuthenticated:false,
  executedBFTFinalityVerified:false,...fields
}),{status,headers:{'content-type':'application/json','cache-control':'no-store','x-content-type-options':'nosniff'}});
async function limited(stream,maxBytes){
  if(!stream)throw Error('missing body');
  const chunks=[];let n=0;const r=stream.getReader();
  try{
    for(;;){
      const {done,value}=await r.read();
      if(done)break;
      n+=value.byteLength;if(n>maxBytes)throw Error('oversize');
      chunks.push(value);
    }
  }catch(e){try{await r.cancel();}catch{}throw e;}
  const bytes=new Uint8Array(n);let off=0;
  for(const v of chunks){bytes.set(v,off);off+=v.byteLength;}
  return new TextDecoder('utf-8',{fatal:true}).decode(bytes);
}
function decode(s) {
  if(typeof s!=='string'||s.length>14000||!/^[A-Za-z0-9_-]+$/.test(s))throw Error('JWT segment');
  const raw=atob(s.replace(/-/g,'+').replace(/_/g,'/'));
  if(raw.length>8192)throw Error('JWT segment oversized');
  return Uint8Array.from(raw,c=>c.charCodeAt(0));
}
async function verify(auth,fetcher,now,policy=claimsAllowed){
  try{
    if(!/^Bearer [A-Za-z0-9._-]{300,14000}$/.test(auth||''))return null;
    const parts=auth.slice(7).split('.');
    if(parts.length!==3)return null;
    const header=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(decode(parts[0])));
    const claims=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(decode(parts[1])));
    if(header?.alg!=='RS256'||typeof header.kid!=='string'||header.kid.length>120||
      !/^[A-Za-z0-9._-]+$/.test(header.kid)||!policy(claims,Math.floor(now/1000)))return null;
    const response=await fetcher(JWKS,{method:'GET',redirect:'manual',signal:AbortSignal.timeout(6000),
      headers:{Accept:'application/json'}});
    if(response.status!==200||response.redirected)return null;
    const keys=JSON.parse(await limited(response.body,65536)).keys;
    if(!Array.isArray(keys)||keys.length>30)return null;
    const matches=keys.filter(k=>k.kid===header.kid&&k.kty==='RSA'&&
      (!k.alg||k.alg==='RS256')&&k.use==='sig'&&typeof k.n==='string'&&typeof k.e==='string');
    if(matches.length!==1)return null;
    const key=await crypto.subtle.importKey('jwk',matches[0],
      {name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['verify']);
    if(!await crypto.subtle.verify('RSASSA-PKCS1-v1_5',key,decode(parts[2]),
      new TextEncoder().encode(parts[0]+'.'+parts[1])))return null;
    return {sha:claims.sha,run:String(claims.run_id),attempt:String(claims.run_attempt),expiresAtUnix:claims.exp,
      direct:claims.workflow_ref.endsWith('/v3-gh-fly-direct.yml@refs/heads/main'),
      networkReadOnly:claims.workflow_ref.endsWith('/v3-fly-6pn-readonly.yml@refs/heads/main')};
  }catch{return null;}
}
function contextBody(x,c){
  if(!x||typeof x!=='object'||Array.isArray(x)||!SHA.test(x.sourceSHA||'')||
     !NONCE.test(x.nonce||'')||x.sourceSHA!==c.sha||x.runID!==c.run||
     x.runAttempt!==c.attempt)return false;
  if(c.networkReadOnly===true)return x.mode==='6pn-readonly'&&
    Object.keys(x).sort().join(',')==='mode,nonce,runAttempt,runID,sourceSHA';
  if(c.direct===true)return x.mode==='direct'&&typeof x.cert_b64==='string'&&typeof x.key_b64==='string'&&
    /^[A-Za-z0-9+/]+={0,2}$/.test(x.cert_b64)&&
    /^[A-Za-z0-9+/]+={0,2}$/.test(x.key_b64)&&
    x.cert_b64.length>=300&&x.cert_b64.length<=6000&&
    x.key_b64.length>=80&&x.key_b64.length<=6000;
  return x.mode===undefined&&x.cert_b64===undefined&&x.key_b64===undefined;
}
function allowedCommand(x,c){
  if(c.networkReadOnly===true)return false;
  const base='/'+appName(c,x.nonce);
  const midBase=base+'/machines/';
  if(x.method==='POST'&&x.path===''){
    const b=x.body;
    return !!b&&typeof b==='object'&&!Array.isArray(b)&&
      Object.keys(b).sort().join(',')==='name,network,org_slug'&&
      b.name===base.slice(1)&&b.org_slug==='personal'&&
      b.network===exactRunPrivateNetwork(c,x.nonce);
  }
  if(x.method==='POST'&&x.path===base+'/ip_assignments'){
    // Shared, non-dedicated public IPv4 ONLY. The fly-proxy TLS handler
    // routes the authenticated *outer* TLS connection. GH and Fly's
    // original processes still prove an INDEPENDENT inner hybrid TLS.
    return c.direct===true&&x.body&&Object.keys(x.body).join(',')==='type'&&x.body.type==='shared_v4';
  }
  if(x.method==='POST'&&x.path===midBase.slice(0,-1)){
    const expected=c.direct===true?directMachinePayload(c.sha,c.run,c.attempt,x.cert_b64,x.key_b64):machinePayload(c.sha);
    return JSON.stringify(x.body)===JSON.stringify(expected);
  }
  if(x.method==='GET'&&x.path===base)return x.body===null;
  if(x.method==='DELETE'&&x.path===base+'?force=true')return x.body===null;
  if(x.method==='GET'&&x.path.startsWith(midBase)&&MID.test(x.path.slice(midBase.length)))
    return x.body===null;
  return false;
}
// Independently demonstrate the compiled private broker only authorizes the
// exact original-run custom 6PN create body and exposes a scrubbed exact-app
// provider membership readback. This is CODE CONTRACT attestation, NOT proof
// of Fly permission, real 6PN membership, or independent host custody.
function originalRun6PNSourceContractReady(c,nonce){
  try{
    if(c.networkReadOnly===true||!NONCE.test(nonce))return false;
    const name=appName(c,nonce), network=exactRunPrivateNetwork(c,nonce);
    const command={nonce,method:'POST',path:'',
      body:{name,org_slug:'personal',network}};
    const allowed=allowedCommand(command,c);
    const defaultDenied=!allowedCommand({...command,
      body:{name,org_slug:'personal'}},c)&&
      !allowedCommand({...command,body:{name,org_slug:'personal',network:'default'}},c);
    const read=safeResult('GET','/'+name,{name,network,
      organization:{slug:'personal'},foreign_sensitive:'DO_NOT_LEAK'});
    return allowed&&defaultDenied&&read?.name===name&&
      read?.network===network&&read?.organization_slug==='personal'&&
      Object.keys(read).sort().join(',')==='name,network,organization_slug'&&
      !JSON.stringify(read).includes('DO_NOT_LEAK');
  }catch{return false;}
}
function safeResult(method,path,raw){
  // The broker already OIDC-allowlisted GET on the exact owned app; expose
  // only bounded membership proof, never the provider app object or CORTEX.
  if(method==='GET'&&/^\/zephyr-v3-fly-[0-9]{1,10}-[a-f0-9]{8}$/.test(path)){
    const name=typeof raw?.name==='string'&&raw.name.length<=63?raw.name:null;
    const network=typeof raw?.network==='string'&&raw.network.length<=63?raw.network:null;
    const organization_slug=raw?.organization?.slug==='personal'?'personal':null;
    return {name,network,organization_slug};
  }
  if(method==='POST'&&path.endsWith('/machines'))
    return {id:typeof raw?.id==='string'&&MID.test(raw.id)?raw.id:null};
  if(method==='GET'&&path.includes('/machines/')){
    const c=raw?.config;
    return {id:raw?.id,name:raw?.name,region:raw?.region,state:raw?.state,
      config:{
        image:c?.image,init:{exec:c?.init?.exec},restart:{policy:c?.restart?.policy},
        auto_destroy:c?.auto_destroy,guest:{
          cpu_kind:c?.guest?.cpu_kind,cpus:c?.guest?.cpus,memory_mb:c?.guest?.memory_mb},
        services:c?.services
      },
      events:(Array.isArray(raw?.events)?raw.events:[]).slice(-20).map(e=>({
        request:{exit_event:{exit_code:e?.request?.exit_event?.exit_code}}
      }))
    };
  }
  return null; // No Fly secret, environment, app inventory or arbitrary provider body.
}
// Official Fly GraphQL docs: only type=shared_v4 is free/shared.
 // Unlike legacy dedicated raw-TCP allocation, response contains
 // allocateIpAddress.app.sharedIpAddress rather than .ipAddress.
 // Strict single-purpose broker: reject provider schema differences.
 // Fly Proxy terminates an OUTER TLS layer; original GH and Fly
 // processes separately negotiate INNER end-to-end hybrid TLS.
 // No public raw TCP passthrough claim is made here.
 // Fly documents GraphQL allocateIpAddress for IPv4/IPv6 provisioning.
// The existing Machines REST app+Machine API remains untouched. This
// is a FIXED single-purpose admin mutation, NOT an arbitrary GraphQL
// proxy. It is called only after independent GitHub OIDC, exact
// V3-only workflow/source/nonce and allowedCommand() validates
// /<exact-owned-app>/ip_assignments with body {type:'v4'}.
// There is NEVER a Fly token, IP address or GraphQL provider error in
// a public response or GitHub artifact. The same Fly token stays bound
// solely to the private Postmaster Worker.
const DIRECT_V4_GRAPHQL='mutation($input: AllocateIPAddressInput!) { allocateIpAddress(input: $input) { app { sharedIpAddress } } }';
// This read-only pinned-name query runs BEFORE the only mutating IP request.
// REST app creation can precede GraphQL visibility; never assume HTTP 201
// proves the separate GraphQL backend sees that exact app yet.
const DIRECT_V4_APP_VISIBLE_GRAPHQL='query($name: String!) { app(name: $name) { name } }';
function routableIPv4(address){
  if(typeof address!=='string')return false;
  const octets=address.split('.');
  if(octets.length!==4||octets.some(x=>!/^(0|[1-9][0-9]{0,2})$/.test(x)||Number(x)>255))return false;
  const [a,b,c]=octets.map(Number);
  if(a<1||a>223||a===10||a===127||a===0||a===169&&b===254||
     a===172&&b>=16&&b<=31||a===192&&(b===168||b===0&&c===0||b===0&&c===2)||
     a===100&&b>=64&&b<=127||a===198&&(b===18||b===19||b===51&&c===100)||
     a===203&&b===0&&c===113)return false;
  return true;
}
// Explicitly NON-AUTHORIZING, finite diagnostic categories ONLY. Fly may
// return GraphQL errors even with HTTP 200; exposing provider error text
// could leak account details, IPv4, credentials, or internal identifiers.
// Classify privately and release no raw GraphQL response bytes.
const V3_FLY_IP_FAILURE_CLASSES=new Set([
  'GRAPHQL_NETWORK_UNAVAILABLE','GRAPHQL_REDIRECT_OR_HTTP',
  'GRAPHQL_BODY_INVALID','GRAPHQL_SCHEMA_MISMATCH',
  'GRAPHQL_AUTHORIZATION_DENIED','GRAPHQL_BILLING_OR_ACCOUNT',
  'GRAPHQL_IP_CAPACITY_OR_QUOTA','GRAPHQL_VALIDATION_REJECTED',
  'GRAPHQL_PROVIDER_ERROR','GRAPHQL_ALLOCATION_RESULT_UNVERIFIED',
  'GRAPHQL_APP_VISIBILITY_UNVERIFIED'
]);
function safeFlyGraphQLFailure(errors) {
  if(!Array.isArray(errors)||errors.length===0||errors.length>20)
    return 'GRAPHQL_PROVIDER_ERROR';
  const hints=errors.map(e=>(typeof e?.extensions?.code==='string'?e.extensions.code:'')+
    ' '+(typeof e?.message==='string'?e.message.slice(0,320):'')).join(' ').toLowerCase();
  if(/undefinedfield|undefinedtype|variable.*validtype|not.*defined|cannot query|unknown field|not.*exist.*type|unknown argument/.test(hints))
    return 'GRAPHQL_SCHEMA_MISMATCH';
  if(/unauthori[sz]ed|permission|forbidden|not allowed|access denied|token.*scope|not permitted|authentication/.test(hints))
    return 'GRAPHQL_AUTHORIZATION_DENIED';
  if(/billing|payment|credit card|creditcard|spending limit|organization.*suspended|account.*suspended/.test(hints))
    return 'GRAPHQL_BILLING_OR_ACCOUNT';
  if(/ip.*limit|quota|out of.*ip|capacity|exhausted|not enough ip|no available.*address/.test(hints))
    return 'GRAPHQL_IP_CAPACITY_OR_QUOTA';
  if(/invalid|validation|bad input|does not support|not supported|already.*allocated|already.*assigned/.test(hints))
    return 'GRAPHQL_VALIDATION_REJECTED';
  return 'GRAPHQL_PROVIDER_ERROR';
}
function rejectedFlyIPv4(klass,providerStatus=null) {
  if(!V3_FLY_IP_FAILURE_CLASSES.has(klass))throw Error('UNRECOGNIZED_INTERNAL_V3_FLY_IP_DIAGNOSTIC');
  return {status:null,json:null,safe_failure_class:klass,
    provider_http_status:Number.isInteger(providerStatus)?providerStatus:null};
}

// Exactly two READ-ONLY, bounded Fly GraphQL app-visibility probes at most.
// The name is derived exclusively from an OIDC-validated, source/nonce-owned
// app path. Never expose the GraphQL response, app inventory or Fly token.
// No repeat/retry of the *mutating* allocateIpAddress request is permitted.
async function ensureExactGraphQLAppVisible(token,fetcher,exactApp){
  const readQuery=JSON.stringify({
    query:DIRECT_V4_APP_VISIBLE_GRAPHQL,variables:{name:exactApp}
  });
  for(let n=0;n<2;n++){
    let response;
    try{
      response=await fetcher('https://api.fly.io/graphql',{
        method:'POST',redirect:'manual',signal:AbortSignal.timeout(1800),
        headers:{Authorization:token,Accept:'application/json','Content-Type':'application/json'},
        body:readQuery
      });
    }catch{return rejectedFlyIPv4('GRAPHQL_NETWORK_UNAVAILABLE');}
    if(response.redirected || response.status!==200)
      return rejectedFlyIPv4('GRAPHQL_REDIRECT_OR_HTTP',response.status);
    let packet;
    try{packet=JSON.parse(await limited(response.body,4096));}
    catch{return rejectedFlyIPv4('GRAPHQL_BODY_INVALID',200);}
    if(!packet||typeof packet!=='object'||Array.isArray(packet)||
       (packet.errors!==undefined&&!Array.isArray(packet.errors)))
      return rejectedFlyIPv4('GRAPHQL_BODY_INVALID',200);
    if(Array.isArray(packet.errors)&&packet.errors.length>0){
      const errorText=packet.errors.map(e=>typeof e?.message==='string'?e.message.slice(0,320):'').join(' ').toLowerCase();
      // Fly has previously returned "could not find App" immediately
      // following app creation. Only a *read* may be retried, never IP
      // mutation. Keep the provider's raw error wholly private.
      if(/could not find app|app.*not found|unknown app|app does not exist/.test(errorText)){
        if(n===0){await new Promise(resolve=>setTimeout(resolve,250));continue;}
        return rejectedFlyIPv4('GRAPHQL_APP_VISIBILITY_UNVERIFIED',200);
      }
      return rejectedFlyIPv4(safeFlyGraphQLFailure(packet.errors),200);
    }
    const seen=packet?.data?.app?.name;
    if(seen===exactApp)return {status:200,json:null};
    // A wrong-name response is a security inconsistency, not a transient.
    if(seen!==null&&seen!==undefined)
      return rejectedFlyIPv4('GRAPHQL_APP_VISIBILITY_UNVERIFIED',200);
    if(n===0){await new Promise(resolve=>setTimeout(resolve,250));continue;}
  }
  return rejectedFlyIPv4('GRAPHQL_APP_VISIBILITY_UNVERIFIED',200);
}

async function allocateExactDirectFlyIPv4(token,fetcher,method,path,body){
  const prefix='/zephyr-v3-fly-';
  if(method!=='POST'||!path.startsWith(prefix)||!path.endsWith('/ip_assignments')||
     !/^\/zephyr-v3-fly-[0-9]{1,10}-[a-f0-9]{8}\/ip_assignments$/.test(path)||
     !body||Object.keys(body).join(',')!=='type'||body.type!=='shared_v4'){
    return {status:null,json:null};
  }
  const exactApp=path.slice(1,-'/ip_assignments'.length);
  // A true REST-created app can still be invisible to Fly's GraphQL
  // backend. Prove exact-name read access first; no public IP allocation
  // and NO Machine may follow an unverified/mismatched response.
  const visible=await ensureExactGraphQLAppVisible(token,fetcher,exactApp);
  if(visible.status!==200)return visible;
  const input={appId:exactApp,type:'shared_v4',region:''};
  let response;
  try {
    response=await fetcher('https://api.fly.io/graphql',{
      method:'POST',redirect:'manual',signal:AbortSignal.timeout(18000),
      // The existing fm2_ secret INCLUDES the "FlyV1 " scheme prefix.
      // Never prepend Bearer to an already complete FlyV1 macaroon:
      // "Bearer FlyV1 fm2_..." is NOT a valid GraphQL Authorization.
      headers:{Authorization:token,Accept:'application/json','Content-Type':'application/json'},
      body:JSON.stringify({query:DIRECT_V4_GRAPHQL,variables:{input}})
    });
  }catch{return rejectedFlyIPv4('GRAPHQL_NETWORK_UNAVAILABLE');}
  if(response.redirected)return rejectedFlyIPv4('GRAPHQL_REDIRECT_OR_HTTP',response.status);
  if(response.status!==200){
    return {status:Number.isInteger(response.status)?response.status:null,json:null,
      safe_failure_class:'GRAPHQL_REDIRECT_OR_HTTP',provider_http_status:response.status};
  }
  let packet;
  try{
    const raw=await limited(response.body,8192);
    packet=JSON.parse(raw);
  }catch{return rejectedFlyIPv4('GRAPHQL_BODY_INVALID',200);}
  if(Array.isArray(packet?.errors)&&packet.errors.length>0){
    return rejectedFlyIPv4(safeFlyGraphQLFailure(packet.errors),200);
  }
  const allocation=packet?.data?.allocateIpAddress;
  const app=allocation?.app;
  if(!packet||typeof packet!=='object'||Array.isArray(packet)||
     Object.keys(packet).sort().join(',')!=='data'||
     !packet.data||Object.keys(packet.data).join(',')!=='allocateIpAddress'||
     !allocation||Object.keys(allocation).join(',')!=='app'||
     !app||Object.keys(app).join(',')!=='sharedIpAddress'||
     !routableIPv4(app.sharedIpAddress)){
    // Reject empty GraphQL, a dedicated IP receipt, a private IP, an
    // unexpected outer shape or *any* errors/extensions. No raw address
    // is exported to GitHub or stored in D1.
    return rejectedFlyIPv4('GRAPHQL_ALLOCATION_RESULT_UNVERIFIED',200);
  }
  // 201 is the BROKER's normalization of provider GraphQL HTTP 200,
  // verified publicly routable SHARED IPv4 only. Never return the IP.
  return {status:201,json:null};
}
// Fixed provider query: the personal org's *GraphQL GLOBAL ID* is required
// for the published AddWireGuardPeer/RemoveWireGuardPeer schema. It stays
// private in this broker: return only an allowlisted verified boolean.
// paidPlan does NOT certify trial eligibility, permissions or capacity.
const V3_6PN_READONLY_QUERY='query { organization(slug: "personal") { id slug paidPlan } }';
function flyGlobalOrgID(id){
  // Match the source-only peer-mutation contract's global-ID admissibility.
  // Never confuse "personal", a numeric REST ID, or arbitrary CORTEX slug
  // with the Fly GraphQL node ID required by RemoveWireGuardPeerInput.
  return typeof id==='string'&&id.length>=4&&id.length<=256&&
    /^[A-Za-z0-9_+=-]+$/.test(id)&&!/^[0-9]+$/.test(id)&&
    !['personal','default','cortex'].includes(id);
}
async function queryFly6PNOrgReadOnly(token,fetcher){
  let r;
  try{
    r=await fetcher('https://api.fly.io/graphql',{
      method:'POST',redirect:'manual',signal:AbortSignal.timeout(6000),
      headers:{Authorization:token,Accept:'application/json','Content-Type':'application/json'},
      body:JSON.stringify({query:V3_6PN_READONLY_QUERY})
    });
  }catch{return {status:503,kind:'ZEPHYR_V3_FLY_6PN_ORG_READ_UNVERIFIED'};}
  if(r.redirected||r.status!==200)
    return {status:503,kind:'ZEPHYR_V3_FLY_6PN_ORG_READ_UNVERIFIED'};
  let packet;
  try{packet=JSON.parse(await limited(r.body,4096));}
  catch{return {status:503,kind:'ZEPHYR_V3_FLY_6PN_ORG_READ_UNVERIFIED'};}
  if(!packet||typeof packet!=='object'||Array.isArray(packet)||
     Object.keys(packet).join(',')!=='data'||
     !packet.data||typeof packet.data!=='object'||Array.isArray(packet.data)||
     Object.keys(packet.data).join(',')!=='organization'||
     !packet.data.organization||typeof packet.data.organization!=='object'||
     Array.isArray(packet.data.organization)||
     Object.keys(packet.data.organization).sort().join(',')!=='id,paidPlan,slug'||
     packet.data.organization.slug!=='personal'||
     typeof packet.data.organization.paidPlan!=='boolean'||
     !flyGlobalOrgID(packet.data.organization.id))
    return {status:503,kind:'ZEPHYR_V3_FLY_6PN_ORG_READ_UNVERIFIED'};
  return {status:200,kind:'zephyr-v3-fly-6pn-org-readonly-v1',
    // MUST NEVER leave private broker or be logged in public GH output.
    private_fly_graphql_org_id:packet.data.organization.id,
    fly_paid_plan_flag:packet.data.organization.paidPlan};
}

// Missing REST ownership is not proof. Require an independent exact
// GraphQL app->organization edge with the already verified global org ID.
// Never override explicit contradictory or malformed REST data.
const V3_APP_ORG_QUERY='query($name: String!) { app(name: $name) { name organization { id slug } } }';
function restAppOrgKind(packet,plan){
  const org=packet.organization;
  if(org===undefined)return 'ORG_MISSING';
  if(org===null)return 'ORG_NULL';
  if(typeof org==='string')return org===plan.orgSlug?'ORG_STRING_MATCH':'ORG_STRING_OTHER';
  if(typeof org!=='object'||Array.isArray(org))return 'ORG_MALFORMED';
  const slug=org.slug;
  if(slug===plan.orgSlug)return 'SLUG_MATCH';
  if(slug===undefined)return 'SLUG_MISSING';
  if(slug===null)return 'SLUG_NULL';
  if(slug==='')return 'SLUG_EMPTY';
  return typeof slug==='string'?'SLUG_OTHER':'SLUG_MALFORMED';
}
const missingRestOrg=kind=>['ORG_MISSING','ORG_NULL','SLUG_MISSING','SLUG_NULL','SLUG_EMPTY'].includes(kind);
async function queryExactAppOrgEvidence(plan,expectedOrgID,token,fetcher){
  if(!flyGlobalOrgID(expectedOrgID))return 'ID_UNVERIFIED';
  try{
    const r=await fetcher('https://api.fly.io/graphql',{
      method:'POST',redirect:'manual',signal:AbortSignal.timeout(6000),
      headers:{Authorization:token,Accept:'application/json','Content-Type':'application/json'},
      body:JSON.stringify({query:V3_APP_ORG_QUERY,variables:{name:plan.appName}})
    });
    if(r.redirected||r.status!==200)return 'HTTP_UNVERIFIED';
    let p;
    try{p=JSON.parse(await limited(r.body,4096));}catch{return 'SHAPE_UNVERIFIED';}
    const exactKeys=(o,k)=>o&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).sort().join(',')===k;
    if(p&&Object.hasOwn(p,'errors'))return 'GRAPHQL_ERRORS';
    if(!exactKeys(p,'data')||!exactKeys(p.data,'app')||!exactKeys(p.data.app,'name,organization')||
       !exactKeys(p.data.app.organization,'id,slug'))return 'SHAPE_UNVERIFIED';
    if(p.data.app.name!==plan.appName)return 'APP_MISMATCH';
    if(p.data.app.organization.id!==expectedOrgID)return 'ID_MISMATCH';
    if(p.data.app.organization.slug!==plan.orgSlug)return 'SLUG_MISMATCH';
    return 'MATCH';
  }catch{return 'TRANSPORT_UNVERIFIED';}
}
// Fly GraphQL can expose a viewer-relative slug "personal" and a
// distinct rawSlug. A different REST slug is NOT sufficient evidence.
// Resolve both the independent personal org and exact app owner in a
// bounded read, matching their global IDs, type, rawSlug and numeric IDs.
// Never export any of these identifiers or let a caller select the org.
const V3_APP_PERSONAL_ALIAS_QUERY='query($name: String!) { organization(slug: "personal") { id slug rawSlug type internalNumericId } app(name: $name) { name organization { id slug rawSlug type internalNumericId } } }';
async function queryExactPersonalAliasEvidence(packet,plan,expectedOrgID,token,fetcher){
  if(packet?.name!==plan.appName||plan.orgSlug!=='personal'||!flyGlobalOrgID(expectedOrgID)||
     restAppOrgKind(packet,plan)!=='SLUG_OTHER')return 'NOT_APPLICABLE';
  const rawSlug=packet.organization.slug;
  if(!/^[a-z0-9][a-z0-9-]{0,127}$/.test(rawSlug))return 'REST_SLUG_INVALID';
  try{
    const r=await fetcher('https://api.fly.io/graphql',{
      method:'POST',redirect:'manual',signal:AbortSignal.timeout(6000),
      headers:{Authorization:token,Accept:'application/json','Content-Type':'application/json'},
      body:JSON.stringify({query:V3_APP_PERSONAL_ALIAS_QUERY,variables:{name:plan.appName}})
    });
    if(r.redirected||r.status!==200)return 'HTTP_UNVERIFIED';
    let p;
    try{p=JSON.parse(await limited(r.body,8192));}catch{return 'SHAPE_UNVERIFIED';}
    const keys=(o,k)=>o&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).sort().join(',')===k;
    if(p&&Object.hasOwn(p,'errors'))return 'GRAPHQL_ERRORS';
    if(!keys(p,'data')||!keys(p.data,'app,organization')||!keys(p.data.app,'name,organization')||
       !keys(p.data.organization,'id,internalNumericId,rawSlug,slug,type')||
       !keys(p.data.app.organization,'id,internalNumericId,rawSlug,slug,type'))return 'SHAPE_UNVERIFIED';
    const owner=p.data.app.organization,personal=p.data.organization;
    if(p.data.app.name!==plan.appName)return 'APP_MISMATCH';
    if([owner,personal].some(o=>o.id!==expectedOrgID))return 'ID_MISMATCH';
    if([owner,personal].some(o=>o.slug!=='personal'||o.type!=='PERSONAL'))return 'PERSONAL_UNVERIFIED';
    if([owner,personal].some(o=>o.rawSlug!==rawSlug))return 'RAW_SLUG_MISMATCH';
    const numeric=v=>typeof v==='string'&&/^[1-9][0-9]{0,19}$/.test(v)?v:
      Number.isSafeInteger(v)&&v>0?String(v):null;
    const id=numeric(personal.internalNumericId);
    if(!id||numeric(owner.internalNumericId)!==id||
       (Object.hasOwn(packet.organization,'internal_numeric_id')&&numeric(packet.organization.internal_numeric_id)!==id))
      return 'NUMERIC_ID_MISMATCH';
    return 'MATCH';
  }catch{return 'TRANSPORT_UNVERIFIED';}
}
async function exactAppOrganizationVerified(packet,plan,expectedOrgID,token,fetcher){
  if(packet?.name!==plan.appName||!flyGlobalOrgID(expectedOrgID))return false;
  const kind=restAppOrgKind(packet,plan);
  if(kind==='SLUG_MATCH')return true;
  if(kind==='SLUG_OTHER')
    return await queryExactAppOrgEvidence(plan,expectedOrgID,token,fetcher)==='MATCH'&&
      await queryExactPersonalAliasEvidence(packet,plan,expectedOrgID,token,fetcher)==='MATCH';
  return missingRestOrg(kind)&&await queryExactAppOrgEvidence(plan,expectedOrgID,token,fetcher)==='MATCH';
}

// Also obtain a strictly bounded, read-only snapshot of the personal org's
// Machines REST app list. This does NOT prove that creating a new network,
// adding a peer or scheduling a Machine is authorized. Names, networks and
// raw provider bodies never leave this private Postmaster broker.
const V3_6PN_APP_INVENTORY_URL=API+'?org_slug=personal';
async function queryFly6PNAppInventoryReadOnly(token,fetcher,scope=null,phase=null){
  let r;
  try {
    r=await fetcher(V3_6PN_APP_INVENTORY_URL,{
      method:'GET',redirect:'manual',signal:AbortSignal.timeout(6000),
      headers:{Authorization:token,Accept:'application/json'}
    });
  }catch{return {status:503,kind:'ZEPHYR_V3_FLY_6PN_APP_INVENTORY_UNVERIFIED'};}
  if(r.redirected||r.status!==200)
    return {status:503,kind:'ZEPHYR_V3_FLY_6PN_APP_INVENTORY_UNVERIFIED'};
  let packet;
  try {packet=JSON.parse(await limited(r.body,65536));}
  catch{return {status:503,kind:'ZEPHYR_V3_FLY_6PN_APP_INVENTORY_UNVERIFIED'};}
  if(!packet||typeof packet!=='object'||Array.isArray(packet)||
     Object.keys(packet).sort().join(',')!=='apps,total_apps'||
     !Number.isSafeInteger(packet.total_apps)||packet.total_apps<0||
     packet.total_apps>200||!Array.isArray(packet.apps)||
     packet.apps.length!==packet.total_apps)
    return {status:503,kind:'ZEPHYR_V3_FLY_6PN_APP_INVENTORY_UNVERIFIED'};
  const names=new Set();
  let owned=0;
  for(const a of packet.apps) {
    // All entries, including unrelated CORTEX apps, must report network
    // membership. Unknown foreign network MUST NOT be interpreted as
    // proof that an isolated Zephyr-only custom 6PN is available.
    if(!a||typeof a!=='object'||Array.isArray(a)||
       typeof a.name!=='string'||a.name.length<2||a.name.length>150||
       !/^[a-z0-9][a-z0-9-]*$/.test(a.name)||names.has(a.name)||
       typeof a.network!=='string'||a.network.length<1||
       a.network.length>63||!/^[a-z][a-z0-9-]*$/.test(a.network))
      return {status:503,kind:'ZEPHYR_V3_FLY_6PN_APP_INVENTORY_UNVERIFIED'};
    names.add(a.name);
    if(scope){
      // Strict original source/run/attempt/nonce-scoped network membership.
      // An exact name moved onto default or a foreign app on our 6PN is NO-GO.
      if(a.name===scope.app&&a.network!==scope.network||
         a.network===scope.network&&a.name!==scope.app)
        return {status:503,kind:'ZEPHYR_V3_FLY_6PN_SCOPED_APP_COLLISION'};
      if(a.name===scope.app)owned++;
    }
  }
  if(scope&&(phase==='before-create'?owned!==0:phase==='after-create'?owned!==1:true))
    return {status:503,kind:'ZEPHYR_V3_FLY_6PN_SCOPED_APP_COLLISION'};
  // Snapshot *shape* only. No app counts, identifiers, private IPv6,
  // network names, keys or provider error messages are returned.
  return {status:200,kind:'zephyr-v3-fly-6pn-app-inventory-shape-readonly-v1',
    fly_6pn_app_inventory_shape_verified:true,
    ...(scope?{exact_owned_app_count:owned,exact_network_foreign_apps_absent:true}:{})};
}
// Third FIXED, read-only Fly GraphQL probe: complete WireGuard peer inventory
// *shape*. This never creates, removes or changes a peer, app, Machine,
// network or key. Original peer details (including unrelated CORTEX names,
// network IDs and pubkeys) stay exclusively inside the private Postmaster
// broker; only a boolean escapes to the isolated Zephyr-only controller.
// A totalCount equal to node length is necessary to reject implicit Fly
// connection truncation; source CI does not independently attest freshness.
const V3_6PN_PEER_INVENTORY_QUERY=
  'query { organization(slug: "personal") { id slug wireGuardPeers { totalCount nodes { name network pubkey } } } }';
function canonicalOriginalGHWireGuardPublicKey(key){
  if(typeof key!=='string'||!/^[A-Za-z0-9+/]{43}=$/.test(key))return false;
  try {
    const bytes=atob(key);
    return bytes.length===32&&btoa(bytes)===key&&
      [...bytes].some(x=>x.charCodeAt(0)!==0);
  }catch{return false;}
}
async function queryFly6PNPeerInventoryReadOnly(token,fetcher,scope=null,expectedOrgID=null,target=null){
  // target is ONLY for signed original-workflow, D1-fenced peer readback.
  // Main-push read-only and app-create inventories retain absence semantics.
  if(target&&(!scope||!canonicalOriginalGHWireGuardPublicKey(target.clientKey)||
     !['before-add','after-add','after-remove'].includes(target.phase)))
    return {status:503,kind:'ZEPHYR_V3_FLY_6PN_PEER_TARGET_REFUSED'};
  let originalMatches=0;
  const refused={status:503,kind:'ZEPHYR_V3_FLY_6PN_PEER_INVENTORY_UNVERIFIED'};
  let response;
  try{
    response=await fetcher('https://api.fly.io/graphql',{
      method:'POST',redirect:'manual',signal:AbortSignal.timeout(6000),
      headers:{Authorization:token,Accept:'application/json','Content-Type':'application/json'},
      body:JSON.stringify({query:V3_6PN_PEER_INVENTORY_QUERY})
    });
  }catch{return refused;}
  if(response.redirected||response.status!==200)return refused;
  let packet;
  try{packet=JSON.parse(await limited(response.body,65536));}
  catch{return refused;}
  if(!packet||typeof packet!=='object'||Array.isArray(packet)||
     Object.keys(packet).sort().join(',')!=='data'||
     !packet.data||typeof packet.data!=='object'||Array.isArray(packet.data)||
     Object.keys(packet.data).join(',')!=='organization')
    return refused;
  const org=packet.data.organization;
  if(!org||typeof org!=='object'||Array.isArray(org)||
     Object.keys(org).sort().join(',')!=='id,slug,wireGuardPeers'||
     org.slug!=='personal'||!flyGlobalOrgID(org.id)||
     !flyGlobalOrgID(expectedOrgID)||org.id!==expectedOrgID)
    return refused;
  const connection=org.wireGuardPeers;
  if(!connection||typeof connection!=='object'||Array.isArray(connection)||
     Object.keys(connection).sort().join(',')!=='nodes,totalCount'||
     !Number.isSafeInteger(connection.totalCount)||
     connection.totalCount<0||connection.totalCount>200||
     !Array.isArray(connection.nodes)||
     connection.nodes.length!==connection.totalCount)return refused;
  const names=new Set(),keys=new Set();
  for(const peer of connection.nodes){
    if(!peer||typeof peer!=='object'||Array.isArray(peer)||
       Object.keys(peer).sort().join(',')!=='name,network,pubkey'||
       typeof peer.name!=='string'||peer.name.length<1||peer.name.length>150||
       !/^[A-Za-z0-9_.-]+$/.test(peer.name)||
       typeof peer.network!=='string'||peer.network.length<1||
       peer.network.length>63||!/^[a-z][a-z0-9-]*$/.test(peer.network)||
       typeof peer.pubkey!=='string'||!/^[A-Za-z0-9+/]{43}=$/.test(peer.pubkey)||
       names.has(peer.name)||keys.has(peer.pubkey))return refused;
    let decoded;
    try{decoded=atob(peer.pubkey);}
    catch{return refused;}
    if(decoded.length!==32||[...decoded].every(c=>c.charCodeAt(0)===0)||
       btoa(decoded)!==peer.pubkey)return refused;
    names.add(peer.name);
    keys.add(peer.pubkey);
    // A forged rename of the original GH client key must never be treated
    // as missing or as a safe third-party peer. With an expected peer only
    // the exact original name+isolated 6PN+client key triple is accepted.
    const scoped=scope&&(peer.network===scope.network||
      peer.name===scope.peer||target&&peer.pubkey===target.clientKey);
    if(scoped){
      if(!target||target.phase!=='after-add')return {
        status:503,kind:'ZEPHYR_V3_FLY_6PN_SCOPED_PEER_COLLISION'};
      if(peer.name!==scope.peer||peer.network!==scope.network||
         peer.pubkey!==target.clientKey)
        return {status:503,kind:'ZEPHYR_V3_FLY_6PN_PEER_KEY_OR_NETWORK_MISMATCH'};
      originalMatches++;
    }
  }
  if(target?.phase==='after-add'&&originalMatches!==1)
    return {status:503,kind:'ZEPHYR_V3_FLY_6PN_ORIGINAL_PEER_ABSENT'};
  return {status:200,kind:'zephyr-v3-fly-6pn-peer-inventory-shape-readonly-v1',
    fly_6pn_peer_inventory_shape_verified:true,
    ...(scope&&target?.phase==='after-add'?
      {original_run_client_peer_readback_verified:true}:
      scope?{exact_network_wireguard_peers_absent:true}:{})};
}
// A read-only scoped collision proof is derived exclusively from an RS256
// OIDC-validated workflow/source/run/attempt/nonce; never caller-supplied
// app, network, peer name, organization or GraphQL query.
function exact6PNScope(c,nonce){
  const network=exactRunPrivateNetwork(c,nonce);
  const scope=network.slice('zephyr-v3-6pn-'.length);
  if(!scope||network!=='zephyr-v3-6pn-'+scope||
     !NONCE.test(nonce)||scope.length>48)
    throw Error('V3_6PN_SCOPED_SOURCE_REFUSED');
  return Object.freeze({
    app:appName(c,nonce),network,peer:'zephyr-v3-wg-'+scope
  });
}
async function inspectExactScopedNetwork(token,fetcher,c,nonce,phase,globalOrgID){
  if(phase!=='before-create'&&phase!=='after-create')
    return {status:503,kind:'ZEPHYR_V3_FLY_6PN_SCOPED_PHASE_REFUSED'};
  let scope;
  try{scope=exact6PNScope(c,nonce);}
  catch{return {status:503,kind:'ZEPHYR_V3_FLY_6PN_SCOPED_SOURCE_REFUSED'};}
  const inventory=await queryFly6PNAppInventoryReadOnly(token,fetcher,scope,phase);
  if(inventory.status!==200)return inventory;
  const peers=await queryFly6PNPeerInventoryReadOnly(token,fetcher,scope,globalOrgID);
  if(peers.status!==200)return peers;
  return {status:200,kind:'zephyr-v3-fly-6pn-scoped-membership-readonly-v1',
    phase,exact_owned_app_count:inventory.exact_owned_app_count,
    fly_6pn_org_global_id_crosscheck_verified:true,
    exact_network_foreign_apps_absent:true,
    exact_network_wireguard_peers_absent:true};
}
// Protected manual workflow ONLY. No Fly resource mutation or D1 write.
// This verifies the actual provider's COMPLETE client-key inventory while
// a single exact owned app is present on the original SHA/run/attempt/nonce 6PN.
// Fly addWireGuardPeer response.pubkey is the GATEWAY key; the saved
// organization.wireGuardPeers.nodes[].pubkey is the GH CLIENT key.
async function inspectExactOriginalRunClientPeer(token,fetcher,c,nonce,phase,clientKey){
  if(!['before-add','after-add','after-remove'].includes(phase)||
     !canonicalOriginalGHWireGuardPublicKey(clientKey))
    return {status:503,kind:'ZEPHYR_V3_FLY_6PN_ORIGINAL_PEER_CONTEXT_REFUSED'};
  let scope;
  try{scope=exact6PNScope(c,nonce);}
  catch{return {status:503,kind:'ZEPHYR_V3_FLY_6PN_SCOPED_SOURCE_REFUSED'};}
  const org=await queryFly6PNOrgReadOnly(token,fetcher);
  if(org.status!==200)return org;
  const app=await queryFly6PNAppInventoryReadOnly(token,fetcher,scope,'after-create');
  if(app.status!==200)return app;
  const peers=await queryFly6PNPeerInventoryReadOnly(token,fetcher,scope,
    org.private_fly_graphql_org_id,{phase,clientKey});
  if(peers.status!==200)return peers;
  return {status:200,kind:'zephyr-v3-fly-original-client-peer-inventory-readonly-v1',
    phase,exact_owned_app_count:1,
    fly_6pn_org_global_id_crosscheck_verified:true,
    exact_network_foreign_apps_absent:true,
    ...(phase==='after-add'?
      {original_run_client_peer_readback_verified:true}:
      {original_run_client_peer_absent_verified:true})};
}
async function fly(token,fetcher,method,path,body){
  if(method==='POST'&&path.endsWith('/ip_assignments'))
    return allocateExactDirectFlyIPv4(token,fetcher,method,path,body);
  const init={method,redirect:'manual',signal:AbortSignal.timeout(18000),
    headers:{Authorization:token,Accept:'application/json'}};
  if(body!==null){init.headers['Content-Type']='application/json';init.body=JSON.stringify(body);}
  let r;
  try{r=await fetcher(API+path,init);}catch{return {status:null,json:null};}
  if(r.redirected)return {status:null,json:null};
  let val=null;
  if(r.status>=200&&r.status<300){
    try{const raw=await limited(r.body,65536);val=raw?JSON.parse(raw):null;}catch{}
  }
  return {status:r.status,json:safeResult(method,path,val)};
}
export async function handleZephyrV3FlyBroker(request,env,{fetcher=fetch,now=Date.now()}={}){
  let action;
  try{
    const url=new URL(request.url);
    if(!url.pathname.startsWith(PREFIX))return null; // CORTEX unchanged.
    if(url.search||url.hash||request.method!=='POST')return reply(404,'ZEPHYR_V3_BROKER_ROUTE_DENIED');
    action=url.pathname.slice(PREFIX.length);
    if(action!=='capabilities'&&action!=='execute'&&
       action!=='network-readonly'&&action!=='network-inspect'&&
       action!=='peer-inspect')
      return reply(404,'ZEPHYR_V3_BROKER_ROUTE_DENIED');
  }catch{return reply(404,'ZEPHYR_V3_BROKER_ROUTE_DENIED');}
  if(request.headers.get('content-type')?.split(';')[0].trim()!=='application/json')
    return reply(415,'ZEPHYR_V3_BROKER_JSON_ONLY');
  const c=await verify(request.headers.get('authorization'),fetcher,now);
  if(!c)return reply(401,'ZEPHYR_V3_BROKER_OIDC_REJECTED');
  let body;
  try{body=JSON.parse(await limited(request.body,32768));}
  catch{return reply(400,'ZEPHYR_V3_BROKER_BODY_REFUSED');}
  // Phase is the *only* extra field admitted for the fixed, non-mutating
  // original-run inspection. Do not relax the generic execute/capabilities
  // body schema or allow a caller-provided app/network/peer field.
  const scopedAction=action==='network-inspect'||action==='peer-inspect';
  const context=scopedAction&&body&&typeof body==='object'&&
    !Array.isArray(body)?Object.fromEntries(Object.entries(body).filter(
      ([k])=>k!=='phase'&&k!=='client_pubkey')):body;
  if(!contextBody(context,c))return reply(403,'ZEPHYR_V3_BROKER_CONTEXT_REFUSED');
  if(typeof env?.FLY_READONLY_TOKEN!=='string'||
     !env.FLY_READONLY_TOKEN.startsWith('FlyV1 fm2_')||
     env.FLY_READONLY_TOKEN.length<30||env.FLY_READONLY_TOKEN.length>2048)
    return reply(503,'ZEPHYR_V3_BROKER_EXISTING_FLY_CREDENTIAL_UNAVAILABLE');
  if(c.networkReadOnly===true){
    if(action!=='network-readonly')return reply(403,'ZEPHYR_V3_BROKER_READ_ONLY_ACTION_REFUSED');
    if(Object.keys(body).sort().join(',')!=='mode,nonce,runAttempt,runID,sourceSHA')
      return reply(403,'ZEPHYR_V3_BROKER_READ_ONLY_CONTEXT_REFUSED');
    const result=await queryFly6PNOrgReadOnly(env.FLY_READONLY_TOKEN,fetcher);
    if(result.status!==200)return reply(503,result.kind);
    // Main-only OIDC read-only probe checks both complete provider shapes
    // AND absence of the exact *current GH run's* future custom 6PN.
    const scoped=await inspectExactScopedNetwork(
      env.FLY_READONLY_TOKEN,fetcher,c,body.nonce,'before-create',
      result.private_fly_graphql_org_id);
    if(scoped.status!==200)return reply(503,scoped.kind);
    return reply(200,result.kind,{
      sourceSHA:c.sha,runID:c.run,runAttempt:c.attempt,
      fly_paid_plan_flag:result.fly_paid_plan_flag,
      fly_6pn_org_global_id_crosscheck_verified:scoped.fly_6pn_org_global_id_crosscheck_verified,
      fly_6pn_app_inventory_shape_verified:true,
      fly_6pn_peer_inventory_shape_verified:true,
      fly_6pn_original_scope_vacant:true,
      fly_resources_created:false
    });
  }
  if(action==='network-readonly')return reply(403,'ZEPHYR_V3_BROKER_READ_ONLY_ACTION_REFUSED');
  if(action==='network-inspect'){
    // Never use the main-push read-only identity for a paid Fly admission.
    // The *original* manual workflow only, with identical TLS context,
    // is allowed to query original-run 6PN before/after app creation.
    const expected=c.direct===true?
      'cert_b64,key_b64,mode,nonce,phase,runAttempt,runID,sourceSHA':
      'nonce,phase,runAttempt,runID,sourceSHA';
    if(Object.keys(body).sort().join(',')!==expected||
       !['before-create','after-create'].includes(body.phase))
      return reply(403,'ZEPHYR_V3_BROKER_SCOPED_INSPECT_REFUSED');
    // Even manually approved original GH workflows must prove the same
    // exact *personal* GraphQL global organization ID across TWO independent
    // fixed provider queries. No ID, org data or token leaves the broker.
    const org=await queryFly6PNOrgReadOnly(env.FLY_READONLY_TOKEN,fetcher);
    if(org.status!==200)return reply(503,org.kind);
    const proof=await inspectExactScopedNetwork(
      env.FLY_READONLY_TOKEN,fetcher,c,body.nonce,body.phase,
      org.private_fly_graphql_org_id);
    if(proof.status!==200)return reply(503,proof.kind);
    return reply(200,proof.kind,{
      sourceSHA:c.sha,runID:c.run,runAttempt:c.attempt,
      phase:proof.phase,
      exact_owned_app_count:proof.exact_owned_app_count,
      fly_6pn_org_global_id_crosscheck_verified:true,
      exact_network_foreign_apps_absent:true,
      exact_network_wireguard_peers_absent:true
    });
  }
  if(action==='peer-inspect'){
    if(c.networkReadOnly===true)
      return reply(403,'ZEPHYR_V3_BROKER_READ_ONLY_ACTION_REFUSED');
    const expected=c.direct===true?
      'cert_b64,client_pubkey,key_b64,mode,nonce,phase,runAttempt,runID,sourceSHA':
      'client_pubkey,nonce,phase,runAttempt,runID,sourceSHA';
    if(Object.keys(body).sort().join(',')!==expected||
       !['before-add','after-add','after-remove'].includes(body.phase)||
       !canonicalOriginalGHWireGuardPublicKey(body.client_pubkey))
      return reply(403,'ZEPHYR_V3_BROKER_PEER_INSPECT_CONTEXT_REFUSED');
    const proof=await inspectExactOriginalRunClientPeer(
      env.FLY_READONLY_TOKEN,fetcher,c,body.nonce,body.phase,body.client_pubkey);
    if(proof.status!==200)return reply(503,proof.kind);
    // No original client public key, app/peer name, gateway key, private
    // IPv6, org ID, Fly credential or CORTEX record leaves this broker.
    return reply(200,proof.kind,{
      sourceSHA:c.sha,runID:c.run,runAttempt:c.attempt,
      phase:proof.phase,exact_owned_app_count:1,
      fly_6pn_org_global_id_crosscheck_verified:true,
      exact_network_foreign_apps_absent:true,
      ...(proof.phase==='after-add'?
        {original_run_client_peer_readback_verified:true}:
        {original_run_client_peer_absent_verified:true})
    });
  }
  if(action==='capabilities'){
    if(Object.keys(body).sort().join(',')!==(c.direct===true?
      'cert_b64,key_b64,mode,nonce,runAttempt,runID,sourceSHA':'nonce,runAttempt,runID,sourceSHA'))
      return reply(400,'ZEPHYR_V3_BROKER_BAD_CAPABILITY_PAYLOAD');
    return reply(200,'zephyr-v3-fly-existing-token-broker-v1',{
      v3_source_smoke:true,v3_direct_tcp_lab:c.direct===true,fly_api_proxy_ready:true,
      fly_6pn_source_contract_v1_ready:originalRun6PNSourceContractReady(c,body.nonce),
      sourceSHA:c.sha,runID:c.run,runAttempt:c.attempt
    });
  }
  if(Object.keys(body).sort().join(',')!==(c.direct===true?
      'body,cert_b64,key_b64,method,mode,nonce,path,runAttempt,runID,sourceSHA':
      'body,method,nonce,path,runAttempt,runID,sourceSHA')||
     !allowedCommand(body,c))return reply(403,'ZEPHYR_V3_BROKER_FLY_CALL_DENIED');
  // Once the dedicated administrative database is bound, the legacy
  // execute surface must prove exact immutable LEGACY job ownership.
  // Never authorize an absent row or WAN-role parent by name alone.
  // Enabling WAN RPC without the database also fails closed.
  if((env.FLY_V3_DB!==undefined||env.ZEPHYR_V3_FLOOR_PEER_RPC_ENABLED!==undefined)&&
     !await legacyJobAllowsCommand(env.FLY_V3_DB,c,body))
    return reply(403,'ZEPHYR_V3_BROKER_LEGACY_JOB_ROLE_REFUSED');
  const result=await fly(env.FLY_READONLY_TOKEN,fetcher,body.method,body.path,body.body);
  if(!Number.isInteger(result.status)||result.status<200||result.status>599){
    const ipDiagnostic=c.direct===true&&body.method==='POST'&&
      body.path==='/'+appName(c,body.nonce)+'/ip_assignments'&&
      V3_FLY_IP_FAILURE_CLASSES.has(result.safe_failure_class);
    return reply(503,'ZEPHYR_V3_BROKER_PROVIDER_UNVERIFIED',ipDiagnostic?
      {ip_failure_class:result.safe_failure_class,
       ip_provider_http_status:Number.isInteger(result.provider_http_status)?
         result.provider_http_status:null}:{});
  }
  return reply(200,'zephyr-v3-fly-existing-token-broker-result-v1',{
    sourceSHA:c.sha,runID:c.run,runAttempt:c.attempt,
    method:body.method,path:body.path,fly_http_status:result.status,
    fly_result:result.json
  });
}

// Internal provider adapter only. NOT called from any HTTP route.
// The caller must be the authenticated ORIGINAL protected-main workflow
// orchestration, with an exclusive durable lease authority and no other
// writer for this app/peer. The adapter does not authenticate that caller.
// No generic GraphQL, provider token, private key or foreign inventory
// crosses the result boundary. A failed mutation must never be retried
// automatically. An ambiguous add is NOT safe to revoke by assuming
// absence: a delayed provider create could arrive after a removal.
function exactPeerOperationContext(c,nonce,clientKey){
  if(!c||c.direct!==false||c.networkReadOnly!==false||
     !canonicalOriginalGHWireGuardPublicKey(clientKey))
    throw Error('PEER_CONTEXT');
  const plan=exactPrivate6PNPlan({sourceSHA:c.sha,runID:c.run,runAttempt:c.attempt,nonce});
  return {plan,scope:exact6PNScope(c,nonce),identity:Object.freeze({
    sourceSHA:c.sha,runID:c.run,runAttempt:c.attempt,nonce,clientPublicKey:clientKey,
    appName:plan.appName,network:plan.network,peerName:plan.peerName
  })};
}
async function exactPeerGraphQL(token,fetcher,spec){
  // The only callers construct a frozen fixed add/remove spec themselves.
  // Never forward caller-provided GraphQL, organization, network or name.
  const response=await fetcher('https://api.fly.io/graphql',{
    method:'POST',redirect:'manual',signal:AbortSignal.timeout(6000),
    headers:{Authorization:token,Accept:'application/json','Content-Type':'application/json'},
    body:JSON.stringify({query:spec.query,variables:spec.variables})
  });
  if(response.redirected||response.status!==200)throw Error('PEER_MUTATION_UNVERIFIED');
  return JSON.parse(await limited(response.body,8192));
}
const peerResult=(state,extra={})=>Object.freeze({state,...extra,
  actualTunnelVerified:false,executedBFTFinalityVerified:false,mainnetAuthorized:false});
function peerAuthority(lease){
  return lease&&['claimAdd','confirmActive','claimActiveRevoke','confirmRevoked']
    .every(k=>typeof lease[k]==='function');
}
// claimAdd is a trusted one-shot durable CAS from RESERVED to
// ADD_UNCERTAIN, bound to the exact identity. confirmActive verifies
// that same lease revision and records the gateway key after independent
// provider readback. A lost acknowledgement must burn the operation.
// Until that authority is wired to the existing lease and the private
// service-binding caller is authenticated, this function is NOT a route.
export async function executeExactOriginalRunPeerAdd(token,fetcher,c,nonce,clientKey,lease){
  if(!peerAuthority(lease))return peerResult('PEER_LEASE_REQUIRED');
  let claimed=false;
  try{
    const {plan,scope,identity}=exactPeerOperationContext(c,nonce,clientKey);
    const org=await queryFly6PNOrgReadOnly(token,fetcher);
    if(org.status!==200)return peerResult('PEER_PREFLIGHT_REFUSED');
    const app=await queryFly6PNAppInventoryReadOnly(token,fetcher,scope,'after-create');
    if(app.status!==200)return peerResult('PEER_PREFLIGHT_REFUSED');
    const before=await queryFly6PNPeerInventoryReadOnly(token,fetcher,scope,
      org.private_fly_graphql_org_id,{phase:'before-add',clientKey});
    if(before.status!==200)return peerResult('PEER_PREFLIGHT_REFUSED');
    // A thrown/lost claim acknowledgement is uncertain too: never
    // invoke the provider without a positive durable claim.
    claimed=true;
    if(await lease.claimAdd(identity)!==true)return peerResult('PEER_LEASE_REFUSED');
    const packet=await exactPeerGraphQL(token,fetcher,
      exactPrivatePeerMutationSpec(plan,org.private_fly_graphql_org_id,clientKey));
    const params=exactPrivatePeerClientWireGuardParameters(plan,clientKey,packet);
    const appAgain=await queryFly6PNAppInventoryReadOnly(token,fetcher,scope,'after-create');
    if(appAgain.status!==200)return peerResult('PEER_ADD_UNCERTAIN');
    const after=await queryFly6PNPeerInventoryReadOnly(token,fetcher,scope,
      org.private_fly_graphql_org_id,{phase:'after-add',clientKey});
    if(after.status!==200)return peerResult('PEER_ADD_UNCERTAIN');
    if(await lease.confirmActive(identity,params.gatewayWireGuardPublicKey)!==true)
      return peerResult('PEER_ADD_UNCERTAIN');
    // Only the original authenticated runner may receive these public
    // tunnel parameters in a later integration. Never publish artifacts.
    return peerResult('PEER_ACTIVE_CONFIRMED',{parameters:Object.freeze({
      ...params,independentPeerReadbackVerified:true
    })});
  }catch{return peerResult(claimed?'PEER_ADD_UNCERTAIN':'PEER_PREFLIGHT_REFUSED');}
}
// Only a previously positively ACTIVE lease is eligible for this
// one-shot removal path. A separate operator reconciliation procedure
// is needed for uncertain add completion, late create and pending
// remove. No automatic retry or inference from a mutation receipt.
export async function executeExactOriginalRunPeerRemove(token,fetcher,c,nonce,clientKey,lease){
  if(!peerAuthority(lease))return peerResult('PEER_LEASE_REQUIRED');
  let claimed=false;
  try{
    const {plan,scope,identity}=exactPeerOperationContext(c,nonce,clientKey);
    const org=await queryFly6PNOrgReadOnly(token,fetcher);
    if(org.status!==200)return peerResult('PEER_PREFLIGHT_REFUSED');
    const app=await queryFly6PNAppInventoryReadOnly(token,fetcher,scope,'after-create');
    if(app.status!==200)return peerResult('PEER_PREFLIGHT_REFUSED');
    const before=await queryFly6PNPeerInventoryReadOnly(token,fetcher,scope,
      org.private_fly_graphql_org_id,{phase:'after-add',clientKey});
    if(before.status!==200)return peerResult('PEER_PREFLIGHT_REFUSED');
    claimed=true;
    if(await lease.claimActiveRevoke(identity)!==true)return peerResult('PEER_LEASE_REFUSED');
    const packet=await exactPeerGraphQL(token,fetcher,
      exactPrivatePeerRemovalSpec(plan,org.private_fly_graphql_org_id));
    verifyPrivatePeerRemovalReceipt(plan,org.private_fly_graphql_org_id,packet);
    const after=await queryFly6PNPeerInventoryReadOnly(token,fetcher,scope,
      org.private_fly_graphql_org_id,{phase:'after-remove',clientKey});
    if(after.status!==200)return peerResult('PEER_REVOKE_PENDING');
    if(await lease.confirmRevoked(identity)!==true)return peerResult('PEER_REVOKE_PENDING');
    return peerResult('PEER_REVOKED_CONFIRMED',{exactPeerAbsent:true});
  }catch{return peerResult(claimed?'PEER_REVOKE_PENDING':'PEER_PREFLIGHT_REFUSED');}
}

// Distinct, not-yet-deployed protected-main WAN identity. The old
// source/direct/read-only router intentionally still rejects it.
// Use only an independently installed reviewed source pin; the runner
// cannot choose a SHA, provider command, lease database or token.
const FLOOR_PEER_AUD='zephyr-v3-fly-floor-peer-v1';
const FLOOR_PEER_WORKFLOW='the-code-learner/Zephyr-Chain/.github/workflows/v3-fly-floor-wan.yml@refs/heads/main';
const LEGACY_WORKFLOW='the-code-learner/Zephyr-Chain/.github/workflows/v3-fly-machine-source.yml@refs/heads/main';
function floorPeerClaimsAllowed(c,now){
  return c?.aud===FLOOR_PEER_AUD&&c.workflow_ref===FLOOR_PEER_WORKFLOW&&
    claimsAllowed({...c,aud:AUDIENCE,workflow_ref:LEGACY_WORKFLOW},now);
}
// Separate internal RPC-shaped function. Not attached to the existing
// HTTP handler. A deployment must export this ONLY through a dedicated
// named private service binding (and audit callers/bindings). A URL,
// Host, header or caller-provided boolean is never an origin credential.
// The existing controller and broker default HTTP routes stay unchanged.
export function createResearchOnlyPrivateFloorPeerOrchestration({
  db,token,independentlyReviewedSource,fetcher=fetch,clock=Date.now
}={}){
  if(typeof db?.prepare!=='function'||typeof token!=='string'||
     !token.startsWith('FlyV1 fm2_')||token.length<30||token.length>2048||
     !SHA.test(independentlyReviewedSource||'')||independentlyReviewedSource==='0'.repeat(40)||
     typeof fetcher!=='function'||typeof clock!=='function')
    throw Error('PRIVATE_FLOOR_PEER_CONFIGURATION_REQUIRED');
  return async function managePeer(authorization,body){
    const denied=()=>peerResult('PEER_RPC_REFUSED');
    try{
      if(!body||typeof body!=='object'||Array.isArray(body)||
         Object.keys(body).sort().join(',')!=='client_pubkey,nonce,operation,runAttempt,runID,sourceSHA'||
         !['add','remove','reconcile-remove'].includes(body.operation)||!canonicalOriginalGHWireGuardPublicKey(body.client_pubkey)||
         body.sourceSHA!==independentlyReviewedSource)
        return denied();
      const c=await verify(authorization,fetcher,clock(),floorPeerClaimsAllowed);
      if(!c||!contextBody(body,c)||c.direct||c.networkReadOnly||
         c.sha!==independentlyReviewedSource)return denied();
      const live=()=>Number.isSafeInteger(c.expiresAtUnix)&&clock()<c.expiresAtUnix*1000;
      if(!live())return denied();
      const {identity}=exactPeerOperationContext(c,body.nonce,body.client_pubkey);
      const authority=createOriginalRunPeerLeaseAuthority(db,identity,{clock});
      if(body.operation==='reconcile-remove'){
        // No provider mutation here. Observe a pre-existing, positively
        // ACTIVE-origin revocation fence BEFORE the complete readback.
        // An ambiguous add can complete late and is never eligible.
        if(!await authority.inspectActiveRevocation(identity)||!live())
          return peerResult('PEER_RECONCILIATION_REFUSED');
        const {scope}=exactPeerOperationContext(c,body.nonce,body.client_pubkey);
        const org=await queryFly6PNOrgReadOnly(token,fetcher);
        if(org.status!==200)return peerResult('PEER_REVOKE_PENDING');
        const app=await queryFly6PNAppInventoryReadOnly(token,fetcher,scope,'after-create');
        if(app.status!==200)return peerResult('PEER_REVOKE_PENDING');
        const after=await queryFly6PNPeerInventoryReadOnly(token,fetcher,scope,
          org.private_fly_graphql_org_id,{phase:'after-remove',clientKey:body.client_pubkey});
        if(after.status!==200||!live())return peerResult('PEER_REVOKE_PENDING');
        if(!await authority.confirmReconciledActiveRevocation(identity))
          return peerResult('PEER_REVOKE_PENDING');
        return peerResult('PEER_REVOKED_CONFIRMED',{exactPeerAbsent:true,reconciledReadOnly:true});
      }
      // Reserve ONLY after provider read-only preflight reaches claimAdd.
      // No automatic re-reservation/retry after an uncertain SQL result.
      const fenced=Object.freeze({
        async claimAdd(i){
          if(!live()||!await reserveOriginalRunPeerLease(db,i,{clock})||!live())return false;
          return await authority.claimAdd(i)&&live();
        },
        async confirmActive(i,gateway){return authority.confirmActive(i,gateway);},
        async claimActiveRevoke(i){return live()&&await authority.claimActiveRevoke(i)&&live();},
        async confirmRevoked(i){return authority.confirmRevoked(i);}
      });
      const result=body.operation==='add'?
        await executeExactOriginalRunPeerAdd(token,fetcher,c,body.nonce,body.client_pubkey,fenced):
        await executeExactOriginalRunPeerRemove(token,fetcher,c,body.nonce,body.client_pubkey,fenced);
      // A late successful add is retained ACTIVE for subsequent explicit
      // revocation, but no parameters may be returned on an expired JWT.
      if(result.state==='PEER_ACTIVE_CONFIRMED'&&!live())
        return peerResult('PEER_ACTIVE_RESPONSE_EXPIRED');
      return result;
    }catch{return denied();}
  };
}

async function legacyJobAllowsCommand(db,c,body){
  try{
    if(typeof db?.prepare!=='function')return false;
    const id=c.run+'-'+c.attempt+'-'+body.nonce.slice(0,16);
    const row=await db.prepare("SELECT lab_role,state FROM zephyr_v3_fly_jobs WHERE id=? AND source_sha=? AND run_id=? AND attempt=? AND nonce=? AND app_name=?")
      .bind(id,c.sha,c.run,c.attempt,body.nonce,appName(c,body.nonce)).first();
    if(row?.lab_role!=='legacy-source')return false;
    if(body.method==='GET')return ['APP_CREATED','RUNNING','CLEANUP_PENDING','CLEANED'].includes(row.state);
    if(body.method==='DELETE')return row.state==='CLEANUP_PENDING';
    if(body.method==='POST'&&body.path==='')return row.state==='CREATING_APP';
    return body.method==='POST'&&row.state==='APP_CREATED';
  }catch{return false;}
}

// Separate private launch RPC. Not an HTTP route. Only this invocation
// can create its exact app/Machine after a positive exclusive SQL claim.
// No automatic retry, adoption of an existing Machine or cleanup.
function sameCanonicalValue(a,b){
  if(a===b)return true;
  if(!a||!b||typeof a!=='object'||typeof b!=='object'||Array.isArray(a)!==Array.isArray(b))return false;
  const keys=Object.keys(a).sort(),other=Object.keys(b).sort();
  return keys.length===other.length&&keys.every((k,i)=>k===other[i]&&sameCanonicalValue(a[k],b[k]));
}
function exactWanMachineReadback(m,id,expected){
  if(!m||m.id!==id||m.name!==expected.name||m.region!==expected.region||
     !['created','starting','started'].includes(m.state)||!m.config||
     typeof m.config!=='object'||Array.isArray(m.config))return false;
  // Only documented harmless omissions from the requested config.
  // Unknown provider normalization must be reviewed, not ignored.
  const actual={...m.config};
  if(actual.auto_destroy===undefined)actual.auto_destroy=false;
  if(actual.services===undefined)actual.services=[];
  return sameCanonicalValue(actual,expected.config);
}
async function wanRest(token,fetcher,method,path,body){
  const init={method,redirect:'manual',signal:AbortSignal.timeout(18000),
    headers:{Authorization:token,Accept:'application/json'}};
  if(body!==null){init.headers['Content-Type']='application/json';init.body=JSON.stringify(body);}
  const r=await fetcher(API+path,init);
  if(r.redirected)throw Error('WAN_PROVIDER_REDIRECT');
  let packet=null;
  if(r.status>=200&&r.status<300)packet=JSON.parse(await limited(r.body,262144));
  return {status:r.status,packet};
}
export function createResearchOnlyPrivateWanFloorLauncher({
  db,token,independentlyReviewedSource,independentlyReviewedMaterialDigest,fetcher=fetch,clock=Date.now
}={}){
  if(typeof db?.prepare!=='function'||typeof token!=='string'||
     !token.startsWith('FlyV1 fm2_')||token.length<30||token.length>2048||
     !SHA.test(independentlyReviewedSource||'')||independentlyReviewedSource==='0'.repeat(40)||
     !/^[a-f0-9]{64}$/.test(independentlyReviewedMaterialDigest||'')||
     typeof fetcher!=='function'||typeof clock!=='function')
    throw Error('WAN_LAUNCH_CONFIGURATION_REQUIRED');
  return async function launch(authorization,body){
    let claimed=false,reason='CLAIM_UNVERIFIED';
    // Finite diagnostic only; no provider identifiers, response body,
    // error text, token, or successful operation can be inferred from it.
    const uncertain=()=>peerResult('WAN_LAUNCH_UNCERTAIN',{reason});
    const refused=()=>peerResult('WAN_LAUNCH_REFUSED');
    try{
      if(!body||typeof body!=='object'||Array.isArray(body)||
         Object.keys(body).sort().join(',')!=='material,nonce,runAttempt,runID,sourceSHA'||
         body.sourceSHA!==independentlyReviewedSource)return refused();
      const c=await verify(authorization,fetcher,clock(),floorPeerClaimsAllowed);
      if(!c||!contextBody(body,c)||c.sha!==independentlyReviewedSource)return refused();
      const context={sourceSHA:c.sha,runID:c.run,runAttempt:c.attempt,nonce:body.nonce};
      const plan=exactPrivate6PNPlan(context);
      const payload=await exactWanFloorMachinePayload(context,body.material,{
        sourceSHA:independentlyReviewedSource,materialDigest:independentlyReviewedMaterialDigest});
      const start=clock(),deadline=start+720000;
      const live=()=>Number.isSafeInteger(c.expiresAtUnix)&&clock()<c.expiresAtUnix*1000&&clock()<deadline;
      if(!Number.isSafeInteger(start)||start<=0||!live())return refused();
      const org=await queryFly6PNOrgReadOnly(token,fetcher);
      if(org.status!==200)return refused();
      if((await inspectExactScopedNetwork(token,fetcher,c,body.nonce,'before-create',org.private_fly_graphql_org_id)).status!==200||!live())
        return refused();
      const id=c.run+'-'+c.attempt+'-'+body.nonce.slice(0,16);
      const identity=[id,c.sha,c.run,c.attempt,body.nonce,plan.appName];
      async function change(sql,args){
        const result=await db.prepare(sql).bind(...args).run();
        return result?.success===true&&result?.meta?.changes===1;
      }
      const where=" WHERE id=? AND source_sha=? AND run_id=? AND attempt=? AND nonce=? AND app_name=? AND lab_role='wan-floor'";
      // Existing global active-job UNIQUE index protects the organization.
      // Loss of the INSERT acknowledgement permits no provider mutation.
      claimed=true;
      if(!await change("INSERT INTO zephyr_v3_fly_jobs (id,source_sha,run_id,attempt,nonce,app_name,lab_role,state,created_ms,deadline_ms) VALUES (?,?,?,?,?,?,'wan-floor','CREATING_APP',?,?)",
        [...identity,start,deadline])||!live())return uncertain();
      reason='APP_CREATE_REQUEST_UNVERIFIED';
      const created=await wanRest(token,fetcher,'POST','',exactPrivateAppCreateBody(plan));
      // Fly documents HTTP 201 {id,created_at}. The Apps API guide also
      // shows an opaque internal ID distinct from the requested name.
      // Accept that variant only when the exact subsequent GET binds
      // that same ID to the requested name and verified organization.
      // Never accept generic success or a contradictory name.
      const receipt=created.packet;
      reason='APP_CREATE_HTTP_UNVERIFIED';
      if(created.status!==201)return uncertain();
      reason='APP_CREATE_RECEIPT_SHAPE';
      if(!receipt||typeof receipt!=='object'||Array.isArray(receipt))return uncertain();
      reason=Object.hasOwn(receipt,'id')?'APP_CREATE_ID_OTHER':'APP_CREATE_ID_MISSING';
      const namedReceipt=receipt.id===plan.appName;
      if(!namedReceipt&&(typeof receipt.id!=='string'||! /^[a-z0-9]{15,32}$/.test(receipt.id)))return uncertain();
      reason=!Object.hasOwn(receipt,'created_at')?'APP_CREATE_TIMESTAMP_MISSING':
        typeof receipt.created_at==='string'?'APP_CREATE_TIMESTAMP_STRING':'APP_CREATE_TIMESTAMP_OTHER';
      if(!Number.isSafeInteger(receipt.created_at)||receipt.created_at<=0)return uncertain();
      reason='APP_CREATE_NAME_CONFLICT';
      if(Object.hasOwn(receipt,'name')&&receipt.name!==plan.appName)return uncertain();
      // Confirm the exact app in a separate read before proceeding. Its
      // private network is independently checked by the full inventory.
      reason='APP_READBACK_UNVERIFIED';
      const appReadback=await wanRest(token,fetcher,'GET','/'+plan.appName,null);
      if(appReadback.status!==200||appReadback.packet?.name!==plan.appName)return uncertain();
      // An opaque receipt is not a name and cannot authorize a different
      // app. Missing or contradictory GET IDs fail before any Machine POST.
      if(!namedReceipt&&appReadback.packet.id!==receipt.id)return uncertain();
      reason='APP_ORG_UNVERIFIED';
      if(!await exactAppOrganizationVerified(appReadback.packet,plan,org.private_fly_graphql_org_id,token,fetcher))return uncertain();
      reason='APP_NETWORK_UNVERIFIED';
      if(Object.hasOwn(appReadback.packet,'network')&&appReadback.packet.network!==plan.network)return uncertain();
      // Independent complete app/peer inventory, not merely a creation receipt.
      reason='APP_SCOPED_INVENTORY_UNVERIFIED';
      if((await inspectExactScopedNetwork(token,fetcher,c,body.nonce,'after-create',org.private_fly_graphql_org_id)).status!==200)
        return uncertain();
      reason='APP_CAS_UNVERIFIED';
      if(!await change("UPDATE zephyr_v3_fly_jobs SET state='APP_CREATED',create_app_http=201,checked_ms=?"+where+" AND state='CREATING_APP'",
        [clock(),...identity])||!live())return uncertain();
      // Only this positively acknowledged original claim may reach POST.
      const base='/'+plan.appName+'/machines';
      reason='MACHINE_CREATE_UNVERIFIED';
      const machine=await wanRest(token,fetcher,'POST',base,payload);
      const mid=machine.packet?.id;
      if(![200,201].includes(machine.status)||!MID.test(mid||''))return uncertain();
      reason='MACHINE_READBACK_UNVERIFIED';
      const saved=await wanRest(token,fetcher,'GET',base+'/'+mid,null);
      if(saved.status!==200||!exactWanMachineReadback(saved.packet,mid,payload))return uncertain();
      reason='MACHINE_SCOPED_INVENTORY_UNVERIFIED';
      if((await inspectExactScopedNetwork(token,fetcher,c,body.nonce,'after-create',org.private_fly_graphql_org_id)).status!==200)
        return uncertain();
      // This is a provider/configuration observation only, NOT guest
      // readiness, authenticated responder identity or an actual tunnel.
      reason='MACHINE_CAS_UNVERIFIED';
      if(!await change("UPDATE zephyr_v3_fly_jobs SET state='RUNNING',machine_id=?,create_machine_http=?,machine_state=?,checked_ms=?"+where+" AND state='APP_CREATED' AND create_app_http=201",
        [mid,machine.status,saved.packet.state,clock(),...identity]))return uncertain();
      if(!live())return peerResult('WAN_MACHINE_CONFIRMED_RESPONSE_EXPIRED');
      return peerResult('WAN_MACHINE_CONFIG_CONFIRMED',{machineCreatedVerified:true,guestReadyVerified:false});
    }catch{return claimed?uncertain():refused();}
  };
}

// Cleanup deliberately admits only a positively confirmed RUNNING parent
// or a pre-existing CLEANUP_PENDING fence. APP_CREATED can still have an
// in-flight Machine create; CREATING_APP can have a delayed app create.
// Neither can be safely adopted or cleaned by this operation.
export function createResearchOnlyPrivateWanFloorCleanup({
  db,token,independentlyReviewedSource,fetcher=fetch,clock=Date.now
}={}){
  if(typeof db?.prepare!=='function'||typeof token!=='string'||
     !token.startsWith('FlyV1 fm2_')||token.length<30||token.length>2048||
     !SHA.test(independentlyReviewedSource||'')||independentlyReviewedSource==='0'.repeat(40)||
     typeof fetcher!=='function'||typeof clock!=='function')
    throw Error('WAN_CLEANUP_CONFIGURATION_REQUIRED');
  return async function cleanup(authorization,body){
    const refused=()=>peerResult('WAN_CLEANUP_REFUSED');
    const pending=()=>peerResult('WAN_CLEANUP_PENDING');
    let claimed=false;
    try{
      if(!body||typeof body!=='object'||Array.isArray(body)||
         Object.keys(body).sort().join(',')!=='nonce,operation,runAttempt,runID,sourceSHA'||
         !['cleanup','reconcile-cleanup'].includes(body.operation)||
         body.sourceSHA!==independentlyReviewedSource)return refused();
      const c=await verify(authorization,fetcher,clock(),floorPeerClaimsAllowed);
      if(!c||!contextBody(body,c)||c.sha!==independentlyReviewedSource)return refused();
      const live=()=>Number.isSafeInteger(c.expiresAtUnix)&&clock()<c.expiresAtUnix*1000;
      if(!live())return refused();
      const scope=exact6PNScope(c,body.nonce),id=c.run+'-'+c.attempt+'-'+body.nonce.slice(0,16);
      const identity=[id,c.sha,c.run,c.attempt,body.nonce,scope.app];
      const where=" WHERE id=? AND source_sha=? AND run_id=? AND attempt=? AND nonce=? AND app_name=? AND lab_role='wan-floor' AND create_app_http=201 AND create_machine_http IN (200,201)";
      const noPeer=" AND NOT EXISTS (SELECT 1 FROM zephyr_v3_fly_wg_peer_leases l WHERE l.app_job_id=zephyr_v3_fly_jobs.id AND l.state!='REVOKED')";
      // Pin the nullable original client identity too. A lease could
      // have been reserved AND revoked after our initial read; its new
      // client key was not part of the complete absence observation.
      const samePeer=" AND (SELECT client_pubkey FROM zephyr_v3_fly_wg_peer_leases l WHERE l.app_job_id=zephyr_v3_fly_jobs.id) IS ?";
      const job=await db.prepare("SELECT lab_role,state,machine_id,(SELECT client_pubkey FROM zephyr_v3_fly_wg_peer_leases l WHERE l.app_job_id=zephyr_v3_fly_jobs.id) AS client_pubkey FROM zephyr_v3_fly_jobs"+where+noPeer)
        .bind(...identity).first();
      if(job?.lab_role!=='wan-floor'||!MID.test(job.machine_id||'')||
         !(job.client_pubkey===null||canonicalOriginalGHWireGuardPublicKey(job.client_pubkey)))return refused();
      const reconcile=body.operation==='reconcile-cleanup';
      if(reconcile?!['CLEANUP_PENDING','CLEANED'].includes(job.state):job.state!=='RUNNING')return refused();
      async function change(sql,args){
        const result=await db.prepare(sql).bind(...args).run();
        return result?.success===true&&result?.meta?.changes===1;
      }
      const org=await queryFly6PNOrgReadOnly(token,fetcher);
      if(org.status!==200)return refused();
      const target=job.client_pubkey===null?null:{phase:'after-remove',clientKey:job.client_pubkey};
      async function inventory(phase){
        const app=await queryFly6PNAppInventoryReadOnly(token,fetcher,scope,phase);
        if(app.status!==200)return false;
        const peers=await queryFly6PNPeerInventoryReadOnly(token,fetcher,scope,org.private_fly_graphql_org_id,target);
        return peers.status===200;
      }
      const base='/'+scope.app;
      if(!reconcile){
        if(!await inventory('after-create'))return refused();
        // Refuse to force-delete an app containing any other Machine,
        // even on the correct network. Trust assumes a sole app writer.
        const listed=await wanRest(token,fetcher,'GET',base+'/machines',null);
        if(listed.status!==200||!Array.isArray(listed.packet)||listed.packet.length!==1||
           listed.packet[0]?.id!==job.machine_id||!live())return refused();
        claimed=true;
        // Atomic state transition competes with lease reservation. A
        // non-revoked lease blocks cleanup; a committed cleanup fence
        // blocks a new lease from being reserved. No retry on lost ack.
        if(!await change("UPDATE zephyr_v3_fly_jobs SET state='CLEANUP_PENDING',checked_ms=?"+where+
          " AND state='RUNNING' AND machine_id=?"+noPeer+samePeer,[clock(),...identity,job.machine_id,job.client_pubkey])||!live())return pending();
        const del=await fetcher(API+base+'?force=true',{method:'DELETE',redirect:'manual',
          signal:AbortSignal.timeout(18000),headers:{Authorization:token,Accept:'application/json'}});
        if(del.redirected)return pending();
        // The DELETE response, including success, never proves absence.
        // Consume no provider body and never retry a DELETE.
        try{await del.body?.cancel();}catch{}
      }else claimed=true;
      const check=await wanRest(token,fetcher,'GET',base,null);
      if(check.status!==404||!await inventory('before-create')||!live())return pending();
      if(job.state!=='CLEANED'&&!await change("UPDATE zephyr_v3_fly_jobs SET state='CLEANED',cleanup_http=404,checked_ms=?"+where+
        " AND state='CLEANUP_PENDING' AND machine_id=?"+noPeer+samePeer,[clock(),...identity,job.machine_id,job.client_pubkey]))return pending();
      return peerResult('WAN_CLEANED_CONFIRMED',{appDeletedVerified:true,exactPeerAbsent:true,reconciledReadOnly:reconcile});
    }catch{return claimed?pending():refused();}
  };
}

// Operator-only recovery of an EXPIRED, independently pinned original run.
// No original JWT or caller-selected target is accepted here. The separate
// operator service binding must never be granted to the GH-facing controller.
// Provider reads only: no POST app/Machine, peer mutation or DELETE. An
// uncertain create may complete late, so absence never releases that fence.
export function createResearchOnlyPrivateWanFloorOperatorRecovery({
  db,token,independentlyPinnedContext,fetcher=fetch,clock=Date.now
}={}){
  if(typeof db?.prepare!=='function'||typeof token!=='string'||
     !token.startsWith('FlyV1 fm2_')||token.length<30||token.length>2048||
     typeof fetcher!=='function'||typeof clock!=='function')
    throw Error('WAN_OPERATOR_CONFIGURATION_REQUIRED');
  const plan=exactPrivate6PNPlan(independentlyPinnedContext);
  if(plan.sourceSHA==='0'.repeat(40))throw Error('WAN_OPERATOR_CONFIGURATION_REQUIRED');
  const scope=Object.freeze({app:plan.appName,network:plan.network,peer:plan.peerName});
  const identity=Object.freeze([plan.runID+'-'+plan.runAttempt+'-'+plan.nonce.slice(0,16),
    plan.sourceSHA,plan.runID,plan.runAttempt,plan.nonce,scope.app]);
  const where=" WHERE id=? AND source_sha=? AND run_id=? AND attempt=? AND nonce=? AND app_name=? AND lab_role='wan-floor'";
  const noPeer=" AND NOT EXISTS (SELECT 1 FROM zephyr_v3_fly_wg_peer_leases l WHERE l.app_job_id=zephyr_v3_fly_jobs.id AND l.state!='REVOKED')";
  const client="(SELECT client_pubkey FROM zephyr_v3_fly_wg_peer_leases l WHERE l.app_job_id=zephyr_v3_fly_jobs.id)";
  const confirmed=" AND create_app_http=201 AND create_machine_http IN (200,201)";
  return async function recover(...args){
    const refused=()=>peerResult('WAN_OPERATOR_REFUSED');
    const unresolved=()=>peerResult('WAN_OPERATOR_UNVERIFIED');
    try{
      if(args.length!==0)return refused();
      const start=clock();
      if(!Number.isSafeInteger(start)||start<=0)return refused();
      const read=()=>db.prepare("SELECT lab_role,state,machine_id,"+client+" AS client_pubkey FROM zephyr_v3_fly_jobs"+where+
        " AND deadline_ms<=? AND (state IN ('CREATING_APP','CREATE_APP_UNCERTAIN','APP_CREATED','RUNNING') OR (state='CLEANUP_PENDING'"+confirmed+"))"+noPeer)
        .bind(...identity,start).first();
      const job=await read();
      if(job?.lab_role!=='wan-floor'||!(job.machine_id===null||MID.test(job.machine_id||''))||
         !(job.client_pubkey===null||canonicalOriginalGHWireGuardPublicKey(job.client_pubkey))||
         (job.state==='CLEANUP_PENDING'&&!MID.test(job.machine_id||'')))return refused();
      const org=await queryFly6PNOrgReadOnly(token,fetcher);
      if(org.status!==200)return unresolved();
      const exact=await wanRest(token,fetcher,'GET','/'+scope.app,null);
      const absent=exact.status===404;
      if(!absent&&(exact.status!==200||exact.packet?.name!==scope.app))return unresolved();
      const app=await queryFly6PNAppInventoryReadOnly(token,fetcher,scope,absent?'before-create':'after-create');
      if(app.status!==200)return unresolved();
      const target=job.client_pubkey===null?null:{phase:'after-remove',clientKey:job.client_pubkey};
      const peers=await queryFly6PNPeerInventoryReadOnly(token,fetcher,scope,org.private_fly_graphql_org_id,target);
      if(peers.status!==200)return unresolved();
      // A stale/concurrent SQL observation cannot authorize a transition.
      const current=await read(),end=clock();
      if(!current||current.lab_role!==job.lab_role||current.state!==job.state||
         current.machine_id!==job.machine_id||current.client_pubkey!==job.client_pubkey||
         !Number.isSafeInteger(end)||end<start)return unresolved();
      if(!absent)return peerResult('WAN_OPERATOR_APP_PRESENT_UNRESOLVED');
      if(job.state!=='CLEANUP_PENDING')return peerResult('WAN_OPERATOR_ABSENCE_UNRESOLVED');
      // Only a positively confirmed original launch with a PRE-EXISTING
      // cleanup fence can release the active-job index. No new mutation
      // claim, no adoption, no release of ambiguous creation or RUNNING.
      const result=await db.prepare("UPDATE zephyr_v3_fly_jobs SET state='CLEANED',cleanup_http=404,checked_ms=?"+where+confirmed+
        " AND state='CLEANUP_PENDING' AND deadline_ms<=? AND machine_id=? AND "+client+" IS ?"+
        " AND (checked_ms IS NULL OR checked_ms<=?)"+noPeer)
        .bind(end,...identity,start,job.machine_id,job.client_pubkey,end).run();
      if(result?.success!==true||result?.meta?.changes!==1)return unresolved();
      return peerResult('WAN_OPERATOR_CLEANED_CONFIRMED',{appDeletedVerified:true,exactPeerAbsent:true,reconciledReadOnly:true});
    }catch{return unresolved();}
  };
}

// Operator-only public identity observation. This is a fixed provider exec
// (not a general read-only API capability); never pass it to the GH controller.
// The provider authenticates the machine observation, not physical custody
// or genuine guest readiness. Offline ML-DSA issuance remains separate.
function wanPublicIdentityPacket(packet,privateIP){
  if(!packet||Object.keys(packet).sort().join(',')!=='exit_code,exit_signal,stderr,stdout'||
     packet.exit_code!==0||packet.exit_signal!==0||packet.stderr!==''||
     typeof packet.stdout!=='string'||packet.stdout.length>12000)throw Error('WAN_EXEC_UNVERIFIED');
  const p=JSON.parse(packet.stdout);
  if(!p||Object.keys(p).sort().join(',')!=='address,certificatePEMB64,responderPublicB64'||
     p.address!=='['+privateIP+']:19473')throw Error('WAN_PUBLIC_IDENTITY_SCOPE');
  const checked=(s,max,exact)=>{
    if(typeof s!=='string'||s.length>max||!/^[A-Za-z0-9+/]+={0,2}$/.test(s))throw Error('WAN_PUBLIC_IDENTITY_SHAPE');
    const raw=atob(s);
    if(btoa(raw)!==s||(exact!==undefined&&raw.length!==exact))throw Error('WAN_PUBLIC_IDENTITY_SHAPE');
    return raw;
  };
  // Match the exact guest snapshot encoding; JSON.parse alone collapses
  // duplicate fields and would otherwise admit a different wire packet.
  if(packet.stdout!==JSON.stringify({address:p.address,responderPublicB64:p.responderPublicB64,certificatePEMB64:p.certificatePEMB64})+'\n')
    throw Error('WAN_PUBLIC_IDENTITY_NONCANONICAL');
  checked(p.responderPublicB64,2604,1952);
  const pem=checked(p.certificatePEMB64,10000);
  if(!/^-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\r?\n?$/.test(pem))
    throw Error('WAN_CERTIFICATE_SHAPE');
  return p;
}
export function createResearchOnlyPrivateWanFloorOperatorIdentity({
  db,token,independentlyPinnedContext,independentlyReviewedMaterialDigest,fetcher=fetch,clock=Date.now
}={}){
  if(typeof db?.prepare!=='function'||typeof token!=='string'||!token.startsWith('FlyV1 fm2_')||
     token.length<30||token.length>2048||! /^[a-f0-9]{64}$/.test(independentlyReviewedMaterialDigest||'')||
     typeof fetcher!=='function'||typeof clock!=='function')throw Error('WAN_OPERATOR_CONFIGURATION_REQUIRED');
  const plan=exactPrivate6PNPlan(independentlyPinnedContext);
  if(plan.sourceSHA==='0'.repeat(40))throw Error('WAN_OPERATOR_CONFIGURATION_REQUIRED');
  const scope={app:plan.appName,network:plan.network,peer:plan.peerName};
  const identity=[plan.runID+'-'+plan.runAttempt+'-'+plan.nonce.slice(0,16),plan.sourceSHA,plan.runID,plan.runAttempt,plan.nonce,scope.app];
  return async function observe(...args){
    const refused=()=>peerResult('WAN_OPERATOR_IDENTITY_REFUSED');
    const uncertain=()=>peerResult('WAN_OPERATOR_IDENTITY_UNVERIFIED');
    try{
      if(args.length!==0)return refused();
      const start=clock();
      if(!Number.isSafeInteger(start)||start<=0)return refused();
      const read=()=>db.prepare("SELECT lab_role,state,machine_id,NULL AS client_pubkey FROM zephyr_v3_fly_jobs WHERE id=? AND source_sha=? AND run_id=? AND attempt=? AND nonce=? AND app_name=? AND lab_role='wan-floor' AND state='RUNNING' AND create_app_http=201 AND create_machine_http IN (200,201) AND deadline_ms>? AND NOT EXISTS (SELECT 1 FROM zephyr_v3_fly_wg_peer_leases l WHERE l.app_job_id=zephyr_v3_fly_jobs.id)")
        .bind(...identity,clock()).first();
      const job=await read();
      if(job?.lab_role!=='wan-floor'||job.state!=='RUNNING'||!MID.test(job.machine_id||''))return refused();
      const org=await queryFly6PNOrgReadOnly(token,fetcher);
      if(org.status!==200)return uncertain();
      const inventory=()=>inspectExactScopedNetwork(token,fetcher,{sha:plan.sourceSHA,run:plan.runID,attempt:plan.runAttempt},plan.nonce,'after-create',org.private_fly_graphql_org_id);
      if((await inventory()).status!==200)return uncertain();
      const path='/'+scope.app+'/machines',machinePath=path+'/'+job.machine_id;
      const list=await wanRest(token,fetcher,'GET',path,null);
      if(list.status!==200||!Array.isArray(list.packet)||list.packet.length!==1||list.packet[0]?.id!==job.machine_id)return uncertain();
      const first=await wanRest(token,fetcher,'GET',machinePath,null);
      const m=first.packet,ip=m?.private_ip,instance=m?.instance_id;
      if(first.status!==200||m?.state!=='started'||typeof ip!=='string'||ip.length>45||!/^fdaa:[a-f0-9:]+$/.test(ip)||
         !/^[0-9A-Z]{26}$/.test(instance||'')||new URL('http://['+ip+']/').hostname.length<7)return uncertain();
      const env=m.config?.env;
      const material={initialB64:env?.ZEPHYR_WAN_INITIAL_B64,historyB64:env?.ZEPHYR_WAN_HISTORY_B64,clientPublicB64:env?.ZEPHYR_WAN_CLIENT_PUBLIC_B64};
      const expected=await exactWanFloorMachinePayload(independentlyPinnedContext,material,{sourceSHA:plan.sourceSHA,materialDigest:independentlyReviewedMaterialDigest});
      const current=await read();
      if(!exactWanMachineReadback(m,job.machine_id,expected)||current?.machine_id!==job.machine_id||current?.state!=='RUNNING'||clock()<start)return uncertain();
      // Explicit argv only; fixed public file, no shell, stdin, secret,
      // caller path, arbitrary command, provider mutation retry or fallback.
      const observed=await wanRest(token,fetcher,'POST',machinePath+'/exec',{command:['/bin/cat','/tmp/zephyr-floor-state/public-enrollment.json'],timeout:6});
      if(observed.status!==200)return uncertain();
      const p=wanPublicIdentityPacket(observed.packet,ip);
      const second=await wanRest(token,fetcher,'GET',machinePath,null);
      if(second.status!==200||second.packet?.state!=='started'||second.packet?.instance_id!==instance||second.packet?.private_ip!==ip||
         !exactWanMachineReadback(second.packet,job.machine_id,expected)||(await inventory()).status!==200)return uncertain();
      const end=await read();
      if(end?.machine_id!==job.machine_id||end?.state!=='RUNNING'||clock()<start)return uncertain();
      return peerResult('WAN_OPERATOR_PUBLIC_IDENTITY_OBSERVED',{providerScopedPublicObservation:true,guestReadyVerified:false,
        scope:{SourceSHA:plan.sourceSHA,RunID:plan.runID,RunAttempt:plan.runAttempt,Nonce:plan.nonce,Address:p.address},
        responderPublicB64:p.responderPublicB64,certificatePEMB64:p.certificatePEMB64});
    }catch{return uncertain();}
  };
}

// Operator-only inspection of a potentially ambiguous original floor
// creation. This path is read-only even before expiry. Absence is a
// snapshot, not proof that an in-flight create cannot complete later.
export function createResearchOnlyPrivateWanFloorIncidentInspection({
  db,token,independentlyPinnedContext,fetcher=fetch,clock=Date.now
}={}){
  if(typeof db?.prepare!=='function'||typeof token!=='string'||
     !token.startsWith('FlyV1 fm2_')||token.length<30||token.length>2048||
     typeof fetcher!=='function'||typeof clock!=='function')
    throw Error('WAN_INCIDENT_CONFIGURATION_REQUIRED');
  const plan=exactPrivate6PNPlan(independentlyPinnedContext);
  if(plan.sourceSHA==='0'.repeat(40))throw Error('WAN_INCIDENT_CONFIGURATION_REQUIRED');
  const scope={app:plan.appName,network:plan.network,peer:plan.peerName};
  const identity=[plan.runID+'-'+plan.runAttempt+'-'+plan.nonce.slice(0,16),
    plan.sourceSHA,plan.runID,plan.runAttempt,plan.nonce,scope.app];
  const refused=()=>peerResult('WAN_INCIDENT_INSPECTION_REFUSED');
  const unresolved=()=>peerResult('WAN_INCIDENT_INSPECTION_UNVERIFIED');
  const read=()=>db.prepare("SELECT lab_role,state,machine_id,NULL AS client_pubkey FROM zephyr_v3_fly_jobs WHERE id=? AND source_sha=? AND run_id=? AND attempt=? AND nonce=? AND app_name=? AND lab_role='wan-floor' AND state IN ('CREATING_APP','CREATE_APP_UNCERTAIN','APP_CREATED','RUNNING','CLEANUP_PENDING') AND NOT EXISTS (SELECT 1 FROM zephyr_v3_fly_wg_peer_leases l WHERE l.app_job_id=zephyr_v3_fly_jobs.id)")
    .bind(...identity).first();
  return async function inspect(...args){
    try{
      if(args.length!==0)return refused();
      const start=clock();
      if(!Number.isSafeInteger(start)||start<=0)return refused();
      const job=await read();
      if(job?.lab_role!=='wan-floor'||!['CREATING_APP','CREATE_APP_UNCERTAIN','APP_CREATED','RUNNING','CLEANUP_PENDING'].includes(job.state)||
         !(job.machine_id===null||MID.test(job.machine_id||'')))return refused();
      const org=await queryFly6PNOrgReadOnly(token,fetcher);
      if(org.status!==200)return unresolved();
      const path='/'+scope.app;
      const exact=await wanRest(token,fetcher,'GET',path,null);
      const absent=exact.status===404;
      if(!absent&&(exact.status!==200||exact.packet?.name!==scope.app))return unresolved();
      const inventory=await queryFly6PNAppInventoryReadOnly(token,fetcher,scope,absent?'before-create':'after-create');
      if(inventory.status!==200)return unresolved();
      const peers=await queryFly6PNPeerInventoryReadOnly(token,fetcher,scope,org.private_fly_graphql_org_id,null);
      if(peers.status!==200)return unresolved();
      let machineCount=0;
      if(!absent){
        const list=await wanRest(token,fetcher,'GET',path+'/machines',null);
        if(list.status!==200||!Array.isArray(list.packet)||list.packet.length>200||
           list.packet.some(x=>!MID.test(x?.id||''))||
           new Set(list.packet.map(x=>x.id)).size!==list.packet.length)return unresolved();
        machineCount=list.packet.length;
      }
      // Repeat the exact app read and database scope after the inventory
      // snapshots. Do not equate an observed absence with final cleanup.
      const last=await wanRest(token,fetcher,'GET',path,null);
      if(absent?last.status!==404:last.status!==200||last.packet?.name!==scope.app)return unresolved();
      const current=await read(),end=clock();
      if(!current||current.lab_role!==job.lab_role||current.state!==job.state||
         current.machine_id!==job.machine_id||!Number.isSafeInteger(end)||end<start)return unresolved();
      return peerResult(absent?'WAN_INCIDENT_APP_ABSENT_SNAPSHOT':'WAN_INCIDENT_APP_PRESENT_SNAPSHOT',{
        providerScopedInventoryObserved:true,machineCount,administrativeFenceRetained:true,cleanupVerified:false});
    }catch{return unresolved();}
  };
}

// Operator-only cleanup of an expired CREATING_APP incident with NO
// app/Machine receipt, NO Machine ID and NO peer lease. Never force-delete.
// A separate read-only reconciliation can complete only the prior claim.
export function createResearchOnlyPrivateWanEmptyIncidentCleanup({
  db,token,independentlyPinnedContext,reconcile=false,inspectOnly=false,fetcher=fetch,clock=Date.now
}={}){
  if(typeof db?.prepare!=='function'||typeof token!=='string'||
     !token.startsWith('FlyV1 fm2_')||token.length<30||token.length>2048||
     typeof reconcile!=='boolean'||typeof inspectOnly!=='boolean'||(inspectOnly&&reconcile)||typeof fetcher!=='function'||typeof clock!=='function')
    throw Error('WAN_EMPTY_INCIDENT_CONFIGURATION_REQUIRED');
  const plan=exactPrivate6PNPlan(independentlyPinnedContext);
  if(plan.sourceSHA==='0'.repeat(40))throw Error('WAN_EMPTY_INCIDENT_CONFIGURATION_REQUIRED');
  const scope={app:plan.appName,network:plan.network,peer:plan.peerName};
  const identity=[plan.runID+'-'+plan.runAttempt+'-'+plan.nonce.slice(0,16),
    plan.sourceSHA,plan.runID,plan.runAttempt,plan.nonce,scope.app];
  const where=" WHERE id=? AND source_sha=? AND run_id=? AND attempt=? AND nonce=? AND app_name=? AND lab_role='wan-floor' AND deadline_ms<=? AND create_app_http IS NULL AND create_machine_http IS NULL AND machine_id IS NULL AND machine_state IS NULL AND destroy_app_http IS NULL AND cleanup_http IS NULL AND NOT EXISTS (SELECT 1 FROM zephyr_v3_fly_wg_peer_leases l WHERE l.app_job_id=zephyr_v3_fly_jobs.id)";
  const fresh=" AND state='CREATING_APP' AND checked_ms IS NULL";
  const claimedState=" AND state='CLEANUP_PENDING' AND checked_ms>=deadline_ms";
  // Inspection shares the exact pre-CAS predicates, but cannot write SQL
  // or perform a provider mutation. Never propagate raw provider errors.
  const refused=(reason='CHECK_UNVERIFIED',orgEvidence)=>inspectOnly?
    peerResult('WAN_EMPTY_INCIDENT_PREFLIGHT_REFUSED',{reason,administrativeFenceRetained:true,cleanupVerified:false,
      ...(orgEvidence?{orgEvidence}:{})}):
    peerResult('WAN_EMPTY_INCIDENT_CLEANUP_REFUSED');
  const pending=()=>peerResult('WAN_EMPTY_INCIDENT_CLEANUP_PENDING');
  return async function cleanup(...args){
    let claimed=false,stage='INPUT_INVALID',orgEvidence;
    try{
      if(args.length!==0)return refused(stage);
      const start=clock();
      if(!Number.isSafeInteger(start)||start<=0)return refused(stage);
      stage='ROW_NOT_ELIGIBLE';
      const read=s=>db.prepare("SELECT lab_role,state,machine_id,NULL AS client_pubkey FROM zephyr_v3_fly_jobs"+where+s).bind(...identity,start).first();
      const job=await read(reconcile?claimedState:fresh);
      if(job?.lab_role!=='wan-floor'||job.state!==(reconcile?'CLEANUP_PENDING':'CREATING_APP')||job.machine_id!==null)return refused(stage);
      stage='ORG_UNVERIFIED';
      const org=await queryFly6PNOrgReadOnly(token,fetcher);
      if(org.status!==200)return refused(stage);
      const path='/'+scope.app;
      const inventory=async phase=>{
        stage='APP_INVENTORY_UNVERIFIED';
        if((await queryFly6PNAppInventoryReadOnly(token,fetcher,scope,phase)).status!==200)return false;
        stage='PEER_INVENTORY_UNVERIFIED';
        return (await queryFly6PNPeerInventoryReadOnly(token,fetcher,scope,org.private_fly_graphql_org_id,null)).status===200;
      };
      const exactPresent=async()=>{
        stage='APP_READ_UNVERIFIED';
        const r=await wanRest(token,fetcher,'GET',path,null);
        if(r.status!==200||r.packet?.name!==scope.app)return false;
        stage='APP_ORG_UNVERIFIED';
        if(inspectOnly){
          const rest=restAppOrgKind(r.packet,plan);
          // A generic app->org match never overrides a REST conflict.
          // Only a positively verified personal/rawSlug equivalence can
          // establish that the REST value is not a conflicting owner.
          const graphql=rest==='SLUG_MATCH'?'NOT_REQUIRED':
            await queryExactAppOrgEvidence(plan,org.private_fly_graphql_org_id,token,fetcher);
          const alias=rest==='SLUG_OTHER'&&graphql==='MATCH'?
            await queryExactPersonalAliasEvidence(r.packet,plan,org.private_fly_graphql_org_id,token,fetcher):'NOT_APPLICABLE';
          if(rest!=='SLUG_MATCH'&&!(missingRestOrg(rest)&&graphql==='MATCH')&&alias!=='MATCH'){
            const network=!Object.hasOwn(r.packet,'network')?'MISSING':
              r.packet.network===scope.network?'MATCH':'OTHER';
            const apps=(await queryFly6PNAppInventoryReadOnly(token,fetcher,scope,'after-create')).status===200?'VERIFIED':'UNVERIFIED';
            const peers=(await queryFly6PNPeerInventoryReadOnly(token,fetcher,scope,org.private_fly_graphql_org_id,null)).status===200?'VERIFIED':'UNVERIFIED';
            // Further exact-app reads only after positive scoped app
            // inventory, and never when REST explicitly conflicts on network.
            let machines='NOT_CHECKED',volumes='NOT_CHECKED';
            if(apps==='VERIFIED'&&network!=='OTHER'){
              const observeList=async suffix=>{
                try{return await emptyList(suffix)?'EMPTY':
                  stage.endsWith('_LIST_NONEMPTY')?'NONEMPTY':
                  stage.endsWith('_PAGINATION_UNVERIFIED')?'PAGINATION_UNVERIFIED':'UNVERIFIED';}
                catch{return 'UNVERIFIED';}
              };
              machines=await observeList('/machines');
              volumes=await observeList('/volumes');
            }
            orgEvidence={rest,graphql,alias,network,apps,peers,machines,volumes};
            stage='APP_ORG_UNVERIFIED';
            return false;
          }
        }else if(!await exactAppOrganizationVerified(r.packet,plan,org.private_fly_graphql_org_id,token,fetcher))return false;
        stage='APP_NETWORK_UNVERIFIED';
        return !Object.hasOwn(r.packet,'network')||r.packet.network===scope.network;
      };
      // No limit/cursor query: ask for the entire inventory and reject
      // any next-page marker. An empty page is NOT proof of emptiness.
      const emptyList=async suffix=>{
        const prefix=suffix==='/machines'?'MACHINE':'VOLUME';
        stage=prefix+'_LIST_UNVERIFIED';
        const r=await fetcher(API+path+suffix,{method:'GET',redirect:'manual',signal:AbortSignal.timeout(6000),
          headers:{Authorization:token,Accept:'application/json'}});
        if(r.redirected||r.status!==200)return false;
        if(r.headers.has('fly-next-cursor')||r.headers.has('link')){
          stage=prefix+'_PAGINATION_UNVERIFIED';return false;
        }
        const p=JSON.parse(await limited(r.body,65536));
        if(!Array.isArray(p))return false;
        if(p.length!==0){stage=prefix+'_LIST_NONEMPTY';return false;}
        return true;
      };
      const empty=async()=>await exactPresent()&&await inventory('after-create')&&
        await emptyList('/machines')&&await emptyList('/volumes')&&await exactPresent();
      const change=async(sql,bind)=>{
        const r=await db.prepare(sql).bind(...bind).run();
        return r?.success===true&&r?.meta?.changes===1;
      };
      let deleteStatus=null;
      if(!reconcile){
        if(!await empty())return refused(stage,orgEvidence);
        stage='CHECK_UNVERIFIED';
        if(clock()<start)return refused(stage);
        if(inspectOnly){
          // Recheck the same eligibility after the provider snapshot.
          stage='ROW_NOT_ELIGIBLE';
          if(!await read(fresh))return refused(stage);
          return peerResult('WAN_EMPTY_INCIDENT_PREFLIGHT_READY',{administrativeFenceRetained:true,cleanupVerified:false});
        }
        claimed=true;
        const mark=clock();
        if(!Number.isSafeInteger(mark)||mark<start||!await change("UPDATE zephyr_v3_fly_jobs SET state='CLEANUP_PENDING',checked_ms=?"+where+fresh,[mark,...identity,start]))return pending();
        // The expired original launcher cannot advance CREATING_APP
        // after this CAS; no other actor may mutate this dedicated app.
        if(!await read(claimedState)||!await empty())return pending();
        const del=await fetcher(API+path,{method:'DELETE',redirect:'manual',signal:AbortSignal.timeout(18000),
          headers:{Authorization:token,Accept:'application/json'}});
        try{await del.body?.cancel();}catch{}
        if(del.redirected||![202,404].includes(del.status))return pending();
        deleteStatus=del.status;
      }else claimed=true;
      // Do not infer success from DELETE acknowledgement or SQL state.
      const absent=async()=> (await wanRest(token,fetcher,'GET',path,null)).status===404;
      if(!await absent()||!await inventory('before-create')||!await absent())return pending();
      const end=clock();
      if(!Number.isSafeInteger(end)||end<start||!await change("UPDATE zephyr_v3_fly_jobs SET state='CLEANED',destroy_app_http=?,cleanup_http=404,checked_ms=?"+where+claimedState+" AND checked_ms<=?",[deleteStatus,end,...identity,start,end]))return pending();
      return peerResult('WAN_EMPTY_INCIDENT_CLEANED_CONFIRMED',{appDeletedVerified:true,exactPeerAbsent:true,reconciledReadOnly:reconcile});
    }catch{return claimed?pending():refused(stage);}
  };
}
