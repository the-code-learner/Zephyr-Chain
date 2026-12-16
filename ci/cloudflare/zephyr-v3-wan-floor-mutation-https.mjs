// Explicit original-run mutation transport. No automatic dispatch, retry,
// provider credential, generic URL, or review-status-to-launch conversion.
// The private broker still independently gates every operation.
import {isIP} from 'node:net';
import {exactPrivate6PNPlan} from './zephyr-v3-fly-6pn-private-contract.mjs';
import {prepareOriginalWANLaunch,exactOriginalWANPeerRoute} from './zephyr-v3-wan-floor-runner-contract.mjs';
const root='https://zephyr-v3-fly-controller.partnerships-536.workers.dev/_zephyr/v3/fly/v1/';
const refusal=()=>{throw Error('WAN_MUTATION_REFUSED_OR_UNCERTAIN');};
const keys=(o,k)=>o&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).sort().join(',')===k.split(',').sort().join(',');
const falseFlags=['fly_signer_authenticated','independent_operators_verified','direct_peer_hybrid_tls_verified','executed_bft_finality_verified','mainnet_authorized'];
const common=['state','protocol','source_only',...falseFlags].join(',');
const check=(p,state,extra)=>keys(p,common+','+extra)&&p.state===state&&p.protocol==='zephyr/v3/fly/source-only'&&p.source_only===true&&falseFlags.every(k=>p[k]===false);
function publicKey(s){
 if(typeof s!=='string'||! /^[A-Za-z0-9+/]{43}=$/.test(s))refusal();
 const raw=Buffer.from(s,'base64');
 if(raw.length!==32||raw.toString('base64')!==s||raw.every(x=>x===0))refusal();
 return s;
}
async function boundedJSON(r,max){
 if(r.redirected||r.headers.get('content-type')?.split(';')[0].trim()!=='application/json'||!r.body)refusal();
 const length=r.headers.get('content-length');
 if(length!==null&&(!/^[0-9]+$/.test(length)||Number(length)>max))refusal();
 const reader=r.body.getReader(),chunks=[];let total=0;
 try{
  while(true){const {done,value}=await reader.read();if(done)break;total+=value.byteLength;if(total>max)refusal();chunks.push(value);}
  return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks,total)));
 }catch{try{await reader.cancel();}catch{}refusal();}finally{reader.releaseLock();}
}
const WAN_LAUNCH_FAILURE_REASONS=new Set(["CLAIM_UNVERIFIED","APP_CREATE_REQUEST_UNVERIFIED","APP_CREATE_HTTP_UNVERIFIED","APP_CREATE_RECEIPT_SHAPE","APP_CREATE_ID_MISSING","APP_CREATE_ID_OTHER","APP_CREATE_TIMESTAMP_MISSING","APP_CREATE_TIMESTAMP_STRING","APP_CREATE_TIMESTAMP_OTHER","APP_CREATE_NAME_CONFLICT","APP_READBACK_UNVERIFIED","APP_ORG_UNVERIFIED","APP_NETWORK_UNVERIFIED","APP_SCOPED_INVENTORY_UNVERIFIED","APP_CAS_UNVERIFIED","MACHINE_CREATE_UNVERIFIED","MACHINE_READBACK_UNVERIFIED","MACHINE_SCOPED_INVENTORY_UNVERIFIED","MACHINE_CAS_UNVERIFIED"]);
export function createOriginalWANMutationTransport({context,env=process.env,checkoutSHA,fetcher=fetch,diagnostic=()=>{}}={}){
 const p=exactPrivate6PNPlan(context);
 const c=Object.freeze({sourceSHA:p.sourceSHA,runID:p.runID,runAttempt:p.runAttempt,nonce:p.nonce});
 if(c.sourceSHA==='0'.repeat(40)||checkoutSHA!==c.sourceSHA||env.GITHUB_ACTIONS!=='true'||env.RUNNER_ENVIRONMENT!=='github-hosted'||
    env.GITHUB_REPOSITORY!=='the-code-learner/Zephyr-Chain'||env.GITHUB_REF!=='refs/heads/main'||env.GITHUB_EVENT_NAME!=='workflow_dispatch'||
    env.GITHUB_WORKFLOW_REF!=='the-code-learner/Zephyr-Chain/.github/workflows/v3-fly-floor-wan.yml@refs/heads/main'||
    env.GITHUB_SHA!==c.sourceSHA||env.GITHUB_RUN_ID!==c.runID||env.GITHUB_RUN_ATTEMPT!==c.runAttempt||typeof fetcher!=='function'||typeof diagnostic!=='function')refusal();
 const credential=env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
 if(typeof credential!=='string'||credential.length<32||credential.length>16384||! /^[A-Za-z0-9._~+\/=-]+$/.test(credential))refusal();
 let issuer;
 try{issuer=new URL(env.ACTIONS_ID_TOKEN_REQUEST_URL);}catch{refusal();}
 if(issuer.protocol!=='https:'||!issuer.hostname.endsWith('.actions.githubusercontent.com')||issuer.username||issuer.password||issuer.port||issuer.hash||issuer.searchParams.has('audience'))refusal();
 issuer.searchParams.set('audience','zephyr-v3-fly-floor-peer-v1');
 const attempted=new Set();
 let busy=false,launched=false,peerKey,peerAbsent=false,cleaned=false;
 async function call(op,route,body,validate){
  // Mark before first I/O: a lost response must never induce another write.
  if(busy||attempted.has(op))refusal();
  const encoded=JSON.stringify(body);
  if(Buffer.byteLength(encoded)>(route==='wan-launch'?150000:1024))refusal();
  attempted.add(op);busy=true;
  const signal=AbortSignal.timeout(60000);
  try{
   const oidc=await fetcher(issuer.href,{method:'GET',redirect:'error',signal,headers:{Authorization:'Bearer '+credential,Accept:'application/json'}});
   if(oidc.status!==200)refusal();
   const token=(await boundedJSON(oidc,32768))?.value;
   if(typeof token!=='string'||token.length<300||token.length>14000||! /^[A-Za-z0-9._-]+$/.test(token)||signal.aborted)refusal();
   const r=await fetcher(root+route,{method:'POST',redirect:'error',signal,headers:{Authorization:'Bearer '+token,'Content-Type':'application/json',Accept:'application/json'},body:encoded});
   if(r.status!==200){
    // Decode ONLY the launch failure envelope, after an authenticated
    // request. Still refuse the mutation; diagnostic cannot enable retry.
    if(route==='wan-launch'&&r.status===503){
     const packet=await boundedJSON(r,16384);
     if(check(packet,'WAN_LAUNCH_UNCERTAIN','launch_failure_reason')&&WAN_LAUNCH_FAILURE_REASONS.has(packet.launch_failure_reason))
      try{diagnostic(packet.launch_failure_reason);}catch{}
    }
    refusal();
   }
   const packet=await boundedJSON(r,16384);
   if(signal.aborted)refusal();
   return validate(packet);
  }catch{refusal();}finally{busy=false;}
 }
 return Object.freeze({
  async launch(material,independentlyReviewed){
   // A review status receipt is not a launch authorization. Explicit
   // independently reviewed source/digest is required, then broker gate.
   const body=await prepareOriginalWANLaunch(c,material,independentlyReviewed);
   const result=await call('launch','wan-launch',body,p=>{
    if(!check(p,'WAN_MACHINE_CONFIG_CONFIRMED','machine_created_verified,guest_ready_verified')||p.machine_created_verified!==true||p.guest_ready_verified!==false)refusal();
    return Object.freeze({machineConfigConfirmed:true,guestReadyVerified:false,actualTunnelVerified:false,mainnetAuthorized:false});
   });
   launched=true;return result;
  },
  async addPeer(scope,key){
   if(!launched||busy||attempted.has('add')||attempted.has('cleanup')||attempted.has('remove')||attempted.has('reconcile-remove'))refusal();
   publicKey(key);
   // The caller MUST have verified the signed operator scope via the Go
   // verifier. Validate its exact shape before the provider mutation.
   if(!keys(scope,'Address,Nonce,RunAttempt,RunID,SourceSHA')||scope.SourceSHA!==c.sourceSHA||scope.RunID!==c.runID||scope.RunAttempt!==c.runAttempt||scope.Nonce!==c.nonce||
      typeof scope.Address!=='string'||! /^\[fdaa:[a-f0-9:]+\]:19473$/.test(scope.Address))refusal();
   if(isIP(scope.Address.slice(1,-7))!==6)refusal();
   // Snapshot the verified scope and retain exactly the first key.
   // No await between the duplicate check, key assignment and call lock.
   const pinned=Object.freeze({...scope});
   peerKey=key;
   return call('add','wan-peer',{...c,operation:'add',client_pubkey:key},p=>exactOriginalWANPeerRoute(c,pinned,key,p));
  },
  async removePeer({reconcile=false}={}){
   if(typeof reconcile!=='boolean'||!attempted.has('add')||!peerKey||busy||peerAbsent||attempted.has('cleanup')||(reconcile&&!attempted.has('remove')))refusal();
   const op=reconcile?'reconcile-remove':'remove';
   return call(op,'wan-peer',{...c,operation:op,client_pubkey:peerKey},p=>{
    if(!check(p,'PEER_REVOKED_CONFIRMED','exact_peer_absent')||p.exact_peer_absent!==true)refusal();
    peerAbsent=true;
    return Object.freeze({exactPeerAbsent:true,actualTunnelVerified:false,mainnetAuthorized:false});
   });
  },
  async cleanup({reconcile=false}={}){
   if(typeof reconcile!=='boolean'||!attempted.has('launch')||busy||cleaned||(reconcile&&!attempted.has('cleanup')))refusal();
   if(attempted.has('add')&&!peerAbsent)refusal();
   const op=reconcile?'reconcile-cleanup':'cleanup';
   return call(op,'wan-cleanup',{...c,operation:op},p=>{
    if(!check(p,'WAN_CLEANED_CONFIRMED','app_deleted_verified,exact_peer_absent')||p.app_deleted_verified!==true||p.exact_peer_absent!==true)refusal();
    cleaned=true;
    return Object.freeze({appDeletedVerified:true,exactPeerAbsent:true,actualTunnelVerified:false,mainnetAuthorized:false});
   });
  }
 });
}
