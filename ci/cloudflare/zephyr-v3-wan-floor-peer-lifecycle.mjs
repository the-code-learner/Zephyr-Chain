// Source-only orchestration; not a workflow entrypoint or an authorization.
// The owner must supply the actual offline Go verifier and an isolated local
// route adapter. No core payload, operator seed or private WG key goes here.
import {isIP} from 'node:net';
import {proposeOriginalWANMaterial,prepareOriginalWANLaunch} from './zephyr-v3-wan-floor-runner-contract.mjs';

const keys=(o,k)=>o&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).sort().join(',')===k;
const flags=o=>o?.actualTunnelVerified===false&&o?.mainnetAuthorized===false;
const refuse=()=>{throw Error('WAN_FLOOR_PEER_REFUSED');};
const absent=r=>keys(r,'actualTunnelVerified,exactPeerAbsent,mainnetAuthorized')&&flags(r)&&r.exactPeerAbsent===true;
const clean=r=>keys(r,'actualTunnelVerified,appDeletedVerified,exactPeerAbsent,mainnetAuthorized')&&flags(r)&&r.appDeletedVerified===true&&r.exactPeerAbsent===true;
function scopeFor(c,x){
 if(!keys(x,'Address,Nonce,RunAttempt,RunID,SourceSHA')||x.SourceSHA!==c.sourceSHA||x.RunID!==c.runID||
    x.RunAttempt!==c.runAttempt||x.Nonce!==c.nonce||typeof x.Address!=='string'||
    !/^\[fdaa:[a-f0-9:]+\]:19473$/.test(x.Address)||isIP(x.Address.slice(1,-7))!==6)refuse();
 return Object.freeze({...x});
}
function keyOK(k){
 if(typeof k!=='string'||! /^[A-Za-z0-9+/]{43}=$/.test(k))return false;
 const b=Buffer.from(k,'base64');return b.length===32&&b.toString('base64')===k&&b.some(x=>x!==0);
}
function routeFor(s,r){
 if(!keys(r,'actualTunnelVerified,allowedIPs,clientAssignedIPv6,executedBFTFinalityVerified,floorAddress,gatewayEndpoint,gatewayWireGuardPublicKey,mainnetAuthorized')||
    !flags(r)||r.executedBFTFinalityVerified!==false||r.floorAddress!==s.Address||
    r.allowedIPs!==s.Address.slice(1,-7)+'/128')refuse();
 // The real mutation transport already verifies the full provider receipt,
 // gateway key, address prefix, and independent peer readback.
 return Object.freeze({...r});
}
// The verifier callback must terminate promptly on abort and return ONLY
// stdout of the independently pinned public Go verifier. It may not perform
// provider mutations. Bound the operator rendezvous even if it never returns.
async function boundedScope(verify,c,m,signal){
 const deadline=new AbortController();
 const combined=signal?AbortSignal.any([signal,deadline.signal]):deadline.signal;
 if(combined.aborted)refuse();
 const timer=setTimeout(()=>deadline.abort(),120000);
 let abort;
 try{
  const verified=await Promise.race([
   new Promise((_,reject)=>{abort=()=>reject(Error('WAN_FLOOR_SCOPE_TIMEOUT_OR_CANCELLED'));combined.addEventListener('abort',abort,{once:true});}),
   Promise.resolve().then(()=>{if(combined.aborted)refuse();return verify(c,m,combined);})
  ]);
  if(combined.aborted)refuse();
  return scopeFor(c,verified);
 }finally{clearTimeout(timer);if(abort)combined.removeEventListener('abort',abort);}
}
async function confirm(action,check){
 try{if(check(await action()))return true;}catch{}
 return false;
}
export async function runReviewedFloorPeerRoute({context,material,review,verifyScope,transport,originalWGPublic,localRoute,signal,event=()=>{}}={}){
 if(typeof review!=='function'||typeof verifyScope!=='function'||!keyOK(originalWGPublic)||
    !['launch','addPeer','removePeer','cleanup'].every(k=>typeof transport?.[k]==='function')||
    !['configure','teardown'].every(k=>typeof localRoute?.[k]==='function')||typeof event!=='function'||signal?.aborted)refuse();
 const c=Object.freeze({...context}),m=Object.freeze({...material});
 const emit=x=>{try{event(x);}catch{}}; // diagnostics cannot disrupt cleanup
 const candidate=await proposeOriginalWANMaterial(c,m);
 const pin=Object.freeze({sourceSHA:candidate.sourceSHA,materialDigest:candidate.materialDigest});
 const approval=await review(c,m);
 const body=await prepareOriginalWANLaunch(c,m,pin);
 if(!keys(approval,'actualTunnelVerified,launchAuthorized,launchBody,mainnetAuthorized,reviewPinMatched')||
    !flags(approval)||approval.reviewPinMatched!==true||approval.launchAuthorized!==false||
    JSON.stringify(approval.launchBody)!==JSON.stringify(body)||signal?.aborted)refuse();
 let peerAttempted=false,localAttempted=false,localAbsent=true,peerAbsent=true,appDeleted=false,complete=false;
 try{
  const r=await transport.launch(m,pin);
  if(!keys(r,'actualTunnelVerified,guestReadyVerified,machineConfigConfirmed,mainnetAuthorized')||
     !flags(r)||r.machineConfigConfirmed!==true||r.guestReadyVerified!==false||signal?.aborted)refuse();
  emit('WAN_FLOOR_CONFIG_CONFIRMED_AWAITING_INDEPENDENT_SCOPE');
  const scope=await boundedScope(verifyScope,c,m,signal);
  if(signal?.aborted)refuse();
  // Set before I/O, including an uncertain response after a provider write.
  peerAttempted=true;peerAbsent=false;
  const route=routeFor(scope,await transport.addPeer(scope,originalWGPublic));
  if(signal?.aborted)refuse();
  localAttempted=true;localAbsent=false;
  const configured=await localRoute.configure(route,signal);
  if(!keys(configured,'actualTunnelVerified,exactRouteReadbackConfirmed,mainnetAuthorized')||
     !flags(configured)||configured.exactRouteReadbackConfirmed!==true||signal?.aborted)refuse();
  emit('WAN_FLOOR_LOCAL_EXACT_ROUTE_READBACK_CONFIRMED');
  complete=true;
 }catch{}finally{
  // Never reuse a cancelled work signal for teardown. Local uncertainty must
  // not prevent provider revocation. Never repeat a provider write.
  if(localAttempted)localAbsent=await confirm(()=>localRoute.teardown(),r=>keys(r,'ownedInterfaceAbsent')&&r.ownedInterfaceAbsent===true);
  if(peerAttempted){
   peerAbsent=await confirm(()=>transport.removePeer(),absent);
   if(!peerAbsent)peerAbsent=await confirm(()=>transport.removePeer({reconcile:true}),absent);
  }
  // An unverified peer is a hard fence: no cascading deletion of its app.
  if(peerAbsent){
   appDeleted=await confirm(()=>transport.cleanup(),clean);
   if(!appDeleted)appDeleted=await confirm(()=>transport.cleanup({reconcile:true}),clean);
  }
  emit(localAbsent&&peerAbsent&&appDeleted?'WAN_FLOOR_PEER_CLEANUP_CONFIRMED':'WAN_FLOOR_PEER_CLEANUP_UNVERIFIED_P0');
 }
 if(!localAbsent||!peerAbsent||!appDeleted)throw Error('WAN_FLOOR_PEER_CLEANUP_UNVERIFIED_P0');
 if(!complete)throw Error('WAN_FLOOR_PEER_ROUTE_INCOMPLETE_CLEANED');
 return Object.freeze({exactRouteReadbackConfirmed:true,ownedInterfaceAbsent:true,exactPeerAbsent:true,appDeletedVerified:true,
   actualTunnelVerified:false,executedBFTFinalityVerified:false,mainnetAuthorized:false});
}
