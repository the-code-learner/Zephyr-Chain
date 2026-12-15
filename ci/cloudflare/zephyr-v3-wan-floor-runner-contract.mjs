// Original runner source-only contract. No sockets, commands, credentials,
// provider mutation or automatic authorization from a response packet.
import {isIP} from 'node:net';
import {exactPrivate6PNPlan} from './zephyr-v3-fly-6pn-private-contract.mjs';
import {wanFloorMaterialDigest} from './zephyr-v3-wan-floor-machine-contract.mjs';

const keys=(o,k)=>o&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).sort().join(',')===k;
function fail(){throw Error('WAN_RUNNER_SCOPE_REFUSED');}
function wgKey(s){
  if(typeof s!=='string'||! /^[A-Za-z0-9+/]{43}=$/.test(s))fail();
  const raw=Buffer.from(s,'base64');
  if(raw.length!==32||raw.toString('base64')!==s||raw.every(x=>x===0))fail();
  return s;
}
function ip6(s){
  if(typeof s!=='string'||!/^fdaa:[a-f0-9:]+$/.test(s)||isIP(s)!==6)fail();
  const halves=s.split('::');
  const left=halves[0].split(':'),right=halves.length===2&&halves[1]?halves[1].split(':'):[];
  const full=halves.length===2?[...left,...Array(8-left.length-right.length).fill('0'),...right]:left;
  if(full.length!==8)fail();
  return full.map(x=>parseInt(x,16));
}
// A candidate receipt can be reviewed off-path. It never sets an
// approval field, changes a Worker binding or submits a launch request.
export async function proposeOriginalWANMaterial(context,material){
  const plan=exactPrivate6PNPlan(context);
  if(plan.sourceSHA==='0'.repeat(40))fail();
  const materialDigest=await wanFloorMaterialDigest(context,material);
  return Object.freeze({sourceSHA:plan.sourceSHA,runID:plan.runID,runAttempt:plan.runAttempt,nonce:plan.nonce,
    materialDigest,independentReviewRequired:true,actualTunnelVerified:false,executedBFTFinalityVerified:false,mainnetAuthorized:false});
}
export async function prepareOriginalWANLaunch(context,material,independentReview){
  const plan=exactPrivate6PNPlan(context);
  if(plan.sourceSHA==='0'.repeat(40)||!keys(independentReview,'materialDigest,sourceSHA')||
     independentReview.sourceSHA!==plan.sourceSHA||! /^[a-f0-9]{64}$/.test(independentReview.materialDigest||'')||
     await wanFloorMaterialDigest(context,material)!==independentReview.materialDigest)fail();
  // Only public material, fixed key order. No hidden caller fields.
  return {sourceSHA:plan.sourceSHA,runID:plan.runID,runAttempt:plan.runAttempt,nonce:plan.nonce,
    material:{initialB64:material.initialB64,historyB64:material.historyB64,clientPublicB64:material.clientPublicB64}};
}
export function exactOriginalWANPeerRoute(context,independentlyReviewedScope,originalWGPublic,packet){
  const plan=exactPrivate6PNPlan(context);
  const scope=independentlyReviewedScope;
  if(plan.sourceSHA==='0'.repeat(40)||!keys(scope,'Address,Nonce,RunAttempt,RunID,SourceSHA')||
     scope.SourceSHA!==plan.sourceSHA||scope.RunID!==plan.runID||scope.RunAttempt!==plan.runAttempt||scope.Nonce!==plan.nonce||
     typeof scope.Address!=='string'||scope.Address.length>53)fail();
  const endpoint=scope.Address.match(/^\[(fdaa:[a-f0-9:]+)\]:19473$/);
  if(!endpoint)fail();
  const target=ip6(endpoint[1]);
  wgKey(originalWGPublic);
  if(!keys(packet,'direct_peer_hybrid_tls_verified,executed_bft_finality_verified,fly_signer_authenticated,independent_operators_verified,mainnet_authorized,parameters,protocol,source_only,state')||
     packet.state!=='PEER_ACTIVE_CONFIRMED'||packet.protocol!=='zephyr/v3/fly/source-only'||packet.source_only!==true||
     !['direct_peer_hybrid_tls_verified','executed_bft_finality_verified','fly_signer_authenticated','independent_operators_verified','mainnet_authorized'].every(k=>packet[k]===false))fail();
  const p=packet.parameters;
  if(!keys(p,'allowedIPs,clientAssignedIPv6,gatewayEndpoint,gatewayWireGuardPublicKey,independentPeerReadbackVerified')||
     p.independentPeerReadbackVerified!==true||wgKey(p.gatewayWireGuardPublicKey)===originalWGPublic||
     typeof p.clientAssignedIPv6!=='string'||!/^fdaa(?::[a-f0-9]{1,4}){7}\/120$/.test(p.clientAssignedIPv6)||
     p.allowedIPs!==p.clientAssignedIPv6.split(':').slice(0,3).join(':')+'::/48'||
     typeof p.gatewayEndpoint!=='string'||p.gatewayEndpoint.length>259||
     !/^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.gateway\.6pn\.dev:51820$/.test(p.gatewayEndpoint))fail();
  const assigned=ip6(p.clientAssignedIPv6.slice(0,-4));
  if(!target.slice(0,3).every((x,i)=>x===assigned[i])||target.every((x,i)=>x===assigned[i]))fail();
  // Narrow the provider /48 to the sole independently pinned floor /128.
  // Caller must still prove a real handshake, route and authenticated
  // application exchange; the controller packet cannot prove these.
  return Object.freeze({clientAssignedIPv6:p.clientAssignedIPv6,gatewayWireGuardPublicKey:p.gatewayWireGuardPublicKey,
    gatewayEndpoint:p.gatewayEndpoint,allowedIPs:endpoint[1]+'/128',floorAddress:scope.Address,
    actualTunnelVerified:false,executedBFTFinalityVerified:false,mainnetAuthorized:false});
}
