// V3 SOURCE-ONLY research contract: exact ownership of an *isolated* Fly 6PN.
//
// Pure logic only. No Fly API call, token, GitHub OIDC, D1 mutation, VM,
// WireGuard peer or deployment. Importing this module has no side effects.
// Never authorize mainnet or assert provider features are available.
const SHA=/^[a-f0-9]{40}$/;
const NONCE=/^[a-f0-9]{32}$/;
const NUM=/^[1-9][0-9]{0,17}$/;
const BAD_NETWORK=new Set(['default','personal','cortex','main','production','v2','']);
const EXACT_ORG='personal';
const NETWORK_PREFIX='zephyr-v3-6pn-';
const APP_PREFIX='zephyr-v3-fly-';
const PEER_PREFIX='zephyr-v3-wg-';

function object(x) {
  return x!==null && typeof x==='object' && !Array.isArray(x);
}
function reject(message) {
  throw Error('V3_6PN_NO_GO_'+message);
}
function keysAre(o,fields) {
  return object(o) && Object.keys(o).sort().join(',')===fields.slice().sort().join(',');
}
function scopeAllowed(c) {
  return keysAre(c,['sourceSHA','runID','runAttempt','nonce']) &&
    SHA.test(c.sourceSHA)&&NUM.test(c.runID)&&NUM.test(c.runAttempt)&&
    NONCE.test(c.nonce);
}
export function exactPrivate6PNPlan(context) {
  if(!scopeAllowed(context))reject('SOURCE_CONTEXT');
  // Bind names to the actual source revision AND GitHub attempt, not just
  // the run ID and a 32-bit nonce fragment. Max 61 chars on all prefixes.
  // The full 128-bit nonce and SHA remain in isPlan's exact context check.
  const scope=[context.sourceSHA.slice(0,12),context.runID.slice(-10),
    context.runAttempt.slice(-6),context.nonce.slice(0,16)].join('-');
  const network=NETWORK_PREFIX+scope;
  const appName=APP_PREFIX+scope;
  const peerName=PEER_PREFIX+scope;
  if(BAD_NETWORK.has(network)||!network.startsWith(NETWORK_PREFIX)||
     network===appName||network.length>63||network.length<20)
    reject('NETWORK_NAME');
  return Object.freeze({
    appName,network,peerName,
    sourceSHA:context.sourceSHA,runID:context.runID,
    runAttempt:context.runAttempt,nonce:context.nonce,
    orgSlug:EXACT_ORG,sourceOnly:true,mainnetAuthorized:false
  });
}
function isPlan(p) {
  if(!object(p)||Object.keys(p).sort().join(',')!==
     ['appName','network','peerName','sourceSHA','runID','runAttempt',
      'nonce','orgSlug','sourceOnly','mainnetAuthorized'].sort().join(','))
    return false;
  try {
    const original=exactPrivate6PNPlan({
      sourceSHA:p.sourceSHA,runID:p.runID,
      runAttempt:p.runAttempt,nonce:p.nonce
    });
    return Object.keys(original).every(k=>p[k]===original[k]);
  }catch{return false;}
}
export function exactPrivateAppCreateBody(plan) {
  if(!isPlan(plan))reject('BAD_PLAN');
  // Official custom-private-networks docs POST /v1/apps use "name",
  // "org_slug" and "network" (NOT "app_name"). The existing live
  // Zephyr private broker also creates apps with "name"; it does not
  // authorize the extra "network" key until separately reviewed.
  // Explicit network is mandatory: implicit default could expose CORTEX.
  return Object.freeze({name:plan.appName,org_slug:EXACT_ORG,network:plan.network});
}
export function verifyExactPrivate6PNInventory(plan,inventory,phase) {
  if(!isPlan(plan))reject('BAD_PLAN');
  if(phase!=='before-create'&&phase!=='after-create')reject('PHASE');
  // Strict complete and finite provider REST GET /v1/apps?org_slug=personal
  // (not a caller-supplied list). Partial/paginated inventories are unsafe.
  if(!object(inventory)||!Number.isSafeInteger(inventory.total_apps)||
     inventory.total_apps<0||inventory.total_apps>200||
     !Array.isArray(inventory.apps)||
     inventory.apps.length!==inventory.total_apps)
    reject('INVENTORY_INCOMPLETE');
  let own=0,sameNetwork=0;
  const seen=new Set();
  for(const a of inventory.apps){
    if(!object(a)||typeof a.name!=='string'||a.name.length>150||
       typeof a.network!=='string'||a.network.length>63||
       !/^[a-z][a-z0-9-]*$/.test(a.network)||seen.has(a.name))
      reject('APP_INVENTORY_UNVERIFIED');
    seen.add(a.name);
    if(a.name===plan.appName){
      own++;
      if(a.network!==plan.network)reject('APP_NETWORK_MISMATCH');
    }
    if(a.network===plan.network){
      sameNetwork++;
      // A shared custom network could also contain an unrelated CORTEX app.
      if(a.name!==plan.appName)reject('FOREIGN_NETWORK_MEMBER');
    }
  }
  if(phase==='before-create'&&(own!==0||sameNetwork!==0))
    reject('NETWORK_ALREADY_CLAIMED');
  if(phase==='after-create'&&(own!==1||sameNetwork!==1))
    reject('EXACT_APP_NOT_PROVEN');
  // This is a scoped inventory gate, NOT an attestation of network isolation
  // by a second independent operator or a live TCP connection.
  return Object.freeze({
    phase,network_members:sameNetwork,exact_owned_app_count:own,
    default_network_used:false,mainnetAuthorized:false
  });
}
function decodePublicKey(x) {
  if(typeof x!=='string'||!/^[A-Za-z0-9+/]{43}=$/.test(x))reject('WG_PUBKEY_FORM');
  let bytes;
  try{
    const raw=atob(x);
    bytes=Uint8Array.from(raw,c=>c.charCodeAt(0));
  }catch{reject('WG_PUBKEY_B64');}
  if(bytes.length!==32||bytes.every(b=>b===0))reject('WG_PUBKEY_INVALID');
  // Canonical base64 only; no alternative encodings or unicode whitespace.
  if(btoa(String.fromCharCode(...bytes))!==x)reject('WG_PUBKEY_NONCANONICAL');
}
function validGlobalOrgID(x) {
  // GraphQL organization ID must not be a Fly REST numeric internal ID.
  return typeof x==='string'&&x.length>=4&&x.length<=256&&
    /^[A-Za-z0-9_+=-]+$/.test(x)&&!/^[0-9]+$/.test(x)&&
    !['personal','default','cortex'].includes(x);
}
export const FIXED_6PN_PEER_MUTATION=
  'mutation($input: AddWireGuardPeerInput!) { addWireGuardPeer(input: $input) { network peerip endpointip pubkey } }';
export function exactPrivatePeerMutationSpec(plan,globalOrgID,publicKey) {
  if(!isPlan(plan))reject('BAD_PLAN');
  if(!validGlobalOrgID(globalOrgID))reject('ORG_GLOBAL_ID_UNVERIFIED');
  decodePublicKey(publicKey);
  // CONSTRUCTION ONLY; this object must remain in a private broker. The
  // GraphQL ID is not a permission grant or provider account admission.
  // Explicit ephemeral timeout never substitutes for independent removal.
  return Object.freeze({
    query:FIXED_6PN_PEER_MUTATION,
    variables:Object.freeze({input:Object.freeze({
      organizationId:globalOrgID,name:plan.peerName,network:plan.network,
      pubkey:publicKey,region:'iad',ephemeral:true
    })}),
    sourceOnly:true,mainnetAuthorized:false
  });
}
// OFFLINE SOURCE-ONLY removal contract. The provider schema's
// RemoveWireGuardPeerInput accepts only organizationId and name (other
// optional fields are intentionally never set); it does NOT take pubkey or
// network. The original-run name is therefore derived from the exact plan,
// and an *independent complete* provider inventory must prove final absence.
export const FIXED_6PN_PEER_REMOVE_MUTATION=
  'mutation($input: RemoveWireGuardPeerInput!) { removeWireGuardPeer(input: $input) { organization { id slug } } }';
export function exactPrivatePeerRemovalSpec(plan,globalOrgID){
  if(!isPlan(plan))reject('BAD_PLAN');
  if(!validGlobalOrgID(globalOrgID))reject('ORG_GLOBAL_ID_UNVERIFIED');
  return Object.freeze({
    query:FIXED_6PN_PEER_REMOVE_MUTATION,
    variables:Object.freeze({input:Object.freeze({
      organizationId:globalOrgID,name:plan.peerName
    })}),
    sourceOnly:true,mainnetAuthorized:false
  });
}
export function verifyPrivatePeerRemovalReceipt(plan,globalOrgID,packet){
  if(!isPlan(plan))reject('BAD_PLAN');
  if(!validGlobalOrgID(globalOrgID))reject('ORG_GLOBAL_ID_UNVERIFIED');
  // A mutation response proves no WireGuard peer revocation by itself.
  // Empty GraphQL errors array, extra provider keys or a mismatch are NO-GO.
  if(!keysAre(packet,['data'])||
     !keysAre(packet.data,['removeWireGuardPeer'])||
     !keysAre(packet.data.removeWireGuardPeer,['organization'])||
     !keysAre(packet.data.removeWireGuardPeer.organization,['id','slug'])||
     packet.data.removeWireGuardPeer.organization.id!==globalOrgID||
     packet.data.removeWireGuardPeer.organization.slug!==EXACT_ORG)
    reject('PEER_REMOVE_RECEIPT_UNVERIFIED');
  return Object.freeze({
    originalRunRemovalReceiptShapeVerified:true,
    peerAbsentInIndependentInventoryVerified:false,
    originalGHPrivateKeyStillRunnerLocalUnproven:true,
    actualTunnelVerified:false,mainnetAuthorized:false
  });
}
// Reject syntactically invalid IPv6: a loose fdaa: regex is not proof of
// a routable Fly 6PN peer address. This is purely local URL parsing.
function validFly6PNIPv6(candidate) {
  if(typeof candidate!=='string'||candidate.length<7||candidate.length>45||
     !/^fdaa:/i.test(candidate)||!/^[a-f0-9:]+$/i.test(candidate))return false;
  try {return new URL('http://['+candidate+']/').hostname.startsWith('[fdaa:');}
  catch{return false;}
}
export function verifyPrivatePeerReceipt(plan,publicKey,packet) {
  if(!isPlan(plan))reject('BAD_PLAN');
  decodePublicKey(publicKey);
  if(!object(packet)||packet.errors!==undefined&&
     (!Array.isArray(packet.errors)||packet.errors.length!==0))
    reject('PEER_PROVIDER_ERRORS');
  const peer=packet.data?.addWireGuardPeer;
  if(!object(peer)||peer.network!==plan.network||peer.pubkey!==publicKey||
     !validFly6PNIPv6(peer.peerip)||
     typeof peer.endpointip!=='string'||peer.endpointip.length>253||
     !/^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.gateway\.6pn\.dev$/.test(peer.endpointip))
    reject('PEER_NOT_EXACTLY_PROVEN');
  // Do not publish returned private addresses or the provider's raw body.
  return Object.freeze({
    exactCustomNetworkVerified:true,peerKeyMatchesOriginalGH:true,
    originEndpointDNSObserved:true,privateIPv6Observed:true,
    peerRevokedVerified:false,actualTunnelVerified:false,
    directTLSVerified:false,mainnetAuthorized:false
  });
}

/**
 * SOURCE-ONLY second-readback prerequisite for any future 6PN peer admission.
 * The addWireGuardPeer response by itself is NOT proof that the provider
 * persisted the original name, network and GH-generated key. The caller must
 * obtain a separately authenticated COMPLETE peer inventory from Fly and
 * normalize every item to {name,network,pubkey}; next_cursor must be null.
 * Do not derive the alleged inventory or the count from the mutation reply.
 *
 * This checks consistency of caller-supplied evidence only: it does NOT make
 * a provider request, prove response freshness/independence, authorize peer
 * creation, establish a tunnel or grant mainnet access.
 */
export function verifyIndependentPrivate6PNPeerInventory(plan,originalPublicKey,proof) {
  if(!isPlan(plan))reject('BAD_PLAN');
  decodePublicKey(originalPublicKey);
  if(!keysAre(proof,['peers_http_status','total_peers','next_cursor','peers'])||
     proof.peers_http_status!==200||proof.next_cursor!==null||
     !Number.isSafeInteger(proof.total_peers)||
     proof.total_peers<0||proof.total_peers>200||
     !Array.isArray(proof.peers)||proof.peers.length!==proof.total_peers)
    reject('PEER_READBACK_INCOMPLETE');
  let originalCount=0;
  const names=new Set(),keys=new Set();
  for(const peer of proof.peers){
    if(!keysAre(peer,['name','network','pubkey'])||
       typeof peer.name!=='string'||peer.name.length<1||peer.name.length>150||
       !/^[a-zA-Z0-9_.-]+$/.test(peer.name)||
       typeof peer.network!=='string'||peer.network.length<1||
       peer.network.length>63||!/^[a-z][a-z0-9-]*$/.test(peer.network)||
       names.has(peer.name)||keys.has(peer.pubkey))
      reject('PEER_READBACK_MALFORMED');
    decodePublicKey(peer.pubkey);
    names.add(peer.name);
    keys.add(peer.pubkey);
    if(peer.name===plan.peerName||peer.network===plan.network||
       peer.pubkey===originalPublicKey){
      if(peer.name!==plan.peerName||peer.network!==plan.network||
         peer.pubkey!==originalPublicKey)
        reject('PEER_READBACK_FOREIGN_OR_RENAMED');
      originalCount++;
    }
  }
  if(originalCount!==1)reject('PEER_READBACK_ORIGINAL_ABSENT');
  return Object.freeze({
    exactNamedPeerInCompleteInventory:true,
    solePeerInExactCustomNetwork:true,
    originalGHWireGuardPublicKeyMatches:true,
    providerReadbackAuthenticated:false,
    actualTunnelVerified:false,executedBFTFinalityVerified:false,
    mainnetAuthorized:false
  });
}

// Verify *complete* independently retrieved provider peer records, not a
// mutation reply or caller-filtered roster. No peer named like our original
// run, using the original GH public key, OR still attached to its custom
// network may survive. Foreign CORTEX peers in their own networks are fine.
function verifyRevokedPeerAbsent(plan,originalPublicKey,proof,includeApp){
  if(!isPlan(plan))reject('BAD_PLAN');
  decodePublicKey(originalPublicKey);
  const fields=includeApp?
    ['app_http_status','peers_http_status','total_peers','next_cursor','peers']:
    ['peers_http_status','total_peers','next_cursor','peers'];
  if(!keysAre(proof,fields)||
     includeApp&&proof.app_http_status!==404||
     proof.peers_http_status!==200||proof.next_cursor!==null||
     !Number.isSafeInteger(proof.total_peers)||
     proof.total_peers<0||proof.total_peers>200||
     !Array.isArray(proof.peers)||proof.peers.length!==proof.total_peers)
    reject('TEARDOWN_UNVERIFIED');
  const names=new Set(),keys=new Set();
  for(const peer of proof.peers){
    if(!keysAre(peer,['name','network','pubkey'])||
       typeof peer.name!=='string'||peer.name.length<1||peer.name.length>150||
       !/^[a-zA-Z0-9_.-]+$/.test(peer.name)||
       typeof peer.network!=='string'||peer.network.length<1||
       peer.network.length>63||!/^[a-z][a-z0-9-]*$/.test(peer.network)||
       names.has(peer.name)||keys.has(peer.pubkey)||
       peer.name===plan.peerName||
       peer.network===plan.network||
       peer.pubkey===originalPublicKey)
      reject('PEER_STILL_PRESENT_OR_UNVERIFIED');
    decodePublicKey(peer.pubkey);
    names.add(peer.name);
    keys.add(peer.pubkey);
  }
  return true;
}
export function verifyIndependentPrivate6PNPeerRevocation(plan,originalPublicKey,proof){
  verifyRevokedPeerAbsent(plan,originalPublicKey,proof,false);
  return Object.freeze({
    originalRunPeerAbsentInCompleteProviderInventory:true,
    originalGHWireGuardPublicKeyAbsent:true,
    noOtherPeerInOriginalCustom6PN:true,
    providerReadbackAuthenticated:false,
    actualTunnelVerified:false,mainnetAuthorized:false
  });
}
export function verifyIndependentPrivate6PNTeardown(plan,originalPublicKey,proof) {
  verifyRevokedPeerAbsent(plan,originalPublicKey,proof,true);
  return Object.freeze({
    exactAppAbsentHTTP404:true,originalPeerAbsentInCompleteList:true,
    networkNameMayPersist:true,mainnetAuthorized:false
  });
}
