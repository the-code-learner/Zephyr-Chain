// Research-only authenticated OFFLINE Go FIPS204 attestation adapter.
// No live Worker route or Fly permission. Native Web Crypto ML-DSA-65
// verification requires modern algorithm support (Cloudflare compatibility
// flag webcrypto_modern_algorithms). Unsupported runtimes fail closed.

const PROTOCOL='zephyr/v3/gh-fly/go-verified-d1-attestation/1';
const RESPONDER_PROTOCOL='zephyr/v3/gh-fly/go-verified-responder-d1-attestation/1';
const GRANT_FIELDS=['responderSHA256','responderGrantSHA256','grantFromUnix','grantUntilUnix'];
const SHA=/^[a-f0-9]{40}$/;
const HEX=/^[a-f0-9]{64}$/;
const RUN=/^[1-9][0-9]{0,17}$/;
const FIELDS=[
  'permitSHA256','sourceSHA','sourceRun','sourceAttempt',
  'sourceRequesterSHA256','deploymentSHA','deploymentRun','deploymentAttempt',
  'deploymentRequesterSHA256','operatorAuthoritySHA256','sourceEnrollmentSHA256',
  'sourceOriginalPacketSHA256','validFromUnix','validUntilUnix'
];
const RECEIPT_KEYS=[...FIELDS].sort().join(',');
const ENVELOPE_KEYS='issuedUnix,protocol,receipt,signatureB64,verifierPublicKeyB64';
// Admission takes at most 90 seconds in the underlying gate. Accept at
// most 210 seconds of existing age so final CAS cannot be beyond 300s.
const MAX_INITIAL_AGE=210;
const MAX_EARLY_SKEW=30;
function plain(x){
  return x!==null&&typeof x==='object'&&!Array.isArray(x)&&
    (Object.getPrototypeOf(x)===Object.prototype||Object.getPrototypeOf(x)===null);
}
function hash(x){return typeof x==='string'&&HEX.test(x)&&x!=='0'.repeat(64);}
function validUnix(x){return Number.isSafeInteger(x)&&x>0;}
function canonicalB64(x,bytes){
  if(typeof x!=='string'||x.length!==Math.ceil(bytes/3)*4)return null;
  try{
    const decoded=atob(x);
    if(decoded.length!==bytes||btoa(decoded)!==x)return null;
    return Uint8Array.from(decoded,c=>c.charCodeAt(0));
  }catch{return null;}
}
function receiptShape(r,grant){
  if(!plain(r)||Object.keys(r).sort().join(',')!==(grant?[...FIELDS,...GRANT_FIELDS].sort().join(','):RECEIPT_KEYS))return false;
  if(grant&&(!hash(r.responderSHA256)||!hash(r.responderGrantSHA256)||
    !validUnix(r.grantFromUnix)||!validUnix(r.grantUntilUnix)||r.grantFromUnix<r.validFromUnix||
    r.grantUntilUnix>r.validUntilUnix||r.grantUntilUnix<=r.grantFromUnix))return false;
  return FIELDS.every(k=>{
    if(k.endsWith('SHA256'))return hash(r[k]);
    if(k.endsWith('SHA'))return typeof r[k]==='string'&&SHA.test(r[k]);
    if(k.endsWith('Run')||k.endsWith('Attempt'))
      return typeof r[k]==='string'&&RUN.test(r[k]);
    return validUnix(r[k]);
  })&&r.validUntilUnix>r.validFromUnix&&
    r.validUntilUnix-r.validFromUnix<=1200;
}
function message(r,pin,issued,grant){
  return new TextEncoder().encode(JSON.stringify([
    grant?RESPONDER_PROTOCOL:PROTOCOL,issued,pin,...FIELDS.map(k=>r[k]),...(grant?GRANT_FIELDS.map(k=>r[k]):[])
  ]));
}
// Cryptographic proof only: the caller must supply independently authenticated
// pins, live B identity and trusted time. No OIDC, D1, or Fly authorization.
export function verifyH2GoAttestation(a,pin,source,identity,deploymentPin,now){
  return verifyAttestation(a,pin,source,identity,deploymentPin,now,null);
}
export function verifyH2GoResponderAttestation(a,pin,source,identity,deploymentPin,now,responder){
  if(!plain(responder)||!hash(responder.responderSHA256)||!hash(responder.responderGrantSHA256)||
    [pin,source?.sourceRequesterSHA256,source?.operatorAuthoritySHA256,deploymentPin].includes(responder.responderSHA256))
    return null;
  return verifyAttestation(a,pin,source,identity,deploymentPin,now,Object.freeze({...responder}));
}
async function verifyAttestation(a,pin,source,identity,deploymentPin,now,grant){
  if(!hash(pin)||!plain(source)||!plain(identity)||!hash(deploymentPin)||
    pin===source.sourceRequesterSHA256||pin===source.operatorAuthoritySHA256||pin===deploymentPin)
    return null;
  if(!plain(a)||Object.keys(a).sort().join(',')!==ENVELOPE_KEYS||
    a.protocol!==(grant?RESPONDER_PROTOCOL:PROTOCOL)||!validUnix(a.issuedUnix)||!validUnix(now)||
    now<a.issuedUnix-MAX_EARLY_SKEW||now-a.issuedUnix>MAX_INITIAL_AGE||
    !receiptShape(a.receipt,grant))return null;
  // Snapshot untrusted JSON scalars before any asynchronous crypto.
  const issued=a.issuedUnix;
  const r=Object.freeze({...a.receipt});
  if(grant&&(r.responderSHA256!==grant.responderSHA256||r.responderGrantSHA256!==grant.responderGrantSHA256||
    issued<r.grantFromUnix||issued>=r.grantUntilUnix||now<r.grantFromUnix||now>=r.grantUntilUnix))return null;
  const pub=canonicalB64(a.verifierPublicKeyB64,1952);
  const sig=canonicalB64(a.signatureB64,3309);
  if(!pub||!sig||issued<r.validFromUnix-30||issued>=r.validUntilUnix||
    now>=r.validUntilUnix||r.sourceSHA!==source.sourceSHA||
    r.sourceRun!==source.sourceRun||r.sourceAttempt!==source.sourceAttempt||
    r.sourceRequesterSHA256!==source.sourceRequesterSHA256||
    r.operatorAuthoritySHA256!==source.operatorAuthoritySHA256||
    r.deploymentSHA!==identity.sha||r.deploymentRun!==identity.run||
    r.deploymentAttempt!==identity.attempt||r.deploymentRequesterSHA256!==deploymentPin)
    return null;
  try{
    const digest=new Uint8Array(await crypto.subtle.digest('SHA-256',pub));
    const actual=Array.from(digest,b=>b.toString(16).padStart(2,'0')).join('');
    if(actual!==pin)return null;
    const key=await crypto.subtle.importKey('raw-public',pub,
      {name:'ML-DSA-65'},false,['verify']);
    if(!await crypto.subtle.verify({name:'ML-DSA-65'},key,sig,message(r,pin,issued,grant)))
      return null;
    return r;
  }catch{return null;}
}

