// Source-only B requester proof of possession. No Worker route, database,
// trust enrollment or Fly authorization. A provider must independently
// issue/consume a one-use challenge and approve the resulting public pin.
const REPO='the-code-learner/Zephyr-Chain';
const IMMUTABLE='the-code-learner@142033899/Zephyr-Chain@1014484821';
const JWKS='https://token.actions.githubusercontent.com/.well-known/jwks';
const PROTOCOL='zephyr/v3/h2/b-requester-proof/1';
const PERMIT_PROTOCOL='zephyr/v3/h2/b-requester-permit-proof/1';
const SHA=/^[a-f0-9]{40}$/;
const HEX=/^[a-f0-9]{64}$/;
const RUN=/^[1-9][0-9]{0,17}$/;
const KEYS='attempt,challenge,protocol,publicKeyB64,run,sha,signatureB64';
const PERMIT_KEYS='attempt,challenge,permitSHA256,protocol,publicKeyB64,run,sha,signatureB64';
const MAX_SECONDS=30;
const plain=v=>v!==null&&typeof v==='object'&&!Array.isArray(v)&&
  (Object.getPrototypeOf(v)===Object.prototype||Object.getPrototypeOf(v)===null);
const hash=v=>typeof v==='string'&&HEX.test(v)&&v!=='0'.repeat(64);
const sha=v=>typeof v==='string'&&SHA.test(v);
const run=v=>typeof v==='string'&&RUN.test(v);
const unix=v=>Number.isSafeInteger(v)&&v>0;
const clockValue=clock=>{try{const n=clock();return unix(n)?n:null;}catch{return null;}};
const bytes=v=>new TextEncoder().encode(v);
export async function requesterSHA256(raw){
  const digest=new Uint8Array(await crypto.subtle.digest('SHA-256',raw));
  return Array.from(digest,b=>b.toString(16).padStart(2,'0')).join('');
}
function audience(pin,challenge,lab){
  if(!hash(pin)||!hash(challenge))throw Error('invalid B key or challenge');
  return (lab?'zephyr-v3-h2-b-key-lab-v1:':'zephyr-v3-h2-b-key-v1:')+pin+':'+challenge;
}
export function bEnrollmentAudience(pin,challenge){return audience(pin,challenge,false);}
export function labBEnrollmentAudience(pin,challenge){return audience(pin,challenge,true);}
export function bRequesterProofMessage(scope,pin,tokenDigest){
  return bytes(JSON.stringify([PROTOCOL,scope.sha,scope.run,scope.attempt,
    scope.challenge,pin,tokenDigest]));
}
// Distinct admission audience and signed message; the enrollment bearer
// and signature are never valid for a permit claim.
export function bPermitAudience(pin,challenge,permit){
  if(!hash(pin)||!hash(challenge)||!hash(permit))throw Error('invalid B permit binding');
  return 'zephyr-v3-h2-b-permit-v1:'+pin+':'+challenge+':'+permit;
}
export function bRequesterPermitProofMessage(scope,pin,tokenDigest){
  return bytes(JSON.stringify([PERMIT_PROTOCOL,scope.sha,scope.run,scope.attempt,
    scope.challenge,pin,scope.permitSHA256,tokenDigest]));
}
function strictBase64(v,size){
  if(typeof v!=='string'||v.length!==4*Math.ceil(size/3))return null;
  try{
    const raw=atob(v);
    if(raw.length!==size||btoa(raw)!==v)return null;
    return Uint8Array.from(raw,c=>c.charCodeAt(0));
  }catch{return null;}
}
function jwtBytes(v){
  if(typeof v!=='string'||v.length>14000||!/^[A-Za-z0-9_-]+$/.test(v))
    throw Error('invalid JWT');
  const raw=atob(v.replace(/-/g,'+').replace(/_/g,'/'));
  if(raw.length>8192)throw Error('oversize JWT');
  return Uint8Array.from(raw,c=>c.charCodeAt(0));
}
async function boundedJSON(response){
  if(!response.body)throw Error('missing JWKS body');
  const reader=response.body.getReader(), chunks=[];
  let size=0;
  try{
    for(;;){
      const {done,value}=await reader.read();
      if(done)break;
      size+=value.byteLength;
      if(size>65536){await reader.cancel();throw Error('oversize JWKS');}
      chunks.push(value);
    }
  }finally{reader.releaseLock();}
  const raw=new Uint8Array(size);
  let offset=0;
  for(const chunk of chunks){raw.set(chunk,offset);offset+=chunk.length;}
  return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw));
}
function scopeAllowed(e,lab,permitMode){
  if(!plain(e)||!sha(e.sha)||!run(e.run)||!run(e.attempt)||!hash(e.challenge))
    return false;
  const keys=Object.keys(e).sort().join(',');
  if(permitMode)return !lab&&keys==='attempt,challenge,permitSHA256,requesterSHA256,run,sha'&&
    hash(e.permitSHA256)&&hash(e.requesterSHA256);
  return lab?keys==='attempt,challenge,ref,run,sha,workflowSHA'&&
    typeof e.ref==='string'&&/^refs\/pull\/[1-9][0-9]*\/merge$/.test(e.ref)&&sha(e.workflowSHA):
    keys==='attempt,challenge,run,sha';
}
function claimsAllowed(c,e,aud,now,lab){
  const ref=lab?e.ref:'refs/heads/main';
  const file=lab?'v3-h2-requester-enrollment.yml':'v3-gh-fly-direct.yml';
  const workflow=REPO+'/.github/workflows/'+file+'@'+ref;
  const subject=lab?'pull_request':'ref:refs/heads/main';
  return plain(c)&&c.iss==='https://token.actions.githubusercontent.com'&&
    c.aud===aud&&c.repository===REPO&&String(c.repository_id)==='1014484821'&&
    String(c.repository_owner_id)==='142033899'&&c.repository_visibility==='public'&&
    c.runner_environment==='github-hosted'&&c.ref===ref&&
    c.event_name===(lab?'pull_request':'workflow_dispatch')&&
    c.workflow_ref===workflow&&c.workflow_sha===(lab?e.workflowSHA:e.sha)&&
    (c.job_workflow_ref===undefined||c.job_workflow_ref===workflow)&&
    (c.job_workflow_sha===undefined||c.job_workflow_sha===(lab?e.workflowSHA:e.sha))&&
    (c.sub==='repo:'+REPO+':'+subject||c.sub==='repo:'+IMMUTABLE+':'+subject)&&
    c.sha===e.sha&&String(c.run_id)===e.run&&String(c.run_attempt)===e.attempt&&
    [c.iat,c.nbf,c.exp].every(unix)&&now-c.iat>=-30&&now-c.iat<=300&&
    c.nbf<=now+30&&c.exp>now&&c.exp>c.iat&&c.exp<=now+900;
}
async function verify(input,expected,fetcher,clock,lab,permitMode=false){
  try{
    if(!plain(input)||Object.keys(input).sort().join(',')!=='authorization,proof'||
      !scopeAllowed(expected,lab,permitMode)||typeof fetcher!=='function'||typeof clock!=='function')return null;
    const e=Object.freeze({...expected});
    const p=input.proof;
    if(!plain(p)||Object.keys(p).sort().join(',')!==(permitMode?PERMIT_KEYS:KEYS)||
      p.protocol!==(permitMode?PERMIT_PROTOCOL:PROTOCOL)||p.sha!==e.sha||p.run!==e.run||
      p.attempt!==e.attempt||p.challenge!==e.challenge||
      (permitMode&&p.permitSHA256!==e.permitSHA256))return null;
    const pub=strictBase64(p.publicKeyB64,1952),sig=strictBase64(p.signatureB64,3309);
    const authorization=input.authorization;
    if(!pub||!sig||typeof authorization!=='string'||
      !/^Bearer [A-Za-z0-9._-]{300,14000}$/.test(authorization))return null;
    const now=clockValue(clock);
    if(now===null)return null;
    const token=authorization.slice(7),parts=token.split('.');
    if(parts.length!==3)return null;
    const decode=v=>JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(jwtBytes(v)));
    const header=decode(parts[0]),claims=decode(parts[1]);
    const pin=await requesterSHA256(pub);
    if(permitMode&&pin!==e.requesterSHA256)return null;
    const aud=permitMode?bPermitAudience(pin,e.challenge,e.permitSHA256):audience(pin,e.challenge,lab);
    if(!plain(header)||header.alg!=='RS256'||typeof header.kid!=='string'||
      !/^[A-Za-z0-9._-]{1,120}$/.test(header.kid)||
      !claimsAllowed(claims,e,aud,now,lab))return null;
    // Workerd supports manual redirects without the new fetch_redirect_error
    // flag; never follow a redirect, and accept only direct HTTP 200.
    const response=await fetcher(JWKS,{method:'GET',redirect:'manual',
      signal:AbortSignal.timeout(6000),headers:{Accept:'application/json'}});
    if(response.status!==200||response.redirected)return null;
    const keys=(await boundedJSON(response)).keys;
    if(!Array.isArray(keys)||keys.length>30)return null;
    const matches=keys.filter(k=>plain(k)&&k.kid===header.kid&&k.kty==='RSA'&&
      (!k.alg||k.alg==='RS256')&&k.use==='sig'&&typeof k.n==='string'&&typeof k.e==='string');
    if(matches.length!==1)return null;
    const rsa=await crypto.subtle.importKey('jwk',matches[0],
      {name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['verify']);
    if(!await crypto.subtle.verify('RSASSA-PKCS1-v1_5',rsa,jwtBytes(parts[2]),
      bytes(parts[0]+'.'+parts[1])))return null;
    const afterOIDC=clockValue(clock);
    if(afterOIDC===null||afterOIDC<now||afterOIDC-now>MAX_SECONDS||
      !claimsAllowed(claims,e,aud,afterOIDC,lab))return null;
    const tokenDigest=await requesterSHA256(bytes(token));
    const key=await crypto.subtle.importKey('raw-public',pub,{name:'ML-DSA-65'},false,['verify']);
    if(!await crypto.subtle.verify({name:'ML-DSA-65'},key,sig,
      permitMode?bRequesterPermitProofMessage(e,pin,tokenDigest):bRequesterProofMessage(e,pin,tokenDigest)))return null;
    const end=clockValue(clock);
    if(end===null||end<afterOIDC||end-now>MAX_SECONDS||
      !claimsAllowed(claims,e,aud,end,lab))return null;
    // Not a reservation. The challenge must still be consumed atomically
    // and the key approved by the independent operator/provider.
    return Object.freeze({sha:e.sha,run:e.run,attempt:e.attempt,
      challenge:e.challenge,requesterSHA256:pin,expiresAtUnix:claims.exp,
      ...(permitMode?{permitSHA256:e.permitSHA256,issuedAtUnix:claims.iat}:{}),
      labOnly:lab,fly_launch_authorized:false,mainnet_authorized:false});
  }catch{return null;}
}
export function verifyBRequesterEnrollment(input,expected,{
  fetcher=fetch,clock=()=>Math.floor(Date.now()/1000)
}={}){
  return verify(input,expected,fetcher,clock,false);
}
// Distinct audience + workflow + subject. Cannot authenticate to the
// existing production Fly controller or the protected-main B verifier.
export function verifyLabBRequesterEnrollment(input,expected,{
  fetcher=fetch,clock=()=>Math.floor(Date.now()/1000)
}={}){
  return verify(input,expected,fetcher,clock,true);
}

// Native protected-main permit possession proof. Independently configured
// B fingerprint and challenge are required; the permit digest is checked
// again against the signed attestation by the enrolled claim composer.
// This verifier is stateless and cannot itself consume a permit.
export function verifyBRequesterPermitPossession(input,expected,{
  fetcher=fetch,clock=()=>Math.floor(Date.now()/1000)
}={}){
  return verify(input,expected,fetcher,clock,false,true);
}
