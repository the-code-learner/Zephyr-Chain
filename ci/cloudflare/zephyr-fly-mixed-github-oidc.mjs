// Standalone GH Actions OIDC verifier for a Zephyr-only Cloudflare Fly launcher.
// NEVER trusts user-supplied run/commit/job metadata without a verified RS256 JWT.
// No Cloudflare, Fly, GitHub repository credentials are written to source.
const ISS='https://token.actions.githubusercontent.com';
const JWKS=ISS+'/.well-known/jwks';
const REPO='the-code-learner/Zephyr-Chain';
const REPO_ID='1014484821';
const OWNER_ID='142033899';
const BRANCH='refs/heads/feature/p0-gh-fly-live-validator-coordination-20261210';
const WORKFLOW=REPO+'/.github/workflows/v2-mixed-gh-fly-live.yml@'+BRANCH;
const AUD='zephyr-v2-fly-mixed-worker-v1';
const SUB='repo:'+REPO+':ref:'+BRANCH;
const HEX40=/^[a-f0-9]{40}$/;
const HEX32=/^[a-f0-9]{32}$/;
const NUM=/^[1-9][0-9]{0,17}$/;
const HOST=/^[a-z0-9-]{4,80}\.tunnl\.gg$/;

function decodeB64Url(input) {
  if(typeof input!=='string'||input.length>14000||
     !/^[A-Za-z0-9_-]+$/.test(input))throw Error('BAD_B64_URL');
  const raw=atob(input.replace(/-/g,'+').replace(/_/g,'/'));
  return Uint8Array.from(raw,c=>c.charCodeAt(0));
}
function jsonPart(part) {
  const b=decodeB64Url(part);
  if(b.length>8192)throw Error('OIDC_SEGMENT_TOO_LONG');
  return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(b));
}
function fail(){return {ok:false,reason:'UNTRUSTED_GITHUB_OIDC'};}
export const ZEPHYR_FLY_OIDC_CONTEXT=Object.freeze({
  issuer:ISS,repo:REPO,repoId:REPO_ID,ownerId:OWNER_ID,
  workflow:WORKFLOW,ref:BRANCH,audience:AUD,
});
export async function verifyZephyrFlyOIDC(
  token,{fetcher=fetch,now=Date.now(),subtle=crypto.subtle}={}
) {
  try {
    if(typeof token!=='string'||token.length>14000||
       token.length<200)return fail();
    const parts=token.split('.');
    if(parts.length!==3)return fail();
    const header=jsonPart(parts[0]),claims=jsonPart(parts[1]);
    if(typeof header!=='object'||!header||
       header.alg!=='RS256'||typeof header.kid!=='string'||
       header.kid.length>120||!header.kid||!claims||
       typeof claims!=='object')return fail();
    if(claims.iss!==ISS||claims.aud!==AUD||
       claims.repository!==REPO||
       String(claims.repository_id)!==REPO_ID||
       String(claims.repository_owner_id)!==OWNER_ID||
       claims.repository_visibility!=='public'||
       claims.ref!==BRANCH||claims.sub!==SUB||
       claims.workflow_ref!==WORKFLOW||claims.event_name!=='push'||
       !HEX40.test(claims.sha||'')||
       !NUM.test(String(claims.run_id))||
       !NUM.test(String(claims.run_attempt))||
       !Number.isSafeInteger(now))return fail();
    const seconds=Math.floor(now/1000);
    const iat=claims.iat,nbf=claims.nbf,exp=claims.exp;
    if(![iat,nbf,exp].every(Number.isSafeInteger)||
       iat>seconds+30||iat<seconds-8*60||
       nbf>seconds+30||exp<seconds-30||exp>seconds+15*60)
      return fail();
    let response;
    try{
      response=await fetcher(JWKS,{method:'GET',redirect:'manual',
        signal:AbortSignal.timeout(6000),
        headers:{Accept:'application/json'}});
    }catch{return fail();}
    if(response.status!==200||response.redirected)return fail();
    const raw=await response.text();
    if(!raw||raw.length>65536)return fail();
    const jwks=JSON.parse(raw);
    if(!Array.isArray(jwks?.keys)||jwks.keys.length>30)return fail();
    const choices=jwks.keys.filter(k=>k.kid===header.kid&&k.kty==='RSA'&&
      (!k.alg||k.alg==='RS256')&&k.use==='sig'&&
      typeof k.n==='string'&&typeof k.e==='string');
    if(choices.length!==1)return fail();
    const key=await subtle.importKey('jwk',choices[0],
      {name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['verify']);
    const valid=await subtle.verify('RSASSA-PKCS1-v1_5',key,
      decodeB64Url(parts[2]),new TextEncoder().encode(parts[0]+'.'+parts[1]));
    if(!valid)return fail();
    return {ok:true,reason:'VERIFIED_GITHUB_RUN_OIDC',context:{
      sourceSHA:claims.sha,runID:String(claims.run_id),
      runAttempt:String(claims.run_attempt),ref:BRANCH,workflow:WORKFLOW,
    }};
  }catch{return fail();}
}
export function validateZephyrFlyLaunchBody(value,context) {
  if(!context||context.ref!==BRANCH||context.workflow!==WORKFLOW||
     typeof value!=='object'||!value||Array.isArray(value)||
     Object.keys(value).sort().join(',')!==
       'callbackSecret,nonce,relayHost,runAttempt,runID,sourceSHA')return null;
  if(value.sourceSHA!==context.sourceSHA||
     value.runID!==context.runID||
     value.runAttempt!==context.runAttempt||
     !HEX40.test(value.sourceSHA)||
     !HEX32.test(value.nonce||'')||
     !/^[a-f0-9]{64}$/.test(value.callbackSecret||'')||
     !HOST.test(value.relayHost||''))return null;
  return {sourceSHA:value.sourceSHA,runID:Number(value.runID),
    runAttempt:Number(value.runAttempt),nonce:value.nonce,
    relayHost:value.relayHost,callbackSecret:value.callbackSecret,
    workflow:WORKFLOW};
}
