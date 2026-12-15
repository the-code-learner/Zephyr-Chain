// Explicit protected-main manual NO-Fly probe only.
// The endpoint is fixed to a disposable Zephyr-specific provider Worker.
// A GitHub-issued B-enrollment token cannot authorize the legacy Fly API.
// Do not use a public artifact or a caller-selected URL to establish trust.
import {webcrypto} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {join} from 'node:path';
import {unlinkSync} from 'node:fs';
import {bEnrollmentAudience,requesterSHA256,verifyBRequesterEnrollment}
 from './zephyr-v3-h2-requester-enrollment.mjs';
if(!globalThis.crypto)globalThis.crypto=webcrypto;
const ENDPOINT='https://zephyr-v3-b-main-enrollment-probe.partnerships-536.workers.dev/v3-b-main-probe';
const WORKFLOW='the-code-learner/Zephyr-Chain/.github/workflows/v3-gh-fly-direct.yml@refs/heads/main';
const hash=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v)&&v!=='0'.repeat(64);
const safe=r=>r?.probe==='ZEPHYR_V3_B_MAIN_PROBE_ONLY'&&r.trust_pin_approved===false&&
 r.fly_launch_authorized===false&&r.mainnet_authorized===false;
async function json(response){
 const reader=response.body?.getReader();
 if(!reader)throw Error('missing response');
 const chunks=[];let length=0;
 try{for(;;){const {done,value}=await reader.read();if(done)break;
  length+=value.byteLength;if(length>16384){await reader.cancel();throw Error('oversize response');}
  chunks.push(value);
 }}finally{reader.releaseLock();}
 return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}
async function main(){
 if(process.env.GITHUB_ACTIONS!=='true'||process.env.GITHUB_REPOSITORY!=='the-code-learner/Zephyr-Chain'||
  process.env.GITHUB_EVENT_NAME!=='workflow_dispatch'||process.env.GITHUB_REF!=='refs/heads/main'||
  process.env.GITHUB_WORKFLOW_REF!==WORKFLOW||process.env.GITHUB_WORKFLOW_SHA!==process.env.GITHUB_SHA||
  process.env.ZEPHYR_V3_B_PROBE_ONLY!=='true'||process.env.ZEPHYR_V3_REQUEST_FLY!=='false'||
  process.env.ZEPHYR_V3_PREPARE_H2!=='false'||process.env.ZEPHYR_V3_CONDITIONAL!=='false')
  throw Error('not the explicit main no-Fly probe');
 const scope={sha:process.env.GITHUB_SHA,run:process.env.GITHUB_RUN_ID,attempt:process.env.GITHUB_RUN_ATTEMPT};
 if(!/^[a-f0-9]{40}$/.test(scope.sha)||![scope.run,scope.attempt].every(x=>/^[1-9][0-9]{0,17}$/.test(x)))
  throw Error('invalid runner identity');
 const until=Date.now()+150000;
 let e;
 while(Date.now()<until){
  let r;
  try{const response=await fetch(ENDPOINT+'/challenge',{redirect:'error',signal:AbortSignal.timeout(5000)});
   if(response.status===200)r=await json(response);
   else await response.body?.cancel();
  }catch{}
  if(r){
   if(!safe(r)||r.state!=='PROVIDER_CHALLENGE'||!hash(r.challenge)||
    Object.keys(r.scope||{}).sort().join(',')!=='attempt,run,sha'||
    Object.keys(scope).some(k=>r.scope[k]!==scope[k]))throw Error('provider scope mismatch');
   e={...scope,challenge:r.challenge};break;
  }
  await new Promise(resolve=>setTimeout(resolve,3000));
 }
 if(!e)throw Error('no provider-issued challenge');
 console.log('MAIN_B_PROBE_PROVIDER_SCOPE_MATCHED');
 const bin=join(process.env.RUNNER_TEMP,'zephyr-v3-h2-main-requester-probe');
 const seedPath=join(process.env.RUNNER_TEMP,'zephyr-v3-gh-fly-direct-mldsa.key');
 const env=Object.fromEntries(['RUNNER_TEMP','RUNNER_OS','GITHUB_ACTIONS',
  'GITHUB_REPOSITORY','GITHUB_EVENT_NAME','GITHUB_REF','GITHUB_WORKFLOW_REF',
  'GITHUB_SHA','GITHUB_RUN_ID','GITHUB_RUN_ATTEMPT'].map(k=>[k,process.env[k]]));
 const go=extra=>execFileSync(bin,['-sha='+scope.sha,'-run='+scope.run,'-attempt='+scope.attempt,...extra],{
  env,encoding:'utf8',timeout:10000,maxBuffer:16384,stdio:['ignore','pipe','pipe']});
 const pin=go(['-mode=issue-key','-out='+seedPath]).trim();
 try{
  if(!hash(pin))throw Error('invalid original Go fingerprint');
  const url=new URL(process.env.ACTIONS_ID_TOKEN_REQUEST_URL);
  if(url.protocol!=='https:'||!url.hostname.endsWith('.actions.githubusercontent.com')||
    url.username||url.password||url.port||!process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN)
   throw Error('invalid GitHub OIDC endpoint');
  url.searchParams.set('audience',bEnrollmentAudience(pin,e.challenge));
  const response=await fetch(url,{headers:{Authorization:'Bearer '+process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN},
   redirect:'error',signal:AbortSignal.timeout(10000)});
  if(!response.ok)throw Error('OIDC request failed');
  const token=(await json(response)).value;
  if(typeof token!=='string'||token.length>14000)throw Error('invalid OIDC response');
  const digest=await requesterSHA256(new TextEncoder().encode(token));
  const proof=JSON.parse(go(['-mode=prove-b-requester','-b-challenge='+e.challenge,
   '-b-requester-sha256='+pin,'-b-oidc-sha256='+digest]));
  const authorization='Bearer '+token;
  const local=await verifyBRequesterEnrollment({authorization,proof},e);
  if(!local||local.labOnly!==false||local.requesterSHA256!==pin||
   local.fly_launch_authorized!==false||local.mainnet_authorized!==false)throw Error('local proof rejected');
  console.log('MAIN_B_PROBE_LOCAL_VERIFIED');
  const send=async p=>{
   const response=await fetch(ENDPOINT+'/consume',{method:'POST',redirect:'error',
    signal:AbortSignal.timeout(15000),headers:{'Content-Type':'application/json',Authorization:authorization},
    body:JSON.stringify(p)});
   const r=await json(response);
   if(!safe(r))throw Error('unsafe provider response');
   const state=typeof r.state==='string'&&/^[A-Z_]{1,80}$/.test(r.state)?r.state:'UNKNOWN';
   console.log('MAIN_B_PROBE_HTTP '+response.status+' '+state);
   return {status:response.status,state,scopeMatches:Object.keys(scope).every(k=>r[k]===scope[k]),pinMatches:r.requesterSHA256===pin};
  };
  const altered=Buffer.from(proof.signatureB64,'base64');altered[0]^=1;
  const bad=await send({...proof,signatureB64:altered.toString('base64')});
  if(bad.status!==409||bad.state!=='NO_GO_REQUESTER_PROOF')throw Error('tamper refusal missing');
  const results=await Promise.all(Array.from({length:8},()=>send(proof)));
  const winners=results.filter(r=>r.status===200&&r.state==='CANDIDATE_RECORDED_NO_TRUST_APPROVAL');
  if(winners.length!==1||!winners[0].scopeMatches||!winners[0].pinMatches||
    results.filter(r=>r.status===409&&r.state==='NO_GO_CHALLENGE_NOT_CONSUMED').length!==7)
   throw Error('provider one-use mismatch');
  const replay=await send(proof);
  if(replay.status!==409||replay.state!=='NO_GO_CHALLENGE_NOT_CONSUMED')throw Error('replay refusal missing');
  console.log('REAL_PROTECTED_MAIN_B_REQUESTER_D1_PROBE_PASS: public fingerprint '+pin+'; no approval, Fly or mainnet authorization');
 }finally{unlinkSync(seedPath);}
}
main().catch(()=>{console.error('NO-GO: protected-main requester probe failed');process.exitCode=1;});
