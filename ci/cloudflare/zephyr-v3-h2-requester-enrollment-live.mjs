// Same-repository PR laboratory, real GitHub OIDC + native ML-DSA-65.
// Bearer stays in JS memory. Go owns the exclusive runner-local seed.
// No artifact, Fly, Worker or D1 access.
import {webcrypto} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {join} from 'node:path';
import {unlinkSync} from 'node:fs';
import {labBEnrollmentAudience,requesterSHA256,
  verifyLabBRequesterEnrollment,verifyBRequesterEnrollment}
  from './zephyr-v3-h2-requester-enrollment.mjs';
if(!globalThis.crypto)globalThis.crypto=webcrypto;
async function main(){
  if(process.env.GITHUB_ACTIONS!=='true'||process.env.GITHUB_REPOSITORY!=='the-code-learner/Zephyr-Chain'||
    process.env.GITHUB_EVENT_NAME!=='pull_request'||!/^refs\/pull\/[1-9][0-9]*\/merge$/.test(process.env.GITHUB_REF||''))
    throw Error('not the isolated PR runner');
  const e={sha:process.env.GITHUB_SHA,run:process.env.GITHUB_RUN_ID,
    attempt:process.env.GITHUB_RUN_ATTEMPT,ref:process.env.GITHUB_REF,
    workflowSHA:process.env.GITHUB_WORKFLOW_SHA,
    challenge:Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('hex')};
  // One-off same-repository PR lab only. No operational credential audience.
  const endpoint=process.env.ZEPHYR_V3_TEMP_B_LAB;
  if(endpoint&&endpoint!=='https://zephyr-v3-b-enrollment-probe-440-20261215.partnerships-536.workers.dev/v3-b-lab')throw Error('wrong lab endpoint');
  if(endpoint){
    const until=Date.now()+150000;
    let issued;
    while(Date.now()<until){
      try{
        const res=await fetch(endpoint+'/challenge',{redirect:'error',signal:AbortSignal.timeout(5000)});
        if(res.ok){issued=await res.json();break;}
      }catch{}
      await new Promise(resolve=>setTimeout(resolve,3000));
    }
    console.log('REMOTE_B_LAB_CHALLENGE_HTTP '+(issued?'RECEIVED':'MISSING'));
    if(issued)console.log('REMOTE_B_LAB_SCOPE_MATCH '+['sha','run','attempt','ref','workflowSHA'].map(k=>k+':'+(issued.scope?.[k]===e[k])).join(' '));
    if(!issued||issued.state!=='LAB_CHALLENGE'||issued.probe!=='ZEPHYR_V3_B_LAB_ONLY'||
      issued.trust_pin_approved!==false||issued.fly_launch_authorized!==false||
      !/^[a-f0-9]{64}$/.test(issued.challenge)||
      ['sha','run','attempt','ref','workflowSHA'].some(k=>issued.scope?.[k]!==e[k]))
      throw Error('provider scope/challenge missing');
    e.challenge=issued.challenge;
    console.log('REMOTE_B_LAB_CHALLENGE_MATCHED');
  }
  const bin=join(process.env.RUNNER_TEMP,'zephyr-v3-h2-requester-lab');
  const seedPath=join(process.env.RUNNER_TEMP,'zephyr-v3-gh-fly-direct-mldsa.key');
  // Child does not inherit bearer minting credentials or the JWT. Only
  // public digest arguments and the fixed runner-local seed path are used.
  const env=Object.fromEntries(['RUNNER_TEMP','RUNNER_OS','GITHUB_ACTIONS',
    'GITHUB_REPOSITORY','GITHUB_EVENT_NAME','GITHUB_REF','GITHUB_WORKFLOW_REF',
    'GITHUB_SHA','GITHUB_RUN_ID','GITHUB_RUN_ATTEMPT'].map(k=>[k,process.env[k]]));
  const args=['-sha='+e.sha,'-run='+e.run,'-attempt='+e.attempt];
  const go=extra=>execFileSync(bin,[...args,...extra],{
    env,encoding:'utf8',timeout:10000,maxBuffer:16384,stdio:['ignore','pipe','pipe']
  });
  const pin=go(['-mode=issue-b-requester-lab-key','-out='+seedPath]).trim();
  console.log('REMOTE_B_LAB_GO_KEY_ISSUED');
  if(!/^[a-f0-9]{64}$/.test(pin))throw Error('invalid Go fingerprint');
  try{
  const url=new URL(process.env.ACTIONS_ID_TOKEN_REQUEST_URL);
  if(url.protocol!=='https:'||!url.hostname.endsWith('.actions.githubusercontent.com')||
    url.username||url.password||url.port||!process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN)
    throw Error('invalid GitHub OIDC endpoint');
  url.searchParams.set('audience',labBEnrollmentAudience(pin,e.challenge));
  const response=await fetch(url,{headers:{
    Authorization:'Bearer '+process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN
  },redirect:'error',signal:AbortSignal.timeout(10000)});
  if(!response.ok)throw Error('GitHub OIDC request failed');
  const token=(await response.json()).value;
  if(typeof token!=='string'||token.length>14000)throw Error('invalid GitHub response');
  console.log('REMOTE_B_LAB_OIDC_ISSUED');
  const digest=await requesterSHA256(new TextEncoder().encode(token));
  const proof=JSON.parse(go(['-mode=prove-b-requester-lab',
    '-b-challenge='+e.challenge,'-b-requester-sha256='+pin,
    '-b-oidc-sha256='+digest]));
  if(await requesterSHA256(Buffer.from(proof.publicKeyB64,'base64'))!==pin)
    throw Error('Go proof substituted requester');
  console.log('REMOTE_B_LAB_GO_PROOF');
  const sig=Buffer.from(proof.signatureB64,'base64');
  const authorization='Bearer '+token;
  const ok=await verifyLabBRequesterEnrollment({authorization,proof},e);
  if(!ok||ok.requesterSHA256!==pin||ok.labOnly!==true||ok.fly_launch_authorized!==false)
    throw Error('live GitHub OIDC and requester proof rejected');
  const corrupted=new Uint8Array(sig);corrupted[0]^=1;
  if(await verifyLabBRequesterEnrollment({authorization,proof:{...proof,
    signatureB64:Buffer.from(corrupted).toString('base64')}},e)!==null)
    throw Error('altered proof accepted');
  const {ref,workflowSHA,...productionScope}=e;
  if(await verifyBRequesterEnrollment({authorization,proof},productionScope)!==null)
    throw Error('lab credential accepted as deployment B');
  if(endpoint){
    console.log('REMOTE_B_LAB_LOCAL_VERIFIED');
    const send=async p=>{
      const response=await fetch(endpoint+'/consume',{method:'POST',redirect:'error',
        signal:AbortSignal.timeout(15000),headers:{'Content-Type':'application/json',Authorization:authorization},
        body:JSON.stringify(p)});
      const result=await response.json();
      console.log('REMOTE_B_LAB_HTTP_STATUS '+response.status+' '+(typeof result.state==='string'&&/^[A-Z_]{1,80}$/.test(result.state)?result.state:'UNKNOWN'));
      console.log('REMOTE_B_LAB_STAGE '+(typeof result.diagnostic==='string'&&/^[A-Z_]{1,32}$/.test(result.diagnostic)?result.diagnostic:'UNKNOWN'));
      if(result.probe!=='ZEPHYR_V3_B_LAB_ONLY'||result.trust_pin_approved!==false||
        result.fly_launch_authorized!==false||result.mainnet_authorized!==false)throw Error('unsafe lab response');
      return {status:response.status,...result};
    };
    const bad=await send({...proof,signatureB64:Buffer.from(corrupted).toString('base64')});
    if(bad.status!==409||bad.state!=='NO_GO_REQUESTER_PROOF')throw Error('tampered remote proof accepted');
    const results=await Promise.all(Array.from({length:8},()=>send(proof)));
    const winners=results.filter(r=>r.status===200&&r.state==='LAB_CANDIDATE_RECORDED_NO_TRUST_APPROVAL');
    if(winners.length!==1||winners[0].requesterSHA256!==pin||
      results.filter(r=>r.status===409&&r.state==='NO_GO_CHALLENGE_NOT_CONSUMED').length!==7)
      throw Error('remote CAS mismatch');
    const again=await send(proof);
    if(again.status!==409||again.state!=='NO_GO_CHALLENGE_NOT_CONSUMED')throw Error('remote replay accepted');
    console.log('REAL_GO_OIDC_CLOUDFLARE_D1_LAB_PASS: provider challenge, genuine Go key and GitHub-issued lab JWT, native Cloudflare verify, one of eight atomic D1 candidates, tamper and replay refused. Public fingerprint '+pin);
  }
  console.log('REAL_GO_GITHUB_B_REQUESTER_LAB_PASS: Go-owned ML-DSA-65 key and GitHub-issued JWT bound; modified signature and production admission refused; no Fly launch.');
  }finally{unlinkSync(seedPath);}
}
main().catch(()=>{console.error('NO-GO: isolated GitHub OIDC/requester proof laboratory failed');process.exitCode=1;});
