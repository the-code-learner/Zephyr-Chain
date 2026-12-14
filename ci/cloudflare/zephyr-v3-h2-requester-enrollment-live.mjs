// Same-repository PR laboratory, real GitHub OIDC + native ML-DSA-65.
// Only in-memory token/key handling; no artifact, Fly, Worker or D1 access.
import {webcrypto} from 'node:crypto';
import {labBEnrollmentAudience,bRequesterProofMessage,requesterSHA256,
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
  const algorithm={name:'ML-DSA-65'};
  const key=await crypto.subtle.generateKey(algorithm,false,['sign','verify']);
  const pub=await crypto.subtle.exportKey('raw-public',key.publicKey);
  const pin=await requesterSHA256(pub);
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
  const digest=await requesterSHA256(new TextEncoder().encode(token));
  const sig=await crypto.subtle.sign(algorithm,key.privateKey,bRequesterProofMessage(e,pin,digest));
  const proof={protocol:'zephyr/v3/h2/b-requester-proof/1',sha:e.sha,run:e.run,
    attempt:e.attempt,challenge:e.challenge,publicKeyB64:Buffer.from(pub).toString('base64'),
    signatureB64:Buffer.from(sig).toString('base64')};
  const authorization='Bearer '+token;
  const ok=await verifyLabBRequesterEnrollment({authorization,proof},e);
  if(!ok||ok.requesterSHA256!==pin||ok.labOnly!==true||ok.fly_launch_authorized!==false)
    throw Error('live GitHub OIDC and requester proof rejected');
  const corrupted=new Uint8Array(sig.slice(0));corrupted[0]^=1;
  if(await verifyLabBRequesterEnrollment({authorization,proof:{...proof,
    signatureB64:Buffer.from(corrupted).toString('base64')}},e)!==null)
    throw Error('altered proof accepted');
  const {ref,workflowSHA,...productionScope}=e;
  if(await verifyBRequesterEnrollment({authorization,proof},productionScope)!==null)
    throw Error('lab credential accepted as deployment B');
  console.log('REAL_GITHUB_B_REQUESTER_LAB_PASS: GitHub-issued RSA JWT and native ML-DSA-65 possession bound; modified signature and production admission refused; no Fly launch.');
}
main().catch(()=>{console.error('NO-GO: isolated GitHub OIDC/requester proof laboratory failed');process.exitCode=1;});
