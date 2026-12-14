import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,webcrypto} from 'node:crypto';
import {bEnrollmentAudience,labBEnrollmentAudience,bRequesterProofMessage,
  requesterSHA256,verifyBRequesterEnrollment,verifyLabBRequesterEnrollment}
  from './zephyr-v3-h2-requester-enrollment.mjs';
if(!globalThis.crypto)globalThis.crypto=webcrypto;
const now=1800000000;
const expected=Object.freeze({sha:'a'.repeat(40),run:'67890',attempt:'1',challenge:'b'.repeat(64)});
const rsa=generateKeyPairSync('rsa',{modulusLength:2048});
const pub={...rsa.publicKey.export({format:'jwk'}),kid:'enrollment-test',alg:'RS256',use:'sig'};
const pq=await crypto.subtle.generateKey({name:'ML-DSA-65'},true,['sign','verify']);
const publicRaw=await crypto.subtle.exportKey('raw-public',pq.publicKey);
const pin=await requesterSHA256(publicRaw);
const b64=v=>Buffer.from(JSON.stringify(v)).toString('base64url');
const base={iss:'https://token.actions.githubusercontent.com',
  aud:bEnrollmentAudience(pin,expected.challenge),repository:'the-code-learner/Zephyr-Chain',
  repository_id:'1014484821',repository_owner_id:'142033899',repository_visibility:'public',
  runner_environment:'github-hosted',ref:'refs/heads/main',event_name:'workflow_dispatch',
  workflow_ref:'the-code-learner/Zephyr-Chain/.github/workflows/v3-gh-fly-direct.yml@refs/heads/main',
  workflow_sha:expected.sha,sub:'repo:the-code-learner/Zephyr-Chain:ref:refs/heads/main',
  sha:expected.sha,run_id:expected.run,run_attempt:expected.attempt,iat:now-10,nbf:now-10,exp:now+600};
function token(changes={},key=rsa.privateKey){
  const payload=b64({alg:'RS256',kid:pub.kid})+'.'+b64({...base,...changes});
  return payload+'.'+sign('RSA-SHA256',Buffer.from(payload),key).toString('base64url');
}
const fetcher=async url=>{
  assert.equal(url,'https://token.actions.githubusercontent.com/.well-known/jwks');
  return Response.json({keys:[pub]});
};
async function proof(jwt,scope=expected,key=pq.privateKey){
  const digest=await requesterSHA256(new TextEncoder().encode(jwt));
  const signature=await crypto.subtle.sign({name:'ML-DSA-65'},key,bRequesterProofMessage(scope,pin,digest));
  return {protocol:'zephyr/v3/h2/b-requester-proof/1',...scope,
    publicKeyB64:Buffer.from(publicRaw).toString('base64'),
    signatureB64:Buffer.from(signature).toString('base64')};
}
const opts={fetcher,clock:()=>now};
const verify=(t,p,e=expected,options=opts)=>verifyBRequesterEnrollment({authorization:'Bearer '+t,proof:p},e,options);
test('B enrollment binds genuine ML-DSA possession to exact RSA JWT, audience and provider challenge',async()=>{
  const t=token(),p=await proof(t),r=await verify(t,p);
  assert.deepEqual(r,{...expected,requesterSHA256:pin,expiresAtUnix:now+600,
    labOnly:false,fly_launch_authorized:false,mainnet_authorized:false});
  // Cryptography alone is stateless; replay must be fenced by the provider.
  assert.deepEqual(await verify(t,p),r);
});
test('foreign workflow/run/key audience, challenge, issuer and expired JWT fail closed',async()=>{
  for(const changes of [{aud:'zephyr-v3-fly-source-smoke-v1'},
    {aud:bEnrollmentAudience(pin,'c'.repeat(64))},{run_id:'67891'},
    {run_attempt:'2'},{sha:'b'.repeat(40)},{workflow_sha:'b'.repeat(40)},
    {workflow_ref:base.workflow_ref.replace('direct','other')},
    {job_workflow_ref:'foreign/repo/.github/workflows/x.yml@refs/heads/main'},
    {sub:base.sub+':unexpected'},{event_name:'push'},{repository_id:'1'},
    {repository_owner_id:'1'},{runner_environment:'self-hosted'},{exp:now-1}]){
    const t=token(changes);
    assert.equal(await verify(t,await proof(t)),null,JSON.stringify(changes));
  }
  const foreign=generateKeyPairSync('rsa',{modulusLength:2048});
  const t=token({},foreign.privateKey);
  assert.equal(await verify(t,await proof(t)),null);
});
test('valid JWT is not proof of ML-DSA key custody; altered proof or other JWT is refused',async()=>{
  const t=token(),p=await proof(t);
  const sig=Buffer.from(p.signatureB64,'base64');sig[0]^=1;
  for(const bad of [{...p,signatureB64:sig.toString('base64')},
    {...p,signatureB64:p.signatureB64+'\n'},
    {...p,publicKeyB64:Buffer.alloc(1952).toString('base64')},
    {...p,challenge:'c'.repeat(64)},{...p,verified:true}]){
    assert.equal(await verify(t,bad),null);
  }
  assert.equal(await verify(token({iat:now-9}),p),null);
  assert.equal(await verify(t,p,{...expected,challenge:'c'.repeat(64)}),null);
  assert.equal(await verify(t,p,{...expected,nowUnix:now}),null);
});
test('expiry and clock rollback while verifying cannot approve enrollment',async()=>{
  const t=token({exp:now+1}),p=await proof(t);
  for(const offset of [-1,2,31]){
    let clock=now;
    assert.equal(await verify(t,p,expected,{
      clock:()=>clock,fetcher:async url=>{clock+=offset;return fetcher(url);}
    }),null);
  }
});
test('lab-only audience and PR identity cannot authenticate as protected-main deployment',async()=>{
  const ref='refs/pull/437/merge';
  const e={...expected,ref,workflowSHA:expected.sha};
  const workflow='the-code-learner/Zephyr-Chain/.github/workflows/v3-h2-requester-enrollment.yml@'+ref;
  const t=token({aud:labBEnrollmentAudience(pin,e.challenge),ref,event_name:'pull_request',
    workflow_ref:workflow,sub:'repo:the-code-learner/Zephyr-Chain:pull_request'});
  const p=await proof(t);
  const r=await verifyLabBRequesterEnrollment({authorization:'Bearer '+t,proof:p},e,opts);
  assert.equal(r.labOnly,true);
  assert.equal(r.fly_launch_authorized,false);
  assert.equal(await verify(t,p),null);
  const normal=token();
  assert.equal(await verifyLabBRequesterEnrollment({authorization:'Bearer '+normal,
    proof:await proof(normal)},e,opts),null);
});
