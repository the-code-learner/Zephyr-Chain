import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import {generateKeyPairSync,sign,webcrypto} from 'node:crypto';
import {authenticate as authenticateLegacyFly} from './zephyr-v3-fly-controller.mjs';
import {createResearchOnlyBChallengeLedger} from './zephyr-v3-h2-requester-enrollment-challenge.mjs';
import {createDisposableMainBRequesterProbe} from './zephyr-v3-h2-requester-enrollment-main-probe-route.mjs';
import {bEnrollmentAudience,labBEnrollmentAudience,requesterSHA256,bRequesterProofMessage}
 from './zephyr-v3-h2-requester-enrollment.mjs';
if(!globalThis.crypto)globalThis.crypto=webcrypto;
const scope={sha:'a'.repeat(40),run:'67890',attempt:'1'};
const clock=()=>Math.floor(Date.now()/1000);
const url='https://probe.invalid/v3-b-main-probe';
const rsa=generateKeyPairSync('rsa',{modulusLength:2048});
const pub={...rsa.publicKey.export({format:'jwk'}),kid:'probe-test',alg:'RS256',use:'sig'};
const pq=await crypto.subtle.generateKey({name:'ML-DSA-65'},true,['sign','verify']);
const raw=await crypto.subtle.exportKey('raw-public',pq.publicKey),pin=await requesterSHA256(raw);
const fetcher=async (url,opts)=>{
 assert.equal(url,'https://token.actions.githubusercontent.com/.well-known/jwks');
 assert.equal(opts.redirect,'manual');return Response.json({keys:[pub]});
};
function fixture(t){
 const sql=new DatabaseSync(':memory:');t.after(()=>sql.close());
 sql.exec(readFileSync(new URL('./zephyr-v3-h2-requester-enrollment-challenges.sql',import.meta.url),'utf8'));
 const db={prepare(q){const stmt=sql.prepare(q);return {bind(...args){return {
  async first(){const row=stmt.get(...args);return row?{...row}:null;},
  async run(){return {success:true,meta:{changes:Number(stmt.run(...args).changes)}};}
 };}};}};
 return {sql,db,ledger:createResearchOnlyBChallengeLedger({db,expectedScope:scope,clock,fetcher})};
}
async function credential(challenge,changes={}){
 const n=clock(),e={...scope,challenge};
 const claims={iss:'https://token.actions.githubusercontent.com',aud:bEnrollmentAudience(pin,challenge),
  repository:'the-code-learner/Zephyr-Chain',repository_id:'1014484821',repository_owner_id:'142033899',
  repository_visibility:'public',runner_environment:'github-hosted',ref:'refs/heads/main',
  event_name:'workflow_dispatch',workflow_ref:'the-code-learner/Zephyr-Chain/.github/workflows/v3-gh-fly-direct.yml@refs/heads/main',
  workflow_sha:scope.sha,sub:'repo:the-code-learner/Zephyr-Chain:ref:refs/heads/main',
  sha:scope.sha,run_id:scope.run,run_attempt:scope.attempt,iat:n-1,nbf:n-1,exp:n+240,...changes};
 const enc=x=>Buffer.from(JSON.stringify(x)).toString('base64url');
 const msg=enc({alg:'RS256',kid:pub.kid})+'.'+enc(claims);
 const token=msg+'.'+sign('RSA-SHA256',Buffer.from(msg),rsa.privateKey).toString('base64url');
 const digest=await requesterSHA256(new TextEncoder().encode(token));
 const sig=await crypto.subtle.sign({name:'ML-DSA-65'},pq.privateKey,bRequesterProofMessage(e,pin,digest));
 return {authorization:'Bearer '+token,proof:{protocol:'zephyr/v3/h2/b-requester-proof/1',...e,
  publicKeyB64:Buffer.from(raw).toString('base64'),signatureB64:Buffer.from(sig).toString('base64')}};
}
const post=(input,path='/consume')=>new Request(url+path,{method:'POST',headers:{
 'Content-Type':'application/json',Authorization:input.authorization},body:JSON.stringify(input.proof)});
async function checked(response,status,state){
 assert.equal(response.status,status);
 assert.equal(response.headers.get('Cache-Control'),'no-store');
 const r=await response.json();
 assert.equal(r.probe,'ZEPHYR_V3_B_MAIN_PROBE_ONLY');
 assert.equal(r.trust_pin_approved,false);assert.equal(r.fly_launch_authorized,false);
 assert.equal(r.mainnet_authorized,false);assert.equal(r.state,state);return r;
}
test('protected-main disposable route has no public issue, approves no pin, rejects lab OIDC and consumes once',async t=>{
 const {db,sql,ledger}=fixture(t);
 const handler=createDisposableMainBRequesterProbe({db,expectedScope:scope,expiresAtUnix:clock()+60,clock,fetcher});
 await checked(await handler(new Request(url+'/challenge')),404,'NO_CHALLENGE');
 await checked(await handler(new Request(url+'/issue',{method:'POST'})),404,'NO_GO');
 const issued=await ledger.issue();assert.equal(issued.state,'CHALLENGE_ISSUED');
 const e=await checked(await handler(new Request(url+'/challenge')),200,'PROVIDER_CHALLENGE');
 assert.deepEqual(e.scope,scope);assert.equal(e.challenge,issued.challenge);
 const good=await credential(e.challenge);
 // The actual enrollment-audience JWT must not authenticate to the
 // legacy Fly controller, even on the same protected-main workflow.
 assert.equal(await authenticateLegacyFly(good.authorization,fetcher,clock()),null);
 const lab=await credential(e.challenge,{aud:labBEnrollmentAudience(pin,e.challenge),event_name:'pull_request',ref:'refs/pull/442/merge'});
 await checked(await handler(post(lab)),409,'NO_GO_REQUESTER_PROOF');
 const wrong=await credential(e.challenge,{run_attempt:'2'});
 await checked(await handler(post(wrong)),409,'NO_GO_REQUESTER_PROOF');
 const sig=Buffer.from(good.proof.signatureB64,'base64');sig[0]^=1;
 await checked(await handler(post({...good,proof:{...good.proof,signatureB64:sig.toString('base64')}})),409,'NO_GO_REQUESTER_PROOF');
 const results=await Promise.all(Array.from({length:8},()=>handler(post(good))));
 assert.equal(results.filter(r=>r.status===200).length,1);
 for(const response of results){
  const success=response.status===200;
  const body=await checked(response,success?200:409,success?'CANDIDATE_RECORDED_NO_TRUST_APPROVAL':'NO_GO_CHALLENGE_NOT_CONSUMED');
  if(success){assert.equal(body.requesterSHA256,pin);assert.equal(body.run,scope.run);}
 }
 await checked(await handler(post(good)),409,'NO_GO_CHALLENGE_NOT_CONSUMED');
 assert.equal(sql.prepare('SELECT count(*) n FROM zephyr_v3_b_challenge_consumptions').get().n,1);
});
test('probe deadline and bounded body fail closed, no issuance from request',async t=>{
 const {db,sql,ledger}=fixture(t);
 let now=clock();
 assert.throws(()=>createDisposableMainBRequesterProbe({db,expectedScope:scope,expiresAtUnix:now+601,clock:()=>now,fetcher}));
 const handler=createDisposableMainBRequesterProbe({db,expectedScope:scope,expiresAtUnix:now+1,clock:()=>now,fetcher});
 const issued=await ledger.issue(),good=await credential(issued.challenge);
 await checked(await handler(new Request(url+'/consume',{method:'POST',headers:{
  'Content-Type':'application/json',Authorization:good.authorization},body:'x'.repeat(10001)})),400,'NO_GO');
 await checked(await handler(new Request(url+'/challenge?run=1')),400,'NO_GO');
 now+=2;
 await checked(await handler(post(good)),410,'EXPIRED');
 assert.equal(sql.prepare('SELECT count(*) n FROM zephyr_v3_b_challenge_consumptions').get().n,0);
});
