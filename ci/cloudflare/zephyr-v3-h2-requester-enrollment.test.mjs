import {test} from 'node:test';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import {createResearchOnlyBChallengeLedger,createResearchOnlyLabBChallengeLedger,ISSUE_SQL,CONSUME_SQL}
  from './zephyr-v3-h2-requester-enrollment-challenge.mjs';
import assert from 'node:assert/strict';
import {createResearchOnlyH2EnrolledAttestedClaimGate,createResearchOnlyH2ResponderBoundClaimGate} from './zephyr-v3-h2-attested-claim-source.mjs';
import {generateKeyPairSync,sign,webcrypto} from 'node:crypto';
import {bEnrollmentAudience,labBEnrollmentAudience,bRequesterProofMessage,bPermitAudience,bRequesterPermitProofMessage,
  verifyBRequesterPermitPossession,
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
const fetcher=async (url,init)=>{
  if(init){assert.equal(init.method,'GET');assert.equal(init.redirect,'manual');
    assert.deepEqual(init.headers,{Accept:'application/json'});}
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

const schema=readFileSync(new URL('./zephyr-v3-h2-requester-enrollment-challenges.sql',import.meta.url),'utf8');
const labSchema=readFileSync(new URL('./zephyr-v3-h2-requester-enrollment-lab-challenges.sql',import.meta.url),'utf8');
function actualSQLite(t){
 const sql=new DatabaseSync(':memory:');
 t.after(()=>sql.close());
 sql.exec(schema);
 sql.exec(labSchema);
 sql.exec(readFileSync(new URL('./zephyr-v3-h2-deployment-permit-claims.sql',import.meta.url),'utf8'));
 return {sql,db:{prepare(query){
  const stmt=sql.prepare(query);
  return {bind(...args){return {
   async first(){const row=stmt.get(...args);return row?{...row}:null;},
   async run(){
    // Match D1 total_changes, including trigger side effects.
    const before=sql.prepare('SELECT total_changes() n').get().n;
    stmt.run(...args);
    const after=sql.prepare('SELECT total_changes() n').get().n;
    return {success:true,meta:{changes:Number(after-before)}};
   }
  };}};
 }}};
}
function liveClock(){return Math.floor(Date.now()/1000);}
async function enrolledInput(issued,changes={}){
 const e={sha:issued.sha,run:issued.run,attempt:issued.attempt,challenge:issued.challenge};
 const n=liveClock();
 const jwt=token({aud:bEnrollmentAudience(pin,e.challenge),sha:e.sha,
  workflow_sha:e.sha,run_id:e.run,run_attempt:e.attempt,
  iat:n-1,nbf:n-1,exp:n+240,...changes});
 return {authorization:'Bearer '+jwt,proof:await proof(jwt,e)};
}
function scopeOf(){const {challenge,...s}=expected;return s;}
test('real SQLite ledger + real RSA and ML-DSA verify: exactly one candidate, no trust approval',async t=>{
 const {db,sql}=actualSQLite(t);
 const gate=createResearchOnlyBChallengeLedger({db,expectedScope:scopeOf(),fetcher,clock:liveClock});
 const attempts=await Promise.all(Array.from({length:8},()=>gate.issue()));
 const winners=attempts.filter(r=>r.state==='CHALLENGE_ISSUED');
 assert.equal(winners.length,1);
 const issued=winners[0];
 assert.match(issued.challenge,/^[a-f0-9]{64}$/);
 const input=await enrolledInput(issued);
 const responses=await Promise.all(Array.from({length:8},()=>gate.consume(input)));
 assert.equal(responses.filter(r=>r.state==='CANDIDATE_RECORDED_NO_TRUST_APPROVAL').length,1);
 assert.ok(responses.every(r=>!r.trust_pin_approved&&!r.fly_launch_authorized&&!r.mainnet_authorized));
 assert.equal(sql.prepare('SELECT count(*) n FROM zephyr_v3_b_challenge_consumptions').get().n,1);
 assert.equal(sql.prepare('SELECT requester_sha256 FROM zephyr_v3_b_challenge_consumptions').get().requester_sha256,pin);
 assert.equal((await gate.consume(input)).state,'NO_GO_CHALLENGE_NOT_CONSUMED');
});
test('challenge not issued, wrong scope, stale proof, invalid DB result and clock fail closed',async t=>{
 const {db,sql}=actualSQLite(t);
 const scope=scopeOf(), gate=createResearchOnlyBChallengeLedger({db,expectedScope:scope,fetcher,clock:liveClock});
 assert.equal((await gate.consume({})).state,'NO_GO_NO_FRESH_PROVIDER_CHALLENGE');
 const issued=await gate.issue(), input=await enrolledInput(issued);
 const wrong=await enrolledInput({...issued,challenge:'f'.repeat(64)});
 assert.equal((await gate.consume(wrong)).state,'NO_GO_REQUESTER_PROOF');
 const expired=await enrolledInput(issued,{exp:liveClock()-1});
 assert.equal((await gate.consume(expired)).state,'NO_GO_REQUESTER_PROOF');
 const future=createResearchOnlyBChallengeLedger({db,expectedScope:scope,fetcher,clock:()=>liveClock()+301});
 assert.equal((await future.consume(input)).state,'NO_GO_NO_FRESH_PROVIDER_CHALLENGE');
 const unknown={prepare(q){const prepared=db.prepare(q);return {bind(...args){
  const bound=prepared.bind(...args);
  return {first:()=>bound.first(),run:async()=>({success:false,meta:{changes:1}})};
 }};}};
 const bad=createResearchOnlyBChallengeLedger({db:unknown,expectedScope:scope,fetcher,clock:liveClock});
 assert.equal((await bad.consume(input)).state,'NO_GO_CHALLENGE_NOT_CONSUMED');
 assert.equal(sql.prepare('SELECT count(*) n FROM zephyr_v3_b_challenge_consumptions').get().n,0);
 assert.throws(()=>createResearchOnlyBChallengeLedger({db,expectedScope:{...scope,challenge:'a'.repeat(64)}}));
});
test('actual SQLite blocks REPLACE, UPSERT, update/delete, expired and absent challenge',async t=>{
 const {sql}=actualSQLite(t);
 const a='a'.repeat(64),b='b'.repeat(64),other='c'.repeat(64),s=scopeOf(),expiry=liveClock()+240;
 const issue=sql.prepare(ISSUE_SQL);
 assert.equal(Number(issue.run(a,s.sha,s.run,s.attempt).changes),1);
 const consume=sql.prepare(CONSUME_SQL);
 const bind=(p,c,scope=s)=>[p,expiry,c,scope.sha,scope.run,scope.attempt,expiry];
 assert.equal(Number(consume.run(...bind(pin,a)).changes),1);
 const issuedReplace=ISSUE_SQL.replace('INSERT INTO','INSERT OR REPLACE INTO').replace(' ON CONFLICT DO NOTHING','');
 const consumeReplace=CONSUME_SQL.replace('INSERT INTO','INSERT OR REPLACE INTO').replace(' ON CONFLICT DO NOTHING','');
 for(const recursive of [0,1]){
  sql.exec('PRAGMA recursive_triggers='+recursive);
  assert.equal(Number(sql.prepare(issuedReplace).run(b,s.sha,s.run,s.attempt).changes),0);
  assert.equal(Number(sql.prepare(consumeReplace).run(...bind(other,a)).changes),0);
  assert.equal(Number(sql.prepare(CONSUME_SQL.replace('ON CONFLICT DO NOTHING','ON CONFLICT DO UPDATE SET requester_sha256=excluded.requester_sha256')).run(...bind(other,a)).changes),0);
 }
 assert.equal(sql.prepare('SELECT requester_sha256 FROM zephyr_v3_b_challenge_consumptions').get().requester_sha256,pin);
 assert.equal(Number(issue.run(b,s.sha,'67891','1').changes),1);
 assert.equal(Number(consume.run(...bind(pin,b,{...s,run:'67891'})).changes),0);
 assert.equal(Number(consume.run(...bind(other,'d'.repeat(64))).changes),0);
 // D1 REST query parameters may arrive as TEXT: compare as integers.
 const expired=String(liveClock()-1);
 assert.equal(Number(consume.run(other,expired,b,s.sha,'67891','1',expired).changes),0);
 sql.exec("INSERT INTO zephyr_v3_b_challenges VALUES ('"+'e'.repeat(64)+"','"+s.sha+"','67892','1',unixepoch()-301,unixepoch()-1)");
 assert.equal(Number(consume.run(...bind(other,'e'.repeat(64),{...s,run:'67892'})).changes),0);
 for(const table of ['zephyr_v3_b_challenges','zephyr_v3_b_challenge_consumptions']){
  assert.throws(()=>sql.exec('DELETE FROM '+table));
  assert.throws(()=>sql.exec('UPDATE '+table+' SET challenge=challenge'));
 }
});

test('lab-only ledger uses same database CAS but never produces a production candidate',async t=>{
 const {db,sql}=actualSQLite(t);
 const ref='refs/pull/440/merge';
 const scope={...scopeOf(),ref,workflowSHA:expected.sha};
 const ledger=createResearchOnlyLabBChallengeLedger({db,expectedScope:scope,fetcher,clock:liveClock});
 const issued=await ledger.issue();
 assert.equal(issued.state,'CHALLENGE_ISSUED');
 const e={...scopeOf(),challenge:issued.challenge};
 const n=liveClock();
 const jwt=token({aud:labBEnrollmentAudience(pin,e.challenge),ref,event_name:'pull_request',
  workflow_ref:'the-code-learner/Zephyr-Chain/.github/workflows/v3-h2-requester-enrollment.yml@'+ref,
  sub:'repo:the-code-learner/Zephyr-Chain:pull_request',iat:n-1,nbf:n-1,exp:n+240});
 const input={authorization:'Bearer '+jwt,proof:await proof(jwt,e)};
 const prod=createResearchOnlyBChallengeLedger({db,expectedScope:scopeOf(),fetcher,clock:liveClock});
 assert.equal((await prod.consume(input)).state,'NO_GO_NO_FRESH_PROVIDER_CHALLENGE');
 // Identical scope/challenge in a separate table still cannot turn a lab JWT
 // into a protected-main candidate; independent identity checks remain.
 assert.equal(Number(sql.prepare(ISSUE_SQL).run(issued.challenge,scope.sha,scope.run,scope.attempt).changes),1);
 assert.equal((await prod.consume(input)).state,'NO_GO_REQUESTER_PROOF');
 const responses=await Promise.all(Array.from({length:8},()=>ledger.consume(input)));
 assert.equal(responses.filter(r=>r.state==='LAB_CANDIDATE_RECORDED_NO_TRUST_APPROVAL').length,1);
 assert.ok(responses.every(r=>!r.trust_pin_approved&&!r.fly_launch_authorized&&!r.mainnet_authorized));
 assert.equal(sql.prepare('SELECT count(*) n FROM zephyr_v3_b_challenge_consumptions').get().n,0);
 assert.equal(sql.prepare('SELECT count(*) n FROM zephyr_v3_b_lab_challenge_consumptions').get().n,1);
 assert.equal((await prod.consume(input)).state,'NO_GO_REQUESTER_PROOF');
});


test('JWKS fetch is workerd-compatible and never follows or accepts redirect responses',async()=>{
 const jwt=token(),p=await proof(jwt);
 let calls=0;
 const direct=async(url,init)=>{calls++;assert.equal(init.redirect,'manual');
  assert.equal(init.method,'GET');assert.deepEqual(init.headers,{Accept:'application/json'});
  return fetcher(url,init);};
 assert.ok(await verify(jwt,p,expected,{...opts,fetcher:direct}));
 assert.equal(calls,1);
 for(const status of [301,302,303,307,308,403,429,500]){
  let requests=0;
  assert.equal(await verify(jwt,p,expected,{...opts,fetcher:async(url,init)=>{
   requests++;assert.equal(init.redirect,'manual');
   return new Response(null,{status,headers:{Location:'https://untrusted.invalid/jwks'}});
  }}),null);
  assert.equal(requests,1);
 }
 assert.equal(await verify(jwt,p,expected,{...opts,fetcher:async()=>({status:200,redirected:true})}),null);
 assert.equal(await verify(jwt,p,expected,{...opts,fetcher:async()=>{throw Error('network unavailable');}}),null);
});


// Native signatures (test-owned independent keys), real RSA JWTs and real
// SQLite. This is not a real external operator or a live D1 deployment.
const attestationFields=['permitSHA256','sourceSHA','sourceRun','sourceAttempt',
 'sourceRequesterSHA256','deploymentSHA','deploymentRun','deploymentAttempt',
 'deploymentRequesterSHA256','operatorAuthoritySHA256','sourceEnrollmentSHA256',
 'sourceOriginalPacketSHA256','validFromUnix','validUntilUnix'];
const attestor=await crypto.subtle.generateKey({name:'ML-DSA-65'},true,['sign','verify']);
const attestorRaw=await crypto.subtle.exportKey('raw-public',attestor.publicKey);
const attestorPin=await requesterSHA256(attestorRaw);
const sourcePin={sourceSHA:expected.sha,sourceRun:'12345',sourceAttempt:'1',
 sourceRequesterSHA256:'2'.repeat(64),operatorAuthoritySHA256:'4'.repeat(64)};
async function attested(n,changes={}){
 const receipt={permitSHA256:'1'.repeat(64),...sourcePin,
  deploymentSHA:expected.sha,deploymentRun:expected.run,deploymentAttempt:expected.attempt,
  deploymentRequesterSHA256:pin,sourceEnrollmentSHA256:'5'.repeat(64),
  sourceOriginalPacketSHA256:'6'.repeat(64),validFromUnix:n-3,validUntilUnix:n+240,...changes};
 const protocol='zephyr/v3/gh-fly/go-verified-d1-attestation/1';
 const message=new TextEncoder().encode(JSON.stringify([protocol,n,attestorPin,...attestationFields.map(k=>receipt[k])]));
 const signature=await crypto.subtle.sign({name:'ML-DSA-65'},attestor.privateKey,message);
 return {protocol,issuedUnix:n,receipt,signatureB64:Buffer.from(signature).toString('base64'),
  verifierPublicKeyB64:Buffer.from(attestorRaw).toString('base64')};
}
function enrolledGate(db,challenge,clock=liveClock,extra={}){
 return createResearchOnlyH2EnrolledAttestedClaimGate({db,independentlyPinnedSource:sourcePin,
  independentlyPinnedDeploymentRequesterSHA256:pin,independentlyPinnedVerifierSHA256:attestorPin,
  independentlyEnrolledDeploymentScope:scopeOf(),independentlyEnrolledChallenge:challenge,
  oidcFetcher:fetcher,trustedClockUnix:clock,...extra});
}
const claimCount=sql=>sql.prepare('SELECT count(*) n FROM zephyr_v3_h2_deployment_permit_claims').get().n;
async function permitRequest(n,challenge,evidence,changes={},key=pq.privateKey){
 const e={...scopeOf(),challenge,permitSHA256:evidence.receipt.permitSHA256};
 const jwt=token({aud:bPermitAudience(pin,challenge,e.permitSHA256),iat:n-1,nbf:n-1,exp:n+240,...changes});
 const digest=await requesterSHA256(new TextEncoder().encode(jwt));
 const sig=await crypto.subtle.sign({name:'ML-DSA-65'},key,bRequesterPermitProofMessage(e,pin,digest));
 return {authorization:'Bearer '+jwt,proof:{protocol:'zephyr/v3/h2/b-requester-permit-proof/1',
  ...e,publicKeyB64:Buffer.from(publicRaw).toString('base64'),signatureB64:Buffer.from(sig).toString('base64')},
  publicEvidence:evidence};
}
test('real crypto and SQL: candidate + independently reviewed B challenge/key + new permit proof + attestation atomically fence one permit',async t=>{
 const {db,sql}=actualSQLite(t),n=liveClock();
 const evidence=await attested(n),challenge=expected.challenge;
 const claim=enrolledGate(db,challenge);
 const request=await permitRequest(n,challenge,evidence);
 const denied='ZEPHYR_V3_H2_NO_GO_ENROLLMENT_OR_PERMIT_NOT_CLAIMED';
 const badProof='ZEPHYR_V3_H2_NO_GO_B_PERMIT_POSSESSION';
 assert.equal((await claim(request)).state,denied);
 assert.equal(claimCount(sql),0);
 const lab=createResearchOnlyLabBChallengeLedger({db,expectedScope:{...scopeOf(),ref:'refs/pull/440/merge',workflowSHA:expected.sha},fetcher,clock:liveClock});
 const labIssued=await lab.issue(),e={...scopeOf(),challenge:labIssued.challenge};
 const ref='refs/pull/440/merge';
 const labJWT=token({aud:labBEnrollmentAudience(pin,e.challenge),ref,event_name:'pull_request',
  workflow_ref:'the-code-learner/Zephyr-Chain/.github/workflows/v3-h2-requester-enrollment.yml@'+ref,
  sub:'repo:the-code-learner/Zephyr-Chain:pull_request',iat:n-1,nbf:n-1,exp:n+240});
 assert.equal((await lab.consume({authorization:'Bearer '+labJWT,proof:await proof(labJWT,e)})).state,'LAB_CANDIDATE_RECORDED_NO_TRUST_APPROVAL');
 assert.equal((await enrolledGate(db,e.challenge)(await permitRequest(n,e.challenge,evidence))).state,denied);
 const prod=createResearchOnlyBChallengeLedger({db,expectedScope:scopeOf(),fetcher,clock:liveClock});
 const issued=await prod.issue();
 const realClaim=enrolledGate(db,issued.challenge);
 const realRequest=await permitRequest(n,issued.challenge,evidence);
 assert.equal((await realClaim(realRequest)).state,denied);
 const enrollment=await enrolledInput(issued);
 assert.equal((await prod.consume(enrollment)).state,'CANDIDATE_RECORDED_NO_TRUST_APPROVAL');
 assert.equal(claimCount(sql),0);
 assert.throws(()=>enrolledGate(db,issued.challenge,liveClock,{independentlyEnrolledDeploymentScope:undefined}),/NO_INDEPENDENT_ENROLLED_SCOPE/);
 assert.throws(()=>enrolledGate(db,undefined),/NO_INDEPENDENT_ENROLLED_SCOPE/);
 // An old valid enrollment JWT/proof, a legacy Fly bearer and a foreign
 // B key cannot burn the permit. No provider/legacy fallback.
 assert.equal((await realClaim({...enrollment,publicEvidence:evidence})).state,badProof);
 assert.equal((await realClaim({authorization:realRequest.authorization,publicEvidence:evidence})).state,'ZEPHYR_V3_H2_NO_GO_BAD_ADMIN_INPUT');
 assert.equal((await realClaim(await permitRequest(n,issued.challenge,evidence,{aud:'zephyr-v3-fly-source-smoke-v1'}))).state,badProof);
 assert.equal((await realClaim(await permitRequest(n,issued.challenge,evidence,{run_attempt:'2'}))).state,badProof);
 const other=await crypto.subtle.generateKey({name:'ML-DSA-65'},true,['sign','verify']);
 assert.equal((await realClaim(await permitRequest(n,issued.challenge,evidence,{},other.privateKey))).state,badProof);
 assert.equal((await realClaim({...realRequest,authorization:(await permitRequest(n+1,issued.challenge,evidence)).authorization})).state,badProof);
 const wrongPermit=await attested(n,{permitSHA256:'7'.repeat(64)});
 assert.equal((await realClaim({...realRequest,publicEvidence:wrongPermit})).state,badProof);
 // A previously minted permit JWT cannot claim a later consumption.
 assert.equal((await realClaim(await permitRequest(n-60,issued.challenge,evidence))).state,denied);
 // Clock must remain monotonic across the possession -> attestor boundary.
 let tick=0;
 const rollback=()=>[n,n+1,n+2,n+3,n+1][Math.min(tick++,4)];
 assert.equal((await enrolledGate(db,issued.challenge,rollback)(realRequest)).state,'ZEPHYR_V3_H2_NO_GO_TRUSTED_CLOCK_UNCERTAIN');
 // Even a genuinely signed substitute attestation appearing while
 // asynchronous possession verification runs must match the signed digest.
 const mutable={...evidence};
 const swapGate=enrolledGate(db,issued.challenge,liveClock,{oidcFetcher:async (...args)=>{
  Object.assign(mutable,wrongPermit);return fetcher(...args);
 }});
 assert.equal((await swapGate({...realRequest,publicEvidence:mutable})).state,'ZEPHYR_V3_H2_NO_GO_UNTRUSTED_OR_EXPIRED_PERMIT');
 const forged={...evidence,receipt:{...evidence.receipt,sourceEnrollmentSHA256:'8'.repeat(64)}};
 assert.equal((await realClaim({...realRequest,publicEvidence:forged})).state,'ZEPHYR_V3_H2_NO_GO_UNTRUSTED_OR_EXPIRED_PERMIT');
 assert.equal((await enrolledGate(db,challenge)(request)).state,denied);
 assert.equal((await enrolledGate(db,issued.challenge,liveClock,{independentlyPinnedDeploymentRequesterSHA256:'f'.repeat(64)})(realRequest)).state,badProof);
 assert.equal(claimCount(sql),0);
 const outcomes=await Promise.all(Array.from({length:8},()=>realClaim(realRequest)));
 assert.equal(outcomes.filter(x=>x.state==='ZEPHYR_V3_H2_CLAIM_RECORDED_NO_FLY_LAUNCH').length,1);
 assert.equal(outcomes.filter(x=>x.state===denied).length,7);
 assert.ok(outcomes.every(x=>x.fly_launch_authorized===false&&x.mainnet_authorized===false));
 assert.equal(claimCount(sql),1);
 assert.equal((await realClaim(realRequest)).state,denied);
});
test('database clock independently rejects an expired signed permit despite a lagging provider clock',async t=>{
 const {db,sql}=actualSQLite(t),n=liveClock();
 const prod=createResearchOnlyBChallengeLedger({db,expectedScope:scopeOf(),fetcher,clock:liveClock});
 const issued=await prod.issue();
 assert.equal((await prod.consume(await enrolledInput(issued))).state,'CANDIDATE_RECORDED_NO_TRUST_APPROVAL');
 const lag=n-20,evidence=await attested(lag,{validUntilUnix:n-1});
 const result=await enrolledGate(db,issued.challenge,()=>lag)(await permitRequest(lag,issued.challenge,evidence));
 assert.equal(result.state,'ZEPHYR_V3_H2_NO_GO_ENROLLMENT_OR_PERMIT_NOT_CLAIMED');
 assert.equal(claimCount(sql),0);
});
test('permit proof is a distinct stateless cryptographic purpose and is never enrollment or lab proof',async()=>{
 const evidence=await attested(now),r=await permitRequest(now,expected.challenge,evidence);
 const e={...expected,requesterSHA256:pin,permitSHA256:evidence.receipt.permitSHA256};
 const verified=await verifyBRequesterPermitPossession({authorization:r.authorization,proof:r.proof},e,opts);
 assert.equal(verified?.permitSHA256,e.permitSHA256);
 assert.equal(verified?.requesterSHA256,pin);
 assert.equal(verified?.issuedAtUnix,now-1);
 assert.equal(verified?.fly_launch_authorized,false);
 assert.equal(await verifyBRequesterEnrollment({authorization:r.authorization,proof:r.proof},expected,opts),null);
 assert.equal(await verifyBRequesterPermitPossession({authorization:r.authorization,proof:r.proof},{...e,permitSHA256:'9'.repeat(64)},opts),null);
});

test('native responder-bound claim shares original one-shot fence, exact grant and DB expiry',async t=>{
 const {db,sql}=actualSQLite(t),n=liveClock();
 sql.exec(readFileSync(new URL('./zephyr-v3-h2-responder-claims.sql',import.meta.url),'utf8'));
 const prod=createResearchOnlyBChallengeLedger({db,expectedScope:scopeOf(),fetcher,clock:liveClock});
 const issued=await prod.issue();
 assert.equal((await prod.consume(await enrolledInput(issued))).state,'CANDIDATE_RECORDED_NO_TRUST_APPROVAL');
 const responder={responderSHA256:'a'.repeat(64),responderGrantSHA256:'b'.repeat(64)};
 const legacy=await attested(n);
 const protocol='zephyr/v3/gh-fly/go-verified-responder-d1-attestation/1';
 async function make(changes={}){
  const receipt={...legacy.receipt,...responder,grantFromUnix:n-2,grantUntilUnix:n+120,...changes};
  const message=new TextEncoder().encode(JSON.stringify([protocol,n,attestorPin,...attestationFields.map(k=>receipt[k]),
    receipt.responderSHA256,receipt.responderGrantSHA256,receipt.grantFromUnix,receipt.grantUntilUnix]));
  const sig=await crypto.subtle.sign({name:'ML-DSA-65'},attestor.privateKey,message);
  return {...legacy,protocol,receipt,signatureB64:Buffer.from(sig).toString('base64')};
 }
 const options={db,independentlyPinnedSource:sourcePin,independentlyPinnedDeploymentRequesterSHA256:pin,
  independentlyPinnedVerifierSHA256:attestorPin,independentlyEnrolledDeploymentScope:scopeOf(),
  independentlyEnrolledChallenge:issued.challenge,independentlyPinnedResponder:responder,oidcFetcher:fetcher,trustedClockUnix:liveClock};
 const claim=createResearchOnlyH2ResponderBoundClaimGate(options);
 const accepted='ZEPHYR_V3_H2_RESPONDER_CLAIM_RECORDED_NO_FLY_LAUNCH';
 const evidence=await make(),request=await permitRequest(n,issued.challenge,evidence);
 for(const bad of [legacy,await make({responderGrantSHA256:'c'.repeat(64)}),
  await make({responderSHA256:'d'.repeat(64)}),await make({grantUntilUnix:n-1}),
  await make({grantUntilUnix:n+241}),{...evidence,receipt:{...evidence.receipt,grantUntilUnix:n+121}}]){
  assert.notEqual((await claim(await permitRequest(n,issued.challenge,bad))).state,accepted);
 }
 assert.equal(claimCount(sql),0);
 const results=await Promise.all(Array.from({length:8},()=>claim(request)));
 assert.equal(results.filter(x=>x.state===accepted).length,1);
 assert.ok(results.every(x=>!x.fly_launch_authorized&&!x.mainnet_authorized));
 assert.equal(claimCount(sql),1);
 const row=sql.prepare('SELECT * FROM zephyr_v3_h2_responder_bound_claims').get();
 assert.equal(row.responder_grant_sha256,responder.responderGrantSHA256);
 assert.equal(row.responder_sha256,responder.responderSHA256);
 assert.equal(row.grant_until_unix,n+120);
 assert.notEqual((await claim(request)).state,accepted);
 assert.notEqual((await enrolledGate(db,issued.challenge)(await permitRequest(n,issued.challenge,legacy))).state,
  'ZEPHYR_V3_H2_CLAIM_RECORDED_NO_FLY_LAUNCH');
 assert.throws(()=>sql.exec('DELETE FROM zephyr_v3_h2_responder_bound_claims'),/IMMUTABLE/);
 assert.throws(()=>sql.exec('UPDATE zephyr_v3_h2_responder_bound_claims SET grant_until_unix=grant_until_unix'),/IMMUTABLE/);
});
