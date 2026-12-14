// SOURCE-ONLY same-GitHub-job public Go receipt <-> JS D1 contract probe.
// The actual Go1.27 FIPS204 test signs/verifies independently generated keys
// before writing this ephemeral PUBLIC JSON fixture. Consuming the file in
// Node is NOT cross-process attestation and NEVER a Fly authorization.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,webcrypto} from 'node:crypto';
import {readFileSync,openSync,fstatSync,closeSync,constants} from 'node:fs';
import {join} from 'node:path';
import {createResearchOnlyH2ClaimGate,H2_SOURCE_ONLY_INSERT_SQL}
  from './zephyr-v3-h2-oidc-claim-source.mjs';
import {createResearchOnlyH2AttestedClaimGate} from './zephyr-v3-h2-attested-claim-source.mjs';
import {createTemporaryH2RuntimeProbe} from './zephyr-v3-h2-native-runtime-probe.mjs';

if(!globalThis.crypto)globalThis.crypto=webcrypto;
const stamp=1800000000;
const file=process.env.ZEPHYR_V3_H2_GO_D1_RECEIPT_OUTPUT;
assert.equal(process.env.GITHUB_ACTIONS,'true');
assert.equal(process.env.GITHUB_REPOSITORY,'the-code-learner/Zephyr-Chain');
assert.equal(file,join(process.env.RUNNER_TEMP,
  'zephyr-v3-h2-go-verified-public-receipt.json'));
// One O_NOFOLLOW open, then inspect and read the SAME descriptor. Avoid
// check-then-reopen TOCTOU (CodeQL: potential file system race condition).
// O_EXCL|O_CREAT in the Go producer separately forbids symlink overwrite.
const fd=openSync(file,constants.O_RDONLY|constants.O_NOFOLLOW);
let raw;
try{
  const stat=fstatSync(fd);
  assert.ok(stat.isFile(),'verified public fixture must be a regular file');
  assert.equal(stat.nlink,1,'hard-linked fixture must be refused');
  assert.equal(stat.mode&0o077,0,'ephemeral public fixture is not world-accessible');
  assert.ok(stat.size>1&&stat.size<4096,'bounded public receipt');
  raw=readFileSync(fd,'utf8');
}finally{
  closeSync(fd);
}
const receipt=JSON.parse(raw);
// This second file contains a REAL Go ML-DSA-65 signature, not a mock
// receipt. Retain the single-descriptor no-TOCTOU read for both fixtures.
const signedFD=openSync(file+'.attestation',constants.O_RDONLY|constants.O_NOFOLLOW);
let signedRaw;
try{
  const stat=fstatSync(signedFD);
  assert.ok(stat.isFile()&&stat.nlink===1);
  assert.equal(stat.mode&0o077,0);
  assert.ok(stat.size>1&&stat.size<16384);
  signedRaw=readFileSync(signedFD,'utf8');
}finally{
  closeSync(signedFD);
}
const signed=JSON.parse(signedRaw);
assert.deepEqual(signed.receipt,receipt);
const verifierPin=Buffer.from(await crypto.subtle.digest('SHA-256',
  Buffer.from(signed.verifierPublicKeyB64,'base64'))).toString('hex');
const expectedKeys=[
  'deploymentAttempt','deploymentRequesterSHA256','deploymentRun','deploymentSHA',
  'operatorAuthoritySHA256','permitSHA256','sourceAttempt',
  'sourceEnrollmentSHA256','sourceOriginalPacketSHA256',
  'sourceRequesterSHA256','sourceRun','sourceSHA','validFromUnix','validUntilUnix'
].sort();
assert.deepEqual(Object.keys(receipt).sort(),expectedKeys);
const SHA=/^[a-f0-9]{40}$/,HASH=/^[a-f0-9]{64}$/;
assert.equal(SHA.test(receipt.sourceSHA),true);
assert.equal(receipt.sourceSHA,'a'.repeat(40));
assert.equal(receipt.sourceSHA,receipt.deploymentSHA);
assert.equal(receipt.sourceRun,'12345');
assert.equal(receipt.deploymentRun,'67890');
assert.equal(receipt.sourceAttempt,'1');
assert.equal(receipt.deploymentAttempt,'1');
assert.equal(receipt.validFromUnix,stamp-3);
assert.equal(receipt.validUntilUnix,stamp+600);
for(const field of expectedKeys.filter(k=>k.endsWith('SHA256')))
  assert.equal(HASH.test(receipt[field]),true,field);
assert.notEqual(receipt.operatorAuthoritySHA256,receipt.sourceRequesterSHA256);
assert.notEqual(receipt.operatorAuthoritySHA256,receipt.deploymentRequesterSHA256);
assert.notEqual(receipt.sourceRequesterSHA256,receipt.deploymentRequesterSHA256);

const source=Object.freeze({
  sourceSHA:'a'.repeat(40),
  sourceRun:'12345',sourceAttempt:'1',
  // These synthetic public fixture values are used to exercise the
  // cross-language contract, NOT to enroll an independent operator.
  sourceRequesterSHA256:receipt.sourceRequesterSHA256,
  operatorAuthoritySHA256:receipt.operatorAuthoritySHA256
});
const bPin=receipt.deploymentRequesterSHA256;
const keyPair=generateKeyPairSync('rsa',{modulusLength:2048});
const pub={...keyPair.publicKey.export({format:'jwk'}),
  kid:'zephyr-real-go-fixture-oidc',use:'sig',alg:'RS256'};
const baseClaims={
  iss:'https://token.actions.githubusercontent.com',
  aud:'zephyr-v3-fly-source-smoke-v1',
  repository:'the-code-learner/Zephyr-Chain',
  repository_id:'1014484821',repository_owner_id:'142033899',
  repository_visibility:'public',runner_environment:'github-hosted',
  workflow_ref:'the-code-learner/Zephyr-Chain/.github/workflows/v3-gh-fly-direct.yml@refs/heads/main',
  ref:'refs/heads/main',event_name:'workflow_dispatch',
  sub:'repo:the-code-learner/Zephyr-Chain:ref:refs/heads/main',
  sha:receipt.deploymentSHA,run_id:receipt.deploymentRun,
  run_attempt:receipt.deploymentAttempt,
  iat:stamp-10,nbf:stamp-11,exp:stamp+600
};
const b64=obj=>Buffer.from(JSON.stringify(obj)).toString('base64url');
function signedOidc(changes={}){
  const payload=b64({alg:'RS256',kid:pub.kid})+'.'+b64({...baseClaims,...changes});
  return 'Bearer '+payload+'.'+
    sign('RSA-SHA256',Buffer.from(payload),keyPair.privateKey).toString('base64url');
}
const jwks=async url=>{
  assert.equal(url,'https://token.actions.githubusercontent.com/.well-known/jwks');
  return new Response(JSON.stringify({keys:[pub]}),{status:200});
};
function fakeD1(){
  const rows=new Map(),calls=[];
  return {rows,calls,prepare(sql){
    assert.equal(sql,H2_SOURCE_ONLY_INSERT_SQL);
    return {bind(...values){
      assert.equal(values.length,15);
      return {async run(){
        calls.push(values);
        const key=values[5]+':'+values[6]+':'+values[7];
        if(rows.has(values[0])||[...rows.values()].some(v=>
          v[5]+':'+v[6]+':'+v[7]===key))
          return {meta:{changes:0}};
        rows.set(values[0],values);
        return {meta:{changes:1}};
      }};
    }};
  }};
}
function localGate({deploymentPin=bPin,verified=()=>receipt,clock=()=>stamp,
  db=fakeD1()}={}){
  let goCallbacks=0;
  const claim=createResearchOnlyH2ClaimGate({
    db,independentlyPinnedSource:source,
    independentlyPinnedDeploymentRequesterSHA256:deploymentPin,
    trustedClockUnix:clock,oidcFetcher:jwks,
    // CI-only in-process simulated verifier callback: the data came from
    // real Go FIPS204 tests, but this callback/file is NOT an authenticated
    // remotely deployed Go service.
    verifyGoFIPS204:async params=>{
      goCallbacks++;
      assert.equal(params.independentlyPinnedDeploymentRequesterSHA256,
        deploymentPin);
      return verified(params);
    }
  });
  return {claim,db,get goCallbacks(){return goCallbacks;}};
}
const request=(authorization=signedOidc())=>({authorization,publicEvidence:{}});
async function noFly(g,authorization,expected){
  const response=await g.claim(request(authorization));
  assert.equal(response.state,expected);
  assert.equal(response.fly_launch_authorized,false);
  assert.equal(response.mainnet_authorized,false);
  return response;
}

test('real Go FIPS204 verified 14-field public receipt binds signed B OIDC to exact JS D1 INSERT',async()=>{
  const g=localGate();
  await noFly(g,signedOidc(),'ZEPHYR_V3_H2_CLAIM_RECORDED_NO_FLY_LAUNCH');
  assert.equal(g.goCallbacks,1);
  assert.equal(g.db.rows.size,1);
  const values=[...g.db.rows.values()][0];
  assert.deepEqual(values,[
    receipt.permitSHA256,source.sourceSHA,source.sourceRun,
    source.sourceAttempt,source.sourceRequesterSHA256,
    receipt.deploymentSHA,receipt.deploymentRun,receipt.deploymentAttempt,
    bPin,source.operatorAuthoritySHA256,receipt.sourceEnrollmentSHA256,
    receipt.sourceOriginalPacketSHA256,receipt.validFromUnix,
    receipt.validUntilUnix,stamp
  ]);
  await noFly(g,signedOidc(),'ZEPHYR_V3_H2_NO_GO_PERMIT_ALREADY_CONSUMED');
  assert.equal(g.db.rows.size,1);
});

test('same real Go permit concurrent JS D1 CAS claim is recognized only once',async()=>{
  const g=localGate();
  const out=await Promise.all(Array.from({length:8},()=>g.claim(request())));
  assert.equal(out.filter(x=>x.state==='ZEPHYR_V3_H2_CLAIM_RECORDED_NO_FLY_LAUNCH').length,1);
  assert.equal(out.filter(x=>x.state==='ZEPHYR_V3_H2_NO_GO_PERMIT_ALREADY_CONSUMED').length,7);
  assert.ok(out.every(x=>x.fly_launch_authorized===false));
  assert.equal(g.db.rows.size,1);
});

test('different Go B requester is never accepted just because its JSON is valid',async()=>{
  const alternate='f'.repeat(64);
  const g=localGate({deploymentPin:alternate});
  await noFly(g,signedOidc(),'ZEPHYR_V3_H2_NO_GO_UNTRUSTED_OR_EXPIRED_PERMIT');
  assert.equal(g.goCallbacks,1);
  assert.equal(g.db.calls.length,0);
  const forged=localGate({verified:()=>({...receipt,
    deploymentRequesterSHA256:alternate})});
  await noFly(forged,signedOidc(),'ZEPHYR_V3_H2_NO_GO_UNTRUSTED_OR_EXPIRED_PERMIT');
  assert.equal(forged.db.calls.length,0);
});

test('foreign signed B-run JWT cannot route genuine Go receipt into D1',async()=>{
  for(const [changed,expected,invoked] of [
    [{run_id:'67891'},'ZEPHYR_V3_H2_NO_GO_UNTRUSTED_OR_EXPIRED_PERMIT',1],
    [{run_attempt:'2'},'ZEPHYR_V3_H2_NO_GO_UNTRUSTED_OR_EXPIRED_PERMIT',1],
    [{sha:'b'.repeat(40)},'ZEPHYR_V3_H2_NO_GO_GITHUB_B_OIDC',0],
    [{workflow_ref:'the-code-learner/Zephyr-Chain/.github/workflows/v3-fly-machine-source.yml@refs/heads/main'},
      'ZEPHYR_V3_H2_NO_GO_GITHUB_B_OIDC',0]
  ]){
    const g=localGate();
    await noFly(g,signedOidc(changed),expected);
    assert.equal(g.goCallbacks,invoked);
    assert.equal(g.db.calls.length,0);
  }
});

test('untrusted B evidence cannot replace separately pinned key, or rewind JWT/permit time',async()=>{
  const g=localGate();
  const spoof=await g.claim({...request(),nowUnix:stamp-10000});
  assert.equal(spoof.state,'ZEPHYR_V3_H2_NO_GO_BAD_ADMIN_INPUT');
  assert.equal(g.db.calls.length,0);
  for(const advanced of [stamp+601,stamp+1201]){
    const expired=localGate({clock:()=>advanced});
    await noFly(expired,signedOidc({
      iat:advanced-10,nbf:advanced-11,exp:advanced+600
    }), 'ZEPHYR_V3_H2_NO_GO_UNTRUSTED_OR_EXPIRED_PERMIT');
    assert.equal(expired.db.calls.length,0);
  }
});

function signedGate({pin=verifierPin,clock=()=>stamp,db=fakeD1()}={}){
  return {db,claim:createResearchOnlyH2AttestedClaimGate({
    db,independentlyPinnedSource:source,
    independentlyPinnedDeploymentRequesterSHA256:bPin,
    independentlyPinnedVerifierSHA256:pin,
    oidcFetcher:jwks,trustedClockUnix:clock
  })};
}
async function claimAttested(g,evidence=signed,authorization=signedOidc()){
  const out=await g.claim({authorization,publicEvidence:evidence});
  assert.equal(out.fly_launch_authorized,false);
  assert.equal(out.mainnet_authorized,false);
  return out.state;
}
test('real Go ML-DSA-65 attestation is verified by native Web Crypto without a trusted RPC callback',async()=>{
  const g=signedGate();
  assert.equal(await claimAttested(g),'ZEPHYR_V3_H2_CLAIM_RECORDED_NO_FLY_LAUNCH');
  assert.equal(g.db.rows.size,1);
  assert.deepEqual(g.db.calls[0],[
    receipt.permitSHA256,source.sourceSHA,source.sourceRun,
    source.sourceAttempt,source.sourceRequesterSHA256,receipt.deploymentSHA,
    receipt.deploymentRun,receipt.deploymentAttempt,bPin,source.operatorAuthoritySHA256,
    receipt.sourceEnrollmentSHA256,receipt.sourceOriginalPacketSHA256,
    receipt.validFromUnix,receipt.validUntilUnix,stamp
  ]);
  assert.equal(await claimAttested(g),'ZEPHYR_V3_H2_NO_GO_PERMIT_ALREADY_CONSUMED');
});
test('unsigned, forged, substituted or stale Go attestation never claims D1',async()=>{
  const sig=Buffer.from(signed.signatureB64,'base64');
  sig[0]^=1;
  for(const forged of [
    receipt,{}, {...signed,verified:true},
    {...signed,signatureB64:sig.toString('base64')},
    {...signed,signatureB64:signed.signatureB64+'\n'},
    {...signed,protocol:'foreign'},
    {...signed,issuedUnix:stamp-1},
    {...signed,receipt:{...receipt,permitSHA256:'f'.repeat(64)}},
    {...signed,receipt:{...receipt,sourceEnrollmentSHA256:'e'.repeat(64)}},
    {...signed,receipt:{...receipt,sourceOriginalPacketSHA256:'d'.repeat(64)}},
    {...signed,receipt:{...receipt,validUntilUnix:stamp+599}},
    {...signed,receipt:{...receipt,deploymentRequesterSHA256:'c'.repeat(64)}},
    {...signed,receipt:{...receipt,extra:true}},
    {...signed,verifierPublicKeyB64:Buffer.alloc(1952).toString('base64')}
  ]){
    const g=signedGate();
    assert.notEqual(await claimAttested(g,forged),'ZEPHYR_V3_H2_CLAIM_RECORDED_NO_FLY_LAUNCH');
    assert.equal(g.db.calls.length,0);
  }
  for(const clock of [stamp-31,stamp+211]){
    const g=signedGate({clock:()=>clock});
    assert.notEqual(await claimAttested(g,signed,signedOidc({
      iat:clock-10,nbf:clock-11,exp:clock+600
    })),'ZEPHYR_V3_H2_CLAIM_RECORDED_NO_FLY_LAUNCH');
    assert.equal(g.db.calls.length,0);
  }
  const wrong=signedGate({pin:'f'.repeat(64)});
  assert.notEqual(await claimAttested(wrong),'ZEPHYR_V3_H2_CLAIM_RECORDED_NO_FLY_LAUNCH');
  assert.equal(wrong.db.calls.length,0);
  assert.throws(()=>signedGate({pin:bPin}),/NO_INDEPENDENT_ATTESTATION_VERIFIER/);
  assert.throws(()=>signedGate({pin:source.operatorAuthoritySHA256}),/NO_INDEPENDENT_ATTESTATION_VERIFIER/);
});
test('signed attestation remains B-OIDC bound and one-use across concurrent callers',async()=>{
  const g=signedGate();
  for(const change of [{run_id:'67891'},{run_attempt:'2'},{sha:'b'.repeat(40)}]){
    assert.notEqual(await claimAttested(g,signed,signedOidc(change)),
      'ZEPHYR_V3_H2_CLAIM_RECORDED_NO_FLY_LAUNCH');
  }
  assert.equal(g.db.calls.length,0);
  const out=await Promise.all(Array.from({length:8},()=>claimAttested(g)));
  assert.equal(out.filter(s=>s==='ZEPHYR_V3_H2_CLAIM_RECORDED_NO_FLY_LAUNCH').length,1);
  assert.equal(out.filter(s=>s==='ZEPHYR_V3_H2_NO_GO_PERMIT_ALREADY_CONSUMED').length,7);
});

test('isolated LAB-only runtime probe verifies actual Go receipt and rejects altered signature and payload',async()=>{
  const handler=createTemporaryH2RuntimeProbe(Math.floor(Date.now()/1000)+60);
  const url='https://lab.invalid/v3-native-fips204-lab';
  const body=JSON.stringify(signed);
  const request=(data=body,headers={'Content-Type':'application/json'})=>
    new Request(url,{method:'POST',headers,body:data});
  const response=await handler(request());
  assert.equal(response.status,200);
  const result=await response.json();
  assert.equal(result.probe,'ZEPHYR_V3_NATIVE_MLDSA65_LAB_ONLY');
  assert.equal(result.pass,true);
  assert.equal(result.signatureVerified,true);
  assert.equal(result.alteredRejected,true);
  assert.equal(result.payloadRejected,true);
  assert.equal(result.publicKeyBytes,1952);
  assert.equal(result.signatureBytes,3309);
  assert.equal(result.fly_launch_authorized,false);
  assert.equal(result.mainnet_authorized,false);
  assert.equal(result.bodySHA256,Buffer.from(await crypto.subtle.digest('SHA-256',
    new TextEncoder().encode(body))).toString('hex'));
  assert.equal((await handler(new Request(url))).status,404);
  assert.equal((await handler(request('x'.repeat(16385)))).status,413);
  assert.equal((await handler(request(body,{}))).status,415);
  assert.equal((await handler(request(JSON.stringify({...signed,receipt:{
    ...receipt,deploymentRun:'98765'}})))).status,400);
  const expired=createTemporaryH2RuntimeProbe(Math.floor(Date.now()/1000)-1);
  assert.equal((await expired(request())).status,410);
});

// A deliberately opt-in network test of an isolated, zero-binding, expiring
// diagnostic Worker. Never a required production dependency. The endpoint
// is pinned to the dedicated Zephyr test hostname and exact lab route.
const probeURL=process.env.ZEPHYR_V3_H2_RUNTIME_PROBE_URL;
if(probeURL){
  test('real Cloudflare Worker runtime verifies Go FIPS204 public receipt',async()=>{
    assert.match(probeURL,/^https:\/\/zephyr-v3-h2-runtime-probe-[a-z0-9-]{1,36}\.partnerships-536\.workers\.dev\/v3-native-fips204-lab$/);
    const body=JSON.stringify(signed);
    const response=await fetch(probeURL,{method:'POST',redirect:'error',
      headers:{'Content-Type':'application/json'},body,signal:AbortSignal.timeout(20000)});
    assert.equal(response.status,200);
    const r=await response.json();
    assert.equal(r.probe,'ZEPHYR_V3_NATIVE_MLDSA65_LAB_ONLY');
    assert.equal(r.pass,true);
    assert.equal(r.signatureVerified,true);
    assert.equal(r.alteredRejected,true);
    assert.equal(r.payloadRejected,true);
    assert.equal(r.bodySHA256,Buffer.from(await crypto.subtle.digest('SHA-256',
      new TextEncoder().encode(body))).toString('hex'));
    assert.equal(r.publicKeyBytes,1952);
    assert.equal(r.signatureBytes,3309);
    assert.equal(r.fly_launch_authorized,false);
    assert.equal(r.mainnet_authorized,false);
    console.log('REMOTE_FIPS204_LAB_PASS: Go signature verified by Cloudflare runtime; signature and payload mutations refused; body hash '+r.bodySHA256);
  });
}
