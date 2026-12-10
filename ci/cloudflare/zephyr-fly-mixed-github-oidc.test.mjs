// Real RS256 cryptographic vectors, fake GitHub JWKS HTTP: NO GH/CF/Fly credentials.
import test,{before} from 'node:test';
import assert from 'node:assert/strict';
import {webcrypto} from 'node:crypto';
import {verifyZephyrFlyOIDC,validateZephyrFlyLaunchBody,
        ZEPHYR_FLY_OIDC_CONTEXT as C} from './zephyr-fly-mixed-github-oidc.mjs';

const NOW=1796900000000,SECS=Math.floor(NOW/1000);
const b64=x=>Buffer.from(x).toString('base64url');
const encode=x=>b64(JSON.stringify(x));
let keys,jwk;
before(async()=>{
  keys=await webcrypto.subtle.generateKey(
    {name:'RSASSA-PKCS1-v1_5',modulusLength:2048,
     publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},
    true,['sign','verify']);
  jwk=await webcrypto.subtle.exportKey('jwk',keys.publicKey);
  jwk.kid='test-gh-jwk-2048';
  jwk.use='sig';
  jwk.alg='RS256';
});
const SHA='d7f032198913a2a67da0735065f56b4b217dfd34';
function claims(overrides={}){
  return {
    iss:C.issuer,aud:C.audience,
    repository:C.repo,repository_id:C.repoId,
    repository_owner_id:C.ownerId,
    repository_visibility:'public',
    ref:C.ref,sub:'repo:'+C.repo+':ref:'+C.ref,
    workflow_ref:C.workflow,event_name:'push',
    sha:SHA,run_id:'48531092968',run_attempt:'1',
    iat:SECS-20,nbf:SECS-20,exp:SECS+280,
    ...overrides,
  };
}
async function jwt(data=claims(),header={},signWith=keys.privateKey){
  const first=encode({alg:'RS256',typ:'JWT',kid:jwk.kid,...header});
  const second=encode(data);
  const bytes=new TextEncoder().encode(first+'.'+second);
  const sig=await webcrypto.subtle.sign('RSASSA-PKCS1-v1_5',signWith,bytes);
  return first+'.'+second+'.'+b64(new Uint8Array(sig));
}
function fakeNet({jwks={keys:[jwk]},status=200,redirection=false,throwNetwork=false}={}){
  let requests=0;
  async function fetcher(url,opts){
    requests++;
    assert.equal(url,C.issuer+'/.well-known/jwks');
    assert.equal(opts.method,'GET');
    assert.equal(opts.redirect,'manual');
    assert.equal(opts.headers.Accept,'application/json');
    if(throwNetwork)throw new Error('simulated unavailable JWKS');
    if(redirection)return new Response('',{status:302,headers:{location:'https://fake/' }});
    return new Response(JSON.stringify(jwks),{status,headers:{'content-type':'application/json'}});
  }
  return {fetcher,requests:()=>requests};
}
const check=async(token,network=fakeNet())=>verifyZephyrFlyOIDC(
  token,{now:NOW,fetcher:network.fetcher,subtle:webcrypto.subtle});
test('genuine signed pinned-run RS256 GH OIDC JWT accepted',async()=>{
  const net=fakeNet(),result=await check(await jwt(),net);
  assert.equal(result.ok,true);
  assert.deepEqual(result.context,{
    sourceSHA:SHA,runID:'48531092968',runAttempt:'1',
    workflow:C.workflow,ref:C.ref,
  });
  assert.equal(net.requests(),1);
});
test('any body mismatching signed run SHA rejected',async()=>{
  const ctx=(await check(await jwt())).context;
  const body={
    sourceSHA:SHA,runID:'48531092968',runAttempt:'1',
    nonce:'a'.repeat(32),callbackSecret:'b'.repeat(64),
    relayHost:'flysigner-github.tunnl.gg',
  };
  assert.deepEqual(validateZephyrFlyLaunchBody(body,ctx),{
    ...body,runID:48531092968,runAttempt:1,workflow:C.workflow,
  });
  for(const patch of [
    {sourceSHA:'0'.repeat(40)},{runID:'48531092969'},
    {runAttempt:'2'},{nonce:'bad'},{callbackSecret:'bad'},
    {relayHost:'127.0.0.1'},
    {relayHost:'example.com'}, {relayHost:'not-safe.trycloudflare.com'},
    {foo:'extra'}, {workflow:'attacker'},
  ]){
    assert.equal(validateZephyrFlyLaunchBody({...body,...patch},ctx),null);
  }
  assert.equal(validateZephyrFlyLaunchBody(null,ctx),null);
});
for(const [name,patch] of [
  ['wrong GH repository',{repository:'another/Zephyr-Chain'}],
  ['wrong GH numeric repository ID',{repository_id:'0'}],
  ['wrong owner ID',{repository_owner_id:'0'}],
  ['private fork or private repo',{repository_visibility:'private'}],
  ['wrong workflow path',{workflow_ref:C.repo+'/.github/workflows/other.yml@'+C.ref}],
  ['main branch instead of approved P0 lab ref',{ref:'refs/heads/main'}],
  ['malicious actor branch',{ref:'refs/heads/feature/attacker'}],
  ['pull_request event',{event_name:'pull_request'}],
  ['wrong GitHub sub',{sub:'repo:another/repo:ref:'+C.ref}],
  ['wrong OIDC audience',{aud:'https://example.com'}],
  ['wrong OIDC issuer',{iss:'https://invalid.example'}],
  ['non-Git commit SHA',{sha:'main'}],
  ['run attempt zero',{run_attempt:'0'}],
  ['oversized run number',{run_id:'999999999999999999999'}],
  ['expired JWT',{exp:SECS-200}],
  ['JWT issued too long ago',{iat:SECS-1000}],
  ['future issued JWT',{iat:SECS+200}],
  ['not yet valid JWT',{nbf:SECS+200}],
]){
  test('signed OIDC rejects '+name,async()=>{
    const result=await check(await jwt(claims(patch)));
    assert.equal(result.ok,false);
    assert.equal(result.reason,'UNTRUSTED_GITHUB_OIDC');
  });
}
test('signed payload mutations without new signature rejected',async()=>{
  const original=await jwt();
  const parts=original.split('.');
  const data=claims({sha:'f'.repeat(40)});
  parts[1]=encode(data);
  assert.equal((await check(parts.join('.'))).ok,false);
});
test('unknown trusted issuer JWK kid rejected',async()=>{
  const tok=await jwt(claims(),{kid:'untrusted-kid'});
  const net=fakeNet();
  assert.equal((await check(tok,net)).ok,false);
  assert.equal(net.requests(),1);
});
test('untrusted signing algorithm rejected before JWKS network',async()=>{
  const tok=await jwt(claims(),{alg:'none'});
  const net=fakeNet();
  assert.equal((await check(tok,net)).ok,false);
  assert.equal(net.requests(),0);
});
test('missing issuer JWKS and redirect rejected',async()=>{
  for(const opts of [{status:503},{throwNetwork:true},{redirection:true}]){
    const net=fakeNet(opts);
    assert.equal((await check(await jwt(),net)).ok,false);
  }
});
test('untrusted duplicate issuer JWK key IDs rejected',async()=>{
  const net=fakeNet({jwks:{keys:[jwk,jwk]}});
  assert.equal((await check(await jwt(),net)).ok,false);
});
test('invalid/deformed token rejected without untrusted fetch',async()=>{
  for(const token of ['',null,'not.a.jwt','x'.repeat(15000),'abc.def.ghi']){
    const net=fakeNet();
    assert.equal((await check(token,net)).ok,false);
    assert.equal(net.requests(),0);
  }
});
