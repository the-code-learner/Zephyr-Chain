import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,webcrypto} from 'node:crypto';
import {createResearchOnlyH2ClaimGate,H2_SOURCE_ONLY_INSERT_SQL}
  from './zephyr-v3-h2-oidc-claim-source.mjs';
import {handle as publicWorkerHandler}
  from './zephyr-v3-fly-controller.mjs';

if(!globalThis.crypto)globalThis.crypto=webcrypto;
const now=1800000000;
const sha='a'.repeat(40);
const source=Object.freeze({
  sourceSHA:sha,sourceRun:'12345',sourceAttempt:'1',
  sourceRequesterSHA256:'2'.repeat(64),operatorAuthoritySHA256:'4'.repeat(64)
});
const bRun='67890';
// Independently reviewed B-requester fingerprint belongs to trusted
// provider configuration, never the received signed/public receipt.
const pinnedBRequester='3'.repeat(64);
const keys=generateKeyPairSync('rsa',{modulusLength:2048});
const pub=keys.publicKey.export({format:'jwk'});
const jwtKey={...pub,kid:'h2-research-oidc-kid',use:'sig',alg:'RS256'};
const baseClaims={
  iss:'https://token.actions.githubusercontent.com',
  aud:'zephyr-v3-fly-source-smoke-v1',
  repository:'the-code-learner/Zephyr-Chain',
  repository_id:'1014484821',repository_owner_id:'142033899',
  repository_visibility:'public',runner_environment:'github-hosted',
  workflow_ref:'the-code-learner/Zephyr-Chain/.github/workflows/v3-gh-fly-direct.yml@refs/heads/main',
  ref:'refs/heads/main',event_name:'workflow_dispatch',
  sub:'repo:the-code-learner/Zephyr-Chain:ref:refs/heads/main',
  sha,run_id:bRun,run_attempt:'1',
  iat:now-10,nbf:now-11,exp:now+600
};
const encode=v=>Buffer.from(JSON.stringify(v)).toString('base64url');
function jwt(change={},privateKey=keys.privateKey){
  const payload=encode({alg:'RS256',kid:jwtKey.kid})+'.'+encode({...baseClaims,...change});
  return 'Bearer '+payload+'.'+sign('RSA-SHA256',Buffer.from(payload),privateKey).toString('base64url');
}
const fetcher=async url=>{
  assert.equal(url,'https://token.actions.githubusercontent.com/.well-known/jwks');
  return new Response(JSON.stringify({keys:[jwtKey]}),{status:200});
};
function genuineReceipt(changes={}){
  return {
    permitSHA256:'1'.repeat(64),sourceSHA:sha,
    sourceRun:source.sourceRun,sourceAttempt:source.sourceAttempt,
    sourceRequesterSHA256:source.sourceRequesterSHA256,
    deploymentSHA:sha,deploymentRun:bRun,deploymentAttempt:'1',
    deploymentRequesterSHA256:'3'.repeat(64),
    operatorAuthoritySHA256:source.operatorAuthoritySHA256,
    sourceEnrollmentSHA256:'5'.repeat(64),
    sourceOriginalPacketSHA256:'6'.repeat(64),
    validFromUnix:now-10,validUntilUnix:now+600,
    ...changes
  };
}
function fakeD1({unknown=false,throwError=false}={}){
  const stored=new Map(),calls=[];
  return {
    stored,calls,
    prepare(sql){
      assert.equal(sql,H2_SOURCE_ONLY_INSERT_SQL);
      assert.ok(sql.startsWith('INSERT INTO zephyr_v3_h2_deployment_permit_claims'));
      assert.ok(sql.endsWith('ON CONFLICT DO NOTHING'));
      return {bind(...v){
        assert.equal(v.length,15);
        const row=v;
        return {async run(){
          calls.push(row);
          if(throwError)throw Error('D1 connection not acknowledged');
          if(unknown)return {success:true,meta:{changes:null}};
          const permit=row[0],bKey=row[5]+':'+row[6]+':'+row[7];
          if(stored.has(permit)||[...stored.values()].some(x=>
            x[5]+':'+x[6]+':'+x[7]===bKey))
            return {success:true,meta:{changes:0}};
          stored.set(permit,row);
          return {success:true,meta:{changes:1}};
        }};
      }};
    }
  };
}
function gate({db=fakeD1(),verified=()=>genuineReceipt(),pinned=source,
  pinnedB=pinnedBRequester,trustedClockUnix=()=>now,oidcFetcher=fetcher}={}){
  let cryptoCalls=0;
  const claim=createResearchOnlyH2ClaimGate({
    db,independentlyPinnedSource:pinned,
    independentlyPinnedDeploymentRequesterSHA256:pinnedB,
    oidcFetcher,trustedClockUnix,
    verifyGoFIPS204:async args=>{
      cryptoCalls++;
      return verified(args);
    }
  });
  return {claim,db,get cryptoCalls(){return cryptoCalls;}};
}
const request=(authorization=jwt(),publicEvidence={})=>
  ({authorization,publicEvidence});
const noGo=async (g,input,expected)=>{
  const out=await g.claim(input);
  assert.equal(out.state,expected);
  assert.equal(out.fly_launch_authorized,false);
  assert.equal(out.mainnet_authorized,false);
  return out;
};

test('actual RS256 OIDC B identity, independently pinned A and mock PQ result produce only one D1 INSERT',async()=>{
  const g=gate();
  const ok=await noGo(g,request(),'ZEPHYR_V3_H2_CLAIM_RECORDED_NO_FLY_LAUNCH');
  assert.equal(g.cryptoCalls,1);
  assert.equal(g.db.stored.size,1);
  const values=[...g.db.stored.values()][0];
  assert.deepEqual(values,[
    '1'.repeat(64),sha,'12345','1','2'.repeat(64),sha,bRun,
    '1','3'.repeat(64),'4'.repeat(64),'5'.repeat(64),'6'.repeat(64),
    now-10,now+600,now
  ]);
  assert.equal(Object.keys(ok).sort().join(','),
    'fly_launch_authorized,mainnet_authorized,state');
  await noGo(g,request(),'ZEPHYR_V3_H2_NO_GO_PERMIT_ALREADY_CONSUMED');
  assert.equal(g.db.stored.size,1);
});

test('eight independent overlapping requests can only get one SQL acknowledgement',async()=>{
  const g=gate();
  const result=await Promise.all(Array.from({length:8},()=>
    g.claim(request())));
  assert.equal(result.filter(x=>x.state==='ZEPHYR_V3_H2_CLAIM_RECORDED_NO_FLY_LAUNCH').length,1);
  assert.equal(result.filter(x=>x.state==='ZEPHYR_V3_H2_NO_GO_PERMIT_ALREADY_CONSUMED').length,7);
  assert.equal(g.db.stored.size,1);
});

test('foreign/unsigned B OIDC is rejected BEFORE invoking Go verifier or D1',async()=>{
  for(const [name,token] of [
    ['wrong SHA',jwt({sha:'b'.repeat(40)})],
    ['same A run',jwt({run_id:'12345'})],
    ['wrong workflow',jwt({workflow_ref:'the-code-learner/Zephyr-Chain/.github/workflows/v3-fly-machine-source.yml@refs/heads/main'})],
    ['push not dispatch',jwt({event_name:'push'})],
    ['invalid issuer',jwt({iss:'https://attacker.invalid'})],
    ['foreign repository',jwt({repository:'attacker/Zephyr-Chain'})],
    ['altered attempt',jwt({run_attempt:'0'})],
    ['untrusted malformed token',jwt().slice(0,-15)+'garbage'],
    ['missing bearer','']
  ]){
    const g=gate();
    await noGo(g,request(token),'ZEPHYR_V3_H2_NO_GO_GITHUB_B_OIDC');
    assert.equal(g.cryptoCalls,0,name);
    assert.equal(g.db.calls.length,0,name);
  }
});

test('Go verifier must actually return exact structured receipt; no caller verified:true flag',async()=>{
  for(const [name,verified] of [
    ['boolean forged',()=>true],
    ['user claim',()=>({verified:true})],
    ['cross-source substitution',()=>genuineReceipt({sourceRun:'12346'})],
    ['changed verified deployment run',()=>genuineReceipt({deploymentRun:'67891'})],
    ['changed verified deployment attempt',()=>genuineReceipt({deploymentAttempt:'2'})],
    ['unknown receipt field',()=>genuineReceipt({trustedByPeer:true})],
    ['source operator substitution',()=>genuineReceipt({operatorAuthoritySHA256:'f'.repeat(64)})],
    ['source requester substitution',()=>genuineReceipt({sourceRequesterSHA256:'f'.repeat(64)})],
    ['deployment requester collision with operator',()=>genuineReceipt({deploymentRequesterSHA256:'4'.repeat(64)})],
    ['different valid deployment B requester',()=>genuineReceipt({deploymentRequesterSHA256:'7'.repeat(64)})],
    ['deployment requester collision with A',()=>genuineReceipt({deploymentRequesterSHA256:'2'.repeat(64)})],
    ['invalid permit digest',()=>genuineReceipt({permitSHA256:'X'.repeat(64)})],
    ['too long permit',()=>genuineReceipt({validUntilUnix:now+1201})],
    ['expired permit',()=>genuineReceipt({validUntilUnix:now})],
    ['future permit',()=>genuineReceipt({validFromUnix:now+31})],
    ['no verified public signature',()=>{throw Error('Go rejects malicious signed QC');}]
  ]){
    const g=gate({verified});
    const result=await g.claim(request());
    assert.match(result.state,/^ZEPHYR_V3_H2_NO_GO_(PQ_VERIFICATION|UNTRUSTED_OR_EXPIRED_PERMIT)$/);
    assert.equal(g.db.calls.length,0,name);
  }
});

test('source authority and run A MUST originate from independent configuration, not public evidence',async()=>{
  const g=gate({pinned:{...source,sourceRun:bRun}});
  const response=await g.claim(request(jwt(),{verified:true,operatorAuthoritySHA256:'9'.repeat(64)}));
  assert.equal(response.state,'ZEPHYR_V3_H2_NO_GO_GITHUB_B_OIDC');
  assert.equal(g.db.calls.length,0);
  const foreign=gate({pinned:{...source,sourceSHA:'b'.repeat(40)}});
  await noGo(foreign,request(),'ZEPHYR_V3_H2_NO_GO_GITHUB_B_OIDC');
  assert.equal(foreign.db.calls.length,0);
  for(const pinned of [
    {...source,operatorAuthoritySHA256:source.sourceRequesterSHA256},
    {...source,sourceRequesterSHA256:'0'.repeat(64)},
    {...source,extraPublicKey:'disallowed'}
  ]){
    assert.throws(()=>gate({pinned}),
      /ZEPHYR_V3_H2_NO_INDEPENDENT_VERIFIER_OR_SOURCE_TRUST/);
  }
});


test('B requester ML-DSA pin MUST be preconfigured independently, not inferred from public receipt',async()=>{
  assert.throws(()=>createResearchOnlyH2ClaimGate({
    db:fakeD1(),independentlyPinnedSource:source,
    verifyGoFIPS204:()=>genuineReceipt(),oidcFetcher:fetcher,
    trustedClockUnix:()=>now
  }),/ZEPHYR_V3_H2_NO_INDEPENDENT_VERIFIER_OR_SOURCE_TRUST/);
  for(const invalid of [
    '','0'.repeat(64),'A'.repeat(64),
    source.sourceRequesterSHA256,source.operatorAuthoritySHA256
  ]){
    assert.throws(()=>gate({pinnedB:invalid}),
      /ZEPHYR_V3_H2_NO_INDEPENDENT_VERIFIER_OR_SOURCE_TRUST/);
  }
  const realB='7'.repeat(64);
  const g=gate({pinnedB:realB,verified:()=>genuineReceipt({
    deploymentRequesterSHA256:realB
  })});
  const result=await noGo(g,request(),
    'ZEPHYR_V3_H2_CLAIM_RECORDED_NO_FLY_LAUNCH');
  assert.equal(result.fly_launch_authorized,false);
  assert.equal(g.db.calls[0][8],realB);
  const pinned=gate({pinnedB:realB});
  await noGo(pinned,request(jwt(),{
    deploymentRequesterSHA256:pinnedBRequester,
    independentlyPinnedDeploymentRequesterSHA256:pinnedBRequester
  }),'ZEPHYR_V3_H2_NO_GO_UNTRUSTED_OR_EXPIRED_PERMIT');
  assert.equal(pinned.db.calls.length,0);
  // Even a syntactically valid public "approved B key" is no substitute
  // for the previously pinned value configured outside the request.
  let sawPin=false;
  const provider=gate({verified:({independentlyPinnedDeploymentRequesterSHA256})=>{
    sawPin=independentlyPinnedDeploymentRequesterSHA256===pinnedBRequester;
    return genuineReceipt();
  }});
  await noGo(provider,request(jwt(),{pretendPinnedB:'f'.repeat(64)}),
    'ZEPHYR_V3_H2_CLAIM_RECORDED_NO_FLY_LAUNCH');
  assert.equal(sawPin,true);
});

test('D1 unknown, returned 0 and exception fail closed without retry or Fly launch',async()=>{
  for(const db of [fakeD1({unknown:true}),fakeD1({throwError:true})]){
    const g=gate({db});
    await noGo(g,request(),'ZEPHYR_V3_H2_NO_GO_D1_UNCERTAIN');
    assert.equal(db.calls.length,1);
    assert.equal(db.stored.size,0);
  }
  const empty=fakeD1();
  empty.prepare=()=>({bind:()=>({run:async()=>({success:true,meta:{changes:2}})})});
  await noGo(gate({db:empty}),request(),'ZEPHYR_V3_H2_NO_GO_D1_UNCERTAIN');
});


test('untrusted request may NOT supply or rewind Unix time; signed B JWT still expires',async()=>{
  for(const attackerClock of [now-1000,now+1000,0,'1800000000',null]){
    const g=gate();
    const forged={...request(jwt({exp:now-1})),nowUnix:attackerClock};
    await noGo(g,forged,'ZEPHYR_V3_H2_NO_GO_BAD_ADMIN_INPUT');
    assert.equal(g.cryptoCalls,0);
    assert.equal(g.db.calls.length,0);
  }
  const expired=gate();
  await noGo(expired,request(jwt({iat:now-720,nbf:now-720,exp:now-1}),
    {nowUnix:now-730,verified:true}),'ZEPHYR_V3_H2_NO_GO_GITHUB_B_OIDC');
  assert.equal(expired.cryptoCalls,0);
  assert.equal(expired.db.calls.length,0);
  for(const payload of [null,[],{}, {authorization:jwt()},{
    authorization:jwt(),publicEvidence:{},trustedClockUnix:()=>now-500
  }]){
    const g=gate();
    await noGo(g,payload,'ZEPHYR_V3_H2_NO_GO_BAD_ADMIN_INPUT');
    assert.equal(g.db.calls.length,0);
  }
});

test('provider clock, not the requester, is passed to Go and written into D1 claim time',async()=>{
  let t=now;
  let observed;
  const g=gate({
    trustedClockUnix:()=>t,
    verified:async args=>{
      observed=args;
      assert.equal(args.nowUnix,now);
      assert.equal(args.identity.expiresAtUnix,now+600);
      assert.equal(Object.isFrozen(args.identity),true);
      t+=7;
      return genuineReceipt();
    }
  });
  const result=await noGo(g,request(jwt(),{nowUnix:now-500}),
    'ZEPHYR_V3_H2_CLAIM_RECORDED_NO_FLY_LAUNCH');
  assert.equal(result.fly_launch_authorized,false);
  assert.equal(g.db.calls.length,1);
  assert.equal(g.db.calls[0].at(-1),now+7);
  assert.ok(observed);
});

test('trusted clock failures, rollback and hostile post-verification time jumps never write D1',async()=>{
  for(const brokenClock of [()=>NaN,()=>0,()=>{throw Error('clock offline');}]){
    const g=gate({trustedClockUnix:brokenClock});
    await noGo(g,request(),'ZEPHYR_V3_H2_NO_GO_TRUSTED_CLOCK_UNCERTAIN');
    assert.equal(g.cryptoCalls,0);
    assert.equal(g.db.calls.length,0);
  }
  for(const drift of [-1,91]){
    let t=now;
    const g=gate({trustedClockUnix:()=>t,verified:()=>{
      t+=drift;
      return genuineReceipt();
    }});
    await noGo(g,request(),drift<0?
      'ZEPHYR_V3_H2_NO_GO_TRUSTED_CLOCK_UNCERTAIN':
      'ZEPHYR_V3_H2_NO_GO_STALE_GITHUB_B_OIDC');
    assert.equal(g.cryptoCalls,1);
    assert.equal(g.db.calls.length,0);
  }
  assert.throws(()=>createResearchOnlyH2ClaimGate({
    db:fakeD1(),independentlyPinnedSource:source,
    independentlyPinnedDeploymentRequesterSHA256:pinnedBRequester,
    verifyGoFIPS204:()=>genuineReceipt(),
    oidcFetcher:fetcher,trustedClockUnix:now
  }),/ZEPHYR_V3_H2_NO_INDEPENDENT_VERIFIER_OR_SOURCE_TRUST/);
});

test('expires during Go: JWT or separately signed operator permit cannot claim D1',async()=>{
  for(const change of [
    {clockShift:601,receipt:()=>genuineReceipt(),
      expected:'ZEPHYR_V3_H2_NO_GO_STALE_GITHUB_B_OIDC'},
    {clockShift:31,receipt:()=>genuineReceipt({validUntilUnix:now+30}),
      expected:'ZEPHYR_V3_H2_NO_GO_UNTRUSTED_OR_EXPIRED_PERMIT'},
  ]){
    let t=now;
    const g=gate({trustedClockUnix:()=>t,verified:()=>{
      t+=change.clockShift;
      return change.receipt();
    }});
    await noGo(g,request(),change.expected);
    assert.equal(g.cryptoCalls,1);
    assert.equal(g.db.calls.length,0);
  }
});

test('OIDC token expires or trusted clock rewinds while JWKS network verification is awaiting',async()=>{
  for(const delta of [-1,2,91]){
    let t=now;
    const g=gate({
      trustedClockUnix:()=>t,
      oidcFetcher:async url=>{
        const out=await fetcher(url);
        t+=delta;
        return out;
      }
    });
    const bearer=delta===2?jwt({exp:now+1}):jwt();
    await noGo(g,request(bearer),delta<0?
      'ZEPHYR_V3_H2_NO_GO_TRUSTED_CLOCK_UNCERTAIN':
      'ZEPHYR_V3_H2_NO_GO_STALE_GITHUB_B_OIDC');
    assert.equal(g.cryptoCalls,0);
    assert.equal(g.db.calls.length,0);
  }
});

test('public controller has no H2 claim route even with genuine authorization',async()=>{
  const response=await publicWorkerHandler(new Request(
    'https://zephyr-v3.example/_zephyr/v3/fly/v1/h2-claim',{
      method:'POST',headers:{authorization:jwt(),'content-type':'application/json'},
      body:JSON.stringify({verified:true,permitSHA256:'1'.repeat(64)})
    }),{}, {fetcher,now:now*1000});
  assert.equal(response.status,404);
  assert.equal((await response.json()).state,'ZEPHYR_V3_FLY_ROUTE_NOT_FOUND');
});


test('D1 failure with misleading changes=1 and late success acknowledgement are NO-GO',async()=>{
 for(const shift of [null,-1,91,31]){
  let t=now;
  const db={prepare:()=>({bind:()=>({run:async()=>{
    if(shift===null)return {success:false,meta:{changes:1}};
    t+=shift;return {success:true,meta:{changes:1}};
  }})})};
  const g=gate({db,trustedClockUnix:()=>t,verified:()=>genuineReceipt({validUntilUnix:now+30})});
  await noGo(g,request(),shift===null?'ZEPHYR_V3_H2_NO_GO_D1_UNCERTAIN':'ZEPHYR_V3_H2_NO_GO_D1_LATE_ACK');
 }
});
