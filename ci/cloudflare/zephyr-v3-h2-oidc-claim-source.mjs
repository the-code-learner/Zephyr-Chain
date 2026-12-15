// Research-only Zephyr V3 one-shot deployment-B D1 admission composer.
// NOT imported by the public Worker entry point; no HTTP route, Fly write,
// Cloudflare migration, operator key or independent-governance claim.
// This module is NOT safe to wire to start/serve until a real independent
// provider-side Go1.27 FIPS204 verifier (not an untrusted callback or
// requester-supplied "verified" field) and antirollback policy are deployed.
import {authenticate} from './zephyr-v3-fly-controller.mjs';
import {verifyBRequesterPermitPossession} from './zephyr-v3-h2-requester-enrollment.mjs';

const SHA=/^[0-9a-f]{40}$/;
const HEX=/^[0-9a-f]{64}$/;
const RUN=/^[1-9][0-9]{0,17}$/;
// Even an otherwise valid GitHub JWT/permit cannot authorize an arbitrarily
// delayed verification. This source-only bound is NOT a Fly-launch approval.
const MAX_ADMISSION_SECONDS=90;
const COLUMNS=[
  'permit_sha256','source_sha','source_run','source_attempt',
  'source_requester_sha256','deployment_sha','deployment_run',
  'deployment_attempt','deployment_requester_sha256',
  'operator_authority_sha256','source_enrollment_sha256',
  'source_packet_sha256','valid_from_unix','valid_until_unix','claimed_unix'
];
const INSERT='INSERT INTO zephyr_v3_h2_deployment_permit_claims ('+
  COLUMNS.join(',')+') VALUES ('+COLUMNS.map(()=>'?').join(',')+
  ') ON CONFLICT DO NOTHING';
// The enrolled gate requires a provider-issued PROTECTED-MAIN candidate in
// the same atomic statement as the permit claim. Lab tables cannot qualify.
// A fresh claim JWT and independent B pin are still mandatory; the historical
// possession proof is bounded to 20 minutes, not a renewable approval.
const ENROLLED_INSERT='INSERT INTO zephyr_v3_h2_deployment_permit_claims ('+
  COLUMNS.join(',')+') SELECT '+COLUMNS.slice(0,-1).map(()=>'?').join(',')+
  ',unixepoch() WHERE unixepoch()>=CAST(? AS INTEGER) AND unixepoch()<=CAST(? AS INTEGER)'+
  ' AND unixepoch()<CAST(? AS INTEGER) AND unixepoch()<CAST(? AS INTEGER)'+
  ' AND EXISTS (SELECT 1 FROM zephyr_v3_b_challenges AS b'+
  ' JOIN zephyr_v3_b_challenge_consumptions AS c ON c.challenge=b.challenge'+
  ' WHERE b.sha=? AND b.run=? AND b.attempt=? AND c.requester_sha256=? AND b.challenge=?'+
  ' AND c.consumed_unix>=b.issued_unix AND c.consumed_unix<b.expires_unix'+
  ' AND c.consumed_unix<c.oidc_expires_unix AND c.consumed_unix<=unixepoch()'+
  ' AND c.consumed_unix>=unixepoch()-1200 AND c.consumed_unix<=CAST(? AS INTEGER)+30) ON CONFLICT DO NOTHING';
// Same single SQL statement, plus responder grant columns. The schema's
// trigger reserves the original claim in the same transaction. Old and new
// formats share the original one-shot fence, not independent ledgers.
const RESPONDER_INSERT=ENROLLED_INSERT
  .replace('INSERT INTO zephyr_v3_h2_deployment_permit_claims ('+COLUMNS.join(',')+')',
    'INSERT INTO zephyr_v3_h2_responder_bound_claims ('+COLUMNS.concat(["responder_sha256","responder_grant_sha256","grant_from_unix","grant_until_unix"]).join(',')+')')
  .replace(',unixepoch() WHERE',',unixepoch(),?,?,?,? WHERE')
  .replace(' AND EXISTS (SELECT 1', ' AND unixepoch()>=CAST(? AS INTEGER) AND unixepoch()<CAST(? AS INTEGER) AND EXISTS (SELECT 1');
// Real D1 reports TWO changed rows for the trigger-backed claim.
// Require exact total change count and primary readback of BOTH rows.
const RESPONDER_READ='SELECT '+COLUMNS.map(c=>'g.'+c).concat([
  'g.responder_sha256','g.responder_grant_sha256','g.grant_from_unix','g.grant_until_unix'
]).join(',')+' FROM zephyr_v3_h2_responder_bound_claims AS g JOIN zephyr_v3_h2_deployment_permit_claims AS p ON '+
  COLUMNS.map(c=>'p.'+c+'=g.'+c).join(' AND ')+' WHERE g.permit_sha256=?';
const RECEIPT_KEYS=[
  'deploymentRequesterSHA256','deploymentRun','deploymentAttempt',
  'deploymentSHA','operatorAuthoritySHA256','permitSHA256',
  'sourceAttempt','sourceEnrollmentSHA256','sourceOriginalPacketSHA256',
  'sourceRequesterSHA256','sourceRun','sourceSHA',
  'validFromUnix','validUntilUnix'
].sort().join(',');

function plain(x){return x!==null&&typeof x==='object'&&!Array.isArray(x)&&
  (Object.getPrototypeOf(x)===Object.prototype||Object.getPrototypeOf(x)===null);}
function validHash(s){return typeof s==='string'&&HEX.test(s)&&s!=='0'.repeat(64);}
function validRun(s){return typeof s==='string'&&RUN.test(s);}
function readTrustedUnix(clock){
  // Read only the provider-owned clock, never an HTTP body/query property.
  try{
    const value=clock();
    return Number.isSafeInteger(value)&&value>0?value:null;
  }catch{return null;}
}
function validSourcePin(p){
  return plain(p)&&Object.keys(p).sort().join(',')===
    'operatorAuthoritySHA256,sourceAttempt,sourceRequesterSHA256,sourceRun,sourceSHA'&&
    SHA.test(p.sourceSHA||'')&&validRun(p.sourceRun)&&validRun(p.sourceAttempt)&&
    validHash(p.sourceRequesterSHA256)&&validHash(p.operatorAuthoritySHA256)&&
    p.sourceRequesterSHA256!==p.operatorAuthoritySHA256;
}
function verifiedReceiptMatchesOIDC(receipt,source,deploymentRequesterPin,identity,nowUnix){
  if(!plain(receipt)||Object.keys(receipt).sort().join(',')!==RECEIPT_KEYS||
    !Number.isSafeInteger(nowUnix)||nowUnix<=0||!identity||
    identity.direct!==true||identity.networkReadOnly===true||
    !Number.isSafeInteger(identity.expiresAtUnix)||
    identity.expiresAtUnix<=nowUnix||
    !SHA.test(identity.sha||'')||!validRun(identity.run)||!validRun(identity.attempt)||
    identity.sha!==source.sourceSHA||identity.run===source.sourceRun||
    receipt.sourceSHA!==source.sourceSHA||
    receipt.sourceRun!==source.sourceRun||
    receipt.sourceAttempt!==source.sourceAttempt||
    receipt.sourceRequesterSHA256!==source.sourceRequesterSHA256||
    receipt.operatorAuthoritySHA256!==source.operatorAuthoritySHA256||
    receipt.deploymentSHA!==identity.sha||
    receipt.deploymentRun!==identity.run||
    receipt.deploymentAttempt!==identity.attempt||
    !validHash(receipt.permitSHA256)||
    !validHash(receipt.sourceEnrollmentSHA256)||
    !validHash(receipt.sourceOriginalPacketSHA256)||
    !validHash(receipt.deploymentRequesterSHA256)||
    receipt.deploymentRequesterSHA256!==deploymentRequesterPin||
    receipt.deploymentRequesterSHA256===source.sourceRequesterSHA256||
    receipt.deploymentRequesterSHA256===source.operatorAuthoritySHA256||
    !Number.isSafeInteger(receipt.validFromUnix)||
    !Number.isSafeInteger(receipt.validUntilUnix)||
    receipt.validFromUnix<=0||receipt.validUntilUnix<=receipt.validFromUnix||
    receipt.validUntilUnix-receipt.validFromUnix>1200||
    nowUnix<receipt.validFromUnix-30||nowUnix>=receipt.validUntilUnix)
    return false;
  return true;
}
function values(receipt,source,identity,nowUnix){
  // The B deployment scope is taken from the cryptographically verified
  // GitHub OIDC *claims*, never from a caller-selected deployment field.
  // Source/operator pins are separately preconfigured, not public evidence.
  return [receipt.permitSHA256,source.sourceSHA,source.sourceRun,
    source.sourceAttempt,source.sourceRequesterSHA256,identity.sha,
    identity.run,identity.attempt,receipt.deploymentRequesterSHA256,
    source.operatorAuthoritySHA256,receipt.sourceEnrollmentSHA256,
    receipt.sourceOriginalPacketSHA256,receipt.validFromUnix,
    receipt.validUntilUnix,nowUnix];
}

// Dependency injection here enables OFFLINE unit tests; the caller must
// review and install the authentic, independent Go ML-DSA verifier *inside*
// a trusted administrative process before importing this in a live Worker.
// Untrusted JS callbacks/JSON are NOT adequate authentication.
export function createResearchOnlyH2ClaimGate({
  db, independentlyPinnedSource, independentlyPinnedDeploymentRequesterSHA256,
  verifyGoFIPS204, oidcFetcher=fetch, independentlyEnrolledDeploymentScope,
  independentlyEnrolledChallenge,independentlyPinnedResponder,
  trustedClockUnix=()=>Math.floor(Date.now()/1000)
}={}){
  if(typeof verifyGoFIPS204!=='function'||typeof oidcFetcher!=='function'||
    typeof trustedClockUnix!=='function'||
    !db||typeof db.prepare!=='function'||
    !validSourcePin(independentlyPinnedSource)||
    !validHash(independentlyPinnedDeploymentRequesterSHA256)||
    independentlyPinnedDeploymentRequesterSHA256===independentlyPinnedSource.sourceRequesterSHA256||
    independentlyPinnedDeploymentRequesterSHA256===independentlyPinnedSource.operatorAuthoritySHA256)
    throw Error('ZEPHYR_V3_H2_NO_INDEPENDENT_VERIFIER_OR_SOURCE_TRUST');
  // Both source A and deployment B requester keys are pre-enrolled by
  // the trusted administrator OUTSIDE the public permit, evidence or JWT.
  // The B-run JWT proves the run, NOT its ephemeral ML-DSA requester key.
  // Never infer its fingerprint from publicEvidence or the Go receipt.
  // Do not export either pin or create any Worker route/endpoint.
  const source=Object.freeze({...independentlyPinnedSource});
  const deploymentRequesterPin=independentlyPinnedDeploymentRequesterSHA256;
  // Optional ONLY for backward-compatible isolated research tests. The new
  // enrolled native factory requires this separately reviewed exact scope.
  const enrolled=independentlyEnrolledDeploymentScope;
  if(enrolled!==undefined&&(!plain(enrolled)||
    Object.keys(enrolled).sort().join(',')!=='attempt,run,sha'||
    !validHash(independentlyEnrolledChallenge)||
    enrolled.sha!==source.sourceSHA||!validRun(enrolled.run)||
    !validRun(enrolled.attempt)||enrolled.run===source.sourceRun))
    throw Error('ZEPHYR_V3_H2_NO_INDEPENDENT_ENROLLED_SCOPE');
  if(enrolled===undefined&&independentlyEnrolledChallenge!==undefined)
    throw Error('ZEPHYR_V3_H2_NO_INDEPENDENT_ENROLLED_SCOPE');
  const scope=enrolled===undefined?null:Object.freeze({...enrolled});
  const challenge=independentlyEnrolledChallenge;
  const responder=independentlyPinnedResponder===undefined?null:Object.freeze({...independentlyPinnedResponder});
  if(responder&&(!scope||Object.keys(responder).sort().join(',')!=='responderGrantSHA256,responderSHA256'||
    !validHash(responder.responderGrantSHA256)||!validHash(responder.responderSHA256)||
    [source.sourceRequesterSHA256,source.operatorAuthoritySHA256,deploymentRequesterPin].includes(responder.responderSHA256)))
    throw Error('ZEPHYR_V3_H2_NO_INDEPENDENT_RESPONDER_GRANT');
  return async function claimOnce(input={}){
    // Always return a NON-AUTHORIZING receipt. No caller can interpret
    // "CLAIM_RECORDED" as a Fly execution or mainnet GO authorization.
    const refuse=reason=>({state:reason,fly_launch_authorized:false,
      mainnet_authorized:false});
    // Reject even an otherwise valid request containing a supplied clock.
    // All clock control stays with the trusted administrative gate owner.
    if(!plain(input)||Object.keys(input).sort().join(',')!==
        (scope?'authorization,proof,publicEvidence':'authorization,publicEvidence')||
      typeof input.authorization!=='string'||input.authorization.length>14032)
      return refuse('ZEPHYR_V3_H2_NO_GO_BAD_ADMIN_INPUT');
    const {authorization,publicEvidence}=input;
    const receivedUnix=readTrustedUnix(trustedClockUnix);
    if(receivedUnix===null)
      return refuse('ZEPHYR_V3_H2_NO_GO_TRUSTED_CLOCK_UNCERTAIN');
    let identity,lastIdentityUnix=receivedUnix;
    if(scope){
      // The exact permit hash is signed by B and independently verified
      // against the Go attestation below. A legacy Fly bearer or prior
      // enrollment proof is not an admission credential.
      const permit=publicEvidence?.receipt?.permitSHA256;
      if(!validHash(permit))return refuse('ZEPHYR_V3_H2_NO_GO_B_PERMIT_POSSESSION');
      const clock=()=>{
        const n=readTrustedUnix(trustedClockUnix);
        if(n===null||n<lastIdentityUnix||n-receivedUnix>MAX_ADMISSION_SECONDS)
          throw Error('uncertain provider clock');
        lastIdentityUnix=n;return n;
      };
      const proved=await verifyBRequesterPermitPossession({authorization,proof:input.proof},{
        ...scope,challenge,requesterSHA256:deploymentRequesterPin,permitSHA256:permit
      },{fetcher:oidcFetcher,clock});
      if(!proved||proved.labOnly!==false)
        return refuse('ZEPHYR_V3_H2_NO_GO_B_PERMIT_POSSESSION');
      identity=Object.freeze({...proved,direct:true,networkReadOnly:false});
    }else{
      // Historical standalone research-only gate, never enrolled.
      identity=await authenticate(authorization,oidcFetcher,receivedUnix);
    }
    if(!identity||identity.direct!==true||identity.networkReadOnly===true||
      identity.sha!==source.sourceSHA||identity.run===source.sourceRun||
      (scope&&(identity.sha!==scope.sha||identity.run!==scope.run||identity.attempt!==scope.attempt)))
      return refuse('ZEPHYR_V3_H2_NO_GO_GITHUB_B_OIDC');
    const beforeGoUnix=readTrustedUnix(trustedClockUnix);
    if(beforeGoUnix===null||beforeGoUnix<lastIdentityUnix)
      return refuse('ZEPHYR_V3_H2_NO_GO_TRUSTED_CLOCK_UNCERTAIN');
    if(beforeGoUnix-receivedUnix>MAX_ADMISSION_SECONDS||
      identity.expiresAtUnix<=beforeGoUnix)
      return refuse('ZEPHYR_V3_H2_NO_GO_STALE_GITHUB_B_OIDC');
    let receipt;
    try{
      // Go must verify BOTH A and B identities, exact public source H1/H2
      // wallet execution, two original 3/4 QCs, separately pinned
      // operator ML-DSA-65 key, signed B permit and expiry.
      // No "verified:true" from an HTTP request is ever consulted here.
      receipt=await verifyGoFIPS204({
        source,identity:Object.freeze({...identity}),
        independentlyPinnedDeploymentRequesterSHA256:deploymentRequesterPin,
        publicEvidence,nowUnix:beforeGoUnix
      });
    }catch{return refuse('ZEPHYR_V3_H2_NO_GO_PQ_VERIFICATION');}
    const beforeClaimUnix=readTrustedUnix(trustedClockUnix);
    if(beforeClaimUnix===null||beforeClaimUnix<beforeGoUnix)
      return refuse('ZEPHYR_V3_H2_NO_GO_TRUSTED_CLOCK_UNCERTAIN');
    if(beforeClaimUnix-receivedUnix>MAX_ADMISSION_SECONDS||
      identity.expiresAtUnix<=beforeClaimUnix)
      return refuse('ZEPHYR_V3_H2_NO_GO_STALE_GITHUB_B_OIDC');
    let grant=null;
    if(responder){
      if(!plain(receipt))return refuse('ZEPHYR_V3_H2_NO_GO_RESPONDER_GRANT');
      const {responderSHA256,responderGrantSHA256,grantFromUnix,grantUntilUnix,...base}=receipt;
      if(responderSHA256!==responder.responderSHA256||responderGrantSHA256!==responder.responderGrantSHA256||
        !Number.isSafeInteger(grantFromUnix)||!Number.isSafeInteger(grantUntilUnix)||
        grantFromUnix<base.validFromUnix||grantUntilUnix>base.validUntilUnix||grantUntilUnix<=grantFromUnix||
        beforeClaimUnix<grantFromUnix||beforeClaimUnix>=grantUntilUnix)
        return refuse('ZEPHYR_V3_H2_NO_GO_RESPONDER_GRANT');
      grant=Object.freeze({responderSHA256,responderGrantSHA256,grantFromUnix,grantUntilUnix});
      receipt=Object.freeze(base);
    }
    if(!verifiedReceiptMatchesOIDC(receipt,source,deploymentRequesterPin,
      identity,beforeClaimUnix)||(scope&&receipt.permitSHA256!==identity.permitSHA256))
      return refuse('ZEPHYR_V3_H2_NO_GO_UNTRUSTED_OR_EXPIRED_PERMIT');
    try{
      const row=values(receipt,source,identity,beforeClaimUnix);
      const args=grant?[...row.slice(0,-1),grant.responderSHA256,grant.responderGrantSHA256,
        grant.grantFromUnix,grant.grantUntilUnix,beforeClaimUnix,
        receivedUnix+MAX_ADMISSION_SECONDS,identity.expiresAtUnix,receipt.validUntilUnix,
        grant.grantFromUnix,grant.grantUntilUnix,
        scope.sha,scope.run,scope.attempt,deploymentRequesterPin,challenge,identity.issuedAtUnix]:
        scope?[...row.slice(0,-1),beforeClaimUnix,
        receivedUnix+MAX_ADMISSION_SECONDS,identity.expiresAtUnix,receipt.validUntilUnix,
        scope.sha,scope.run,scope.attempt,deploymentRequesterPin,challenge,identity.issuedAtUnix]:row;
      const result=await db.prepare(grant?RESPONDER_INSERT:scope?ENROLLED_INSERT:INSERT).bind(...args).run();
      // No successful acknowledgement on failed/ambiguous writes, even
      // when a numeric changes field claims a winner. Never retry a write.
      if(result?.success!==true)return refuse('ZEPHYR_V3_H2_NO_GO_D1_UNCERTAIN');
      if(result?.meta?.changes===(grant?2:1)){
        let confirmed;
        if(grant){
          // Primary-only D1 binding/session is a caller precondition.
          // Ambiguous readback is refusal, not a second write.
          confirmed=await db.prepare(RESPONDER_READ).bind(receipt.permitSHA256).first();
          if(!confirmed||COLUMNS.slice(0,-1).some((c,i)=>confirmed[c]!==row[i])||
            confirmed.responder_sha256!==grant.responderSHA256||
            confirmed.responder_grant_sha256!==grant.responderGrantSHA256||
            confirmed.grant_from_unix!==grant.grantFromUnix||confirmed.grant_until_unix!==grant.grantUntilUnix||
            !Number.isSafeInteger(confirmed.claimed_unix)||confirmed.claimed_unix<beforeClaimUnix||
            confirmed.claimed_unix<grant.grantFromUnix||confirmed.claimed_unix>=grant.grantUntilUnix)
            return refuse('ZEPHYR_V3_H2_NO_GO_D1_UNCERTAIN');
        }
        const ack=readTrustedUnix(trustedClockUnix);
        if(ack===null||ack<beforeClaimUnix||ack-receivedUnix>MAX_ADMISSION_SECONDS||
          ack>=identity.expiresAtUnix||ack>=receipt.validUntilUnix||(grant&&(ack>=grant.grantUntilUnix||confirmed.claimed_unix>ack)))
          return refuse('ZEPHYR_V3_H2_NO_GO_D1_LATE_ACK');
        return refuse(grant?'ZEPHYR_V3_H2_RESPONDER_CLAIM_RECORDED_NO_FLY_LAUNCH':'ZEPHYR_V3_H2_CLAIM_RECORDED_NO_FLY_LAUNCH');
      }
      if(result?.meta?.changes===0)
        return refuse(scope?'ZEPHYR_V3_H2_NO_GO_ENROLLMENT_OR_PERMIT_NOT_CLAIMED':
          'ZEPHYR_V3_H2_NO_GO_PERMIT_ALREADY_CONSUMED');
      return refuse('ZEPHYR_V3_H2_NO_GO_D1_UNCERTAIN');
    }catch{return refuse('ZEPHYR_V3_H2_NO_GO_D1_UNCERTAIN');}
  };
}

export {INSERT as H2_SOURCE_ONLY_INSERT_SQL,ENROLLED_INSERT as H2_ENROLLED_SOURCE_ONLY_INSERT_SQL,RESPONDER_INSERT as H2_RESPONDER_SOURCE_ONLY_INSERT_SQL};
