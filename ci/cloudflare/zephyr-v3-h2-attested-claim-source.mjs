// Research-only authenticated OFFLINE Go FIPS204 attestation adapter.
// No live Worker route or Fly permission. Native Web Crypto verification
// is isolated from the administrative controller for independent testing.
import {createResearchOnlyH2ClaimGate} from './zephyr-v3-h2-oidc-claim-source.mjs';
import {verifyH2GoAttestation,verifyH2GoResponderAttestation} from './zephyr-v3-h2-attestation-verifier.mjs';

const HEX=/^[0-9a-f]{64}$/;
function hash(x){return typeof x==='string'&&HEX.test(x)&&x!=='0'.repeat(64);}
// A separate factory with NO caller-supplied verifier callback. The sole
// verifier is native FIPS204 public-signature verification under a
// provider-owned pin, independent of source, deployment and operator keys.
// Only the 14 verified receipt fields enter the existing OIDC/time/CAS
// gate. A valid signature does NOT prove independent key custody itself.
export function createResearchOnlyH2AttestedClaimGate({
  db,independentlyPinnedSource,independentlyPinnedDeploymentRequesterSHA256,
  independentlyPinnedVerifierSHA256,oidcFetcher=fetch, independentlyEnrolledDeploymentScope,
  independentlyEnrolledChallenge,
  trustedClockUnix=()=>Math.floor(Date.now()/1000)
}={}){
  const pin=independentlyPinnedVerifierSHA256;
  if(!hash(pin)||!independentlyPinnedSource||
    pin===independentlyPinnedSource.sourceRequesterSHA256||
    pin===independentlyPinnedSource.operatorAuthoritySHA256||
    pin===independentlyPinnedDeploymentRequesterSHA256)
    throw Error('ZEPHYR_V3_H2_NO_INDEPENDENT_ATTESTATION_VERIFIER');
  return createResearchOnlyH2ClaimGate({
    db,independentlyPinnedSource,independentlyPinnedDeploymentRequesterSHA256,
    oidcFetcher,trustedClockUnix,independentlyEnrolledDeploymentScope,independentlyEnrolledChallenge,
    verifyGoFIPS204:async ({
      source,identity,independentlyPinnedDeploymentRequesterSHA256:deploymentPin,
      publicEvidence,nowUnix
    })=>verifyH2GoAttestation(publicEvidence,pin,source,identity,deploymentPin,nowUnix)
  });
}

// Explicitly enrolled native gate. Provider configuration must supply the
// exact independently reviewed B scope, challenge and B key fingerprint. A
// fresh permit-specific native B proof is required by the underlying gate.
// The candidate
// table alone cannot supply either. No HTTP route or Fly authorization.
export function createResearchOnlyH2EnrolledAttestedClaimGate(options={}){
  if(!options.independentlyEnrolledDeploymentScope||!hash(options.independentlyEnrolledChallenge))
    throw Error('ZEPHYR_V3_H2_NO_INDEPENDENT_ENROLLED_SCOPE');
  return createResearchOnlyH2AttestedClaimGate(options);
}

// Distinct enrolled factory; no caller-supplied verifier callback, no
// fallback to legacy attestation or source-only permit without ZRG3.
export function createResearchOnlyH2ResponderBoundClaimGate({
  db,independentlyPinnedSource,independentlyPinnedDeploymentRequesterSHA256,
  independentlyPinnedVerifierSHA256,independentlyEnrolledDeploymentScope,
  independentlyEnrolledChallenge,independentlyPinnedResponder,
  oidcFetcher=fetch,trustedClockUnix=()=>Math.floor(Date.now()/1000)
}={}){
  const pin=independentlyPinnedVerifierSHA256,r=independentlyPinnedResponder;
  if(!hash(pin)||!independentlyPinnedSource||!independentlyEnrolledDeploymentScope||
    !hash(independentlyEnrolledChallenge)||!r||!hash(r.responderSHA256)||!hash(r.responderGrantSHA256)||
    [independentlyPinnedSource.sourceRequesterSHA256,independentlyPinnedSource.operatorAuthoritySHA256,
      independentlyPinnedDeploymentRequesterSHA256,r.responderSHA256].includes(pin))
    throw Error('ZEPHYR_V3_H2_NO_INDEPENDENT_RESPONDER_ATTESTATION');
  const responder=Object.freeze({...r});
  return createResearchOnlyH2ClaimGate({
    db,independentlyPinnedSource,independentlyPinnedDeploymentRequesterSHA256,
    independentlyEnrolledDeploymentScope,independentlyEnrolledChallenge,
    independentlyPinnedResponder:responder,oidcFetcher,trustedClockUnix,
    verifyGoFIPS204:async ({source,identity,independentlyPinnedDeploymentRequesterSHA256:deploymentPin,publicEvidence,nowUnix})=>
      verifyH2GoResponderAttestation(publicEvidence,pin,source,identity,deploymentPin,nowUnix,responder)
  });
}
