package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"io"
	"time"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

// GH original-signers run A and the later GH->Fly transport deployment run B
// are necessarily distinct when real independent operator approval happens
// in between them. Never reinterpret the source-run ML-DSA network as the
// deployment-run network, or import any public peer-selected trust pin.
//
// This research-only gate does NOT grant permission to create a Fly Machine:
// there is no controller/broker route or production CLI that calls it yet.
// Its signed permit must be issued by the SAME separately pinned operator
// who reviewed genuine H0/H1/H2, after seeing run B's exact OIDC identity
// and its independently provisioned GH transport key fingerprint.
const twoScopeH2DeploymentProtocol = "zephyr/v3/gh-fly/offpath-source-to-deployment/1"
const twoScopeH2DeploymentDomain = "zephyr/v3/gh-fly/offpath-source-to-deployment-commitment/1"
const twoScopeH2MaxPermitLifetime = 20 * time.Minute
const twoScopeH2MaxClockSkew = 30 * time.Second

type twoScopeH2DeploymentValues struct {
	Protocol                                        string
	SourceSHA, SourceRun, SourceAttempt             string
	DeploymentSHA, DeploymentRun, DeploymentAttempt string
	SourceOperatorEnvelopeSHA256                    [32]byte
	SourceOriginalPacketSHA256                      [32]byte
	OperatorAuthoritySHA256                         [32]byte
	DeploymentRequesterSHA256                       [32]byte
	ValidFromUnix                                   int64
	ValidUntilUnix                                  int64
}

type signedTwoScopeH2Deployment struct {
	Values        twoScopeH2DeploymentValues
	OperatorKey   []byte
	SignedWitness []byte
}

type verifiedTwoScopeH2Research struct {
	Source             scope
	Deployment         scope
	Original           originalBridgeProof
	PermitHash         [32]byte
	ResponderGrantHash [32]byte
	ValidFromUnix      int64
	ValidUntilUnix     int64
}

// The signed target commits to BOTH source and deployment identities, to
// exact original off-path H0/H1/H2 operator envelope bytes, to the operator
// authority fingerprint and the independently pre-pinned deployment GH key.
// A different runner run, key, time interval, source package or issuer
// changes the signed FIPS 204 target.
func twoScopeH2DeploymentTarget(v twoScopeH2DeploymentValues) ([32]byte, error) {
	if v.Protocol != twoScopeH2DeploymentProtocol {
		return [32]byte{}, rejected
	}
	raw, err := json.Marshal(v)
	if err != nil || len(raw) < 100 || len(raw) > 2048 {
		return [32]byte{}, rejected
	}
	h := sha256.New()
	h.Write([]byte(twoScopeH2DeploymentDomain))
	h.Write([]byte{0})
	h.Write(raw)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

func decodeStrictTwoScopeH2SourceEnvelope(raw []byte) (signedOperatorTwoHeightPins, error) {
	fail := func() (signedOperatorTwoHeightPins, error) {
		return signedOperatorTwoHeightPins{}, rejected
	}
	if len(raw) == 0 || len(raw) > maxSourceRunOperatorEnrollmentBytes ||
		rejectAmbiguousBridgeJSON(raw) != nil {
		return fail()
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var signed signedOperatorTwoHeightPins
	if d.Decode(&signed) != nil || d.Decode(new(any)) != io.EOF {
		return fail()
	}
	return signed, nil
}

func decodeStrictTwoScopeH2Permit(raw []byte) (signedTwoScopeH2Deployment, error) {
	fail := func() (signedTwoScopeH2Deployment, error) {
		return signedTwoScopeH2Deployment{}, rejected
	}
	if len(raw) == 0 || len(raw) > maxSourceRunOperatorEnrollmentBytes ||
		rejectAmbiguousBridgeJSON(raw) != nil {
		return fail()
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var signed signedTwoScopeH2Deployment
	if d.Decode(&signed) != nil || d.Decode(new(any)) != io.EOF {
		return fail()
	}
	return signed, nil
}

// verifyTwoScopeH2ResearchGate is a source-only admission prerequisite.
// TRUSTED INPUTS supplied independently from GH public artifacts:
//   - source scope and original GH transport-requester public key hash;
//   - Fly provider's independent operator ML-DSA public-key fingerprint;
//   - exact deployment OIDC source/run/attempt and separate GH transport key
//     fingerprint pinned from the deployment test certificate before launch;
//   - an externally obtained, bounded current time from the verifier host.
//
// UNTRUSTED INPUTS: both public signed operator envelopes and the original
// six-VM H1/H2 packet. FIPS 204 verification authenticates their contents,
// but does not independently prove genesis ownership, physical peers or HSM.
func verifyTwoScopeH2ResearchGate(
	source, deployment scope,
	externallyPinnedOperatorSHA256 [32]byte,
	publicSourceOperatorEnvelope []byte,
	original *pqwire.GHRunnerExecutedTwoHeightBundle,
	publicDeploymentPermit []byte,
	now time.Time,
) (verifiedTwoScopeH2Research, error) {
	fail := func() (verifiedTwoScopeH2Research, error) {
		return verifiedTwoScopeH2Research{}, rejected
	}
	// The researched migration is deliberately restricted to ONE exact
	// immutable reviewed code SHA. A later source change needs a separate
	// explicitly authorized code-upgrade proof, never implicit HEAD.
	if !source.ok() || !deployment.ok() || source.SHA != deployment.SHA ||
		source.Run == deployment.Run || original == nil ||
		externallyPinnedOperatorSHA256 == ([32]byte{}) ||
		source.PinnedGHKeyHash == ([32]byte{}) ||
		deployment.PinnedGHKeyHash == ([32]byte{}) ||
		source.PinnedGHKeyHash == deployment.PinnedGHKeyHash ||
		externallyPinnedOperatorSHA256 == source.PinnedGHKeyHash ||
		externallyPinnedOperatorSHA256 == deployment.PinnedGHKeyHash ||
		!source.RequireGHRunnerPolka ||
		source.RequireExecutedProof || source.RequireExecutedH2 ||
		source.OperatorPinEnrollmentVerified ||
		source.OperatorPinAuthoritySHA256 != ([32]byte{}) ||
		source.ExecutedParentPin != (pqwire.ExperimentalCheckpoint{}) ||
		source.ExecutedParentStateRoot != ([32]byte{}) ||
		source.ExecutedTipBlockHash != ([32]byte{}) ||
		source.ExecutedTipStateRoot != ([32]byte{}) ||
		source.ExecutedH2BlockHash != ([32]byte{}) ||
		source.ExecutedH2StateRoot != ([32]byte{}) ||
		deployment.RequireGHRunnerPolka ||
		deployment.RequireExecutedProof || deployment.RequireExecutedH2 ||
		deployment.OperatorPinEnrollmentVerified ||
		deployment.OperatorPinAuthoritySHA256 != ([32]byte{}) ||
		deployment.ExecutedParentPin != (pqwire.ExperimentalCheckpoint{}) ||
		deployment.ExecutedParentStateRoot != ([32]byte{}) ||
		deployment.ExecutedTipBlockHash != ([32]byte{}) ||
		deployment.ExecutedTipStateRoot != ([32]byte{}) ||
		deployment.ExecutedH2BlockHash != ([32]byte{}) ||
		deployment.ExecutedH2StateRoot != ([32]byte{}) ||
		now.IsZero() {
		return fail()
	}
	originalOperator, err := decodeStrictTwoScopeH2SourceEnvelope(publicSourceOperatorEnvelope)
	if err != nil {
		return fail()
	}
	// First authenticate exact source-run independent operator H0/H1/H2
	// trust, then independently reexecute the full original FIPS204 source
	// packet against THOSE trusted roots, never roots read from the packet.
	trustedSource, err := enrollOriginalTwoHeightOperatorPins(
		source, externallyPinnedOperatorSHA256, originalOperator,
	)
	if err != nil {
		return fail()
	}
	proof, err := verifyOriginalExecutedTwoHeightBridgeProof(trustedSource, original)
	if err != nil {
		return fail()
	}
	// The separate future GH deployment transport requester must not be
	// any original GH consensus validator, even if its own OIDC identity
	// differs. This is not a substitute for independent host custody.
	for _, boot := range original.H1.Boots {
		if sha256.Sum256(boot.PublicKey) == deployment.PinnedGHKeyHash {
			return fail()
		}
	}
	originalRaw, err := json.Marshal(original)
	if err != nil || len(originalRaw) == 0 ||
		len(originalRaw) > maxOriginalExecutedTwoHeightTransportBytes {
		return fail()
	}
	originalPacketHash := sha256.Sum256(originalRaw)
	permit, err := decodeStrictTwoScopeH2Permit(publicDeploymentPermit)
	if err != nil {
		return fail()
	}
	v := permit.Values
	envelopeHash := sha256.Sum256(publicSourceOperatorEnvelope)
	if v.Protocol != twoScopeH2DeploymentProtocol ||
		v.SourceSHA != source.SHA || v.SourceRun != source.Run ||
		v.SourceAttempt != source.Attempt ||
		v.DeploymentSHA != deployment.SHA ||
		v.DeploymentRun != deployment.Run ||
		v.DeploymentAttempt != deployment.Attempt ||
		v.SourceOperatorEnvelopeSHA256 != envelopeHash ||
		v.SourceOriginalPacketSHA256 != originalPacketHash ||
		v.OperatorAuthoritySHA256 != externallyPinnedOperatorSHA256 ||
		v.DeploymentRequesterSHA256 != deployment.PinnedGHKeyHash ||
		v.ValidFromUnix <= 0 ||
		v.ValidUntilUnix <= v.ValidFromUnix ||
		v.ValidUntilUnix-v.ValidFromUnix > int64(twoScopeH2MaxPermitLifetime/time.Second) ||
		now.Unix() < v.ValidFromUnix-int64(twoScopeH2MaxClockSkew/time.Second) ||
		now.Unix() >= v.ValidUntilUnix ||
		!bytes.Equal(permit.OperatorKey, originalOperator.OperatorKey) ||
		len(permit.SignedWitness) != pqwire.WireSize ||
		len(permit.OperatorKey) != pqwire.PublicKeySize ||
		sha256.Sum256(permit.OperatorKey) != externallyPinnedOperatorSHA256 {
		return fail()
	}
	target, err := twoScopeH2DeploymentTarget(v)
	if err != nil {
		return fail()
	}
	witness, err := pqwire.ParseBinary(permit.SignedWitness)
	if err != nil ||
		witness.Purpose != pqwire.PurposeWitness ||
		witness.Network != deployment.network() ||
		witness.Epoch != 0 || witness.Height != 2 || witness.Round != 0 ||
		witness.Target != target ||
		!bytes.Equal(witness.PublicKey, permit.OperatorKey) ||
		witness.VerifyCryptographic(deployment.network(), 0, pqwire.PurposeWitness) != nil {
		return fail()
	}
	// Proof of an exact permit is NOT permission to reuse it; before any
	// physical Fly admission a provider-side immutable one-shot nonce/CAS
	// and exact OIDC run claim must additionally be enforced.
	return verifiedTwoScopeH2Research{
		Source: trustedSource, Deployment: deployment,
		Original: proof, PermitHash: sha256.Sum256(publicDeploymentPermit),
		ValidFromUnix: v.ValidFromUnix, ValidUntilUnix: v.ValidUntilUnix,
	}, nil
}
