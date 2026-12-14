package main

import (
	"crypto/mldsa"
	"crypto/sha256"
	"strings"
	"testing"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

// Fixtures are laboratory-generated and DO NOT replace separately governed,
// immutable, operator-authenticated production H0/H1/H2 provenance.
func testSignOperatorTwoHeightPins(
	t *testing.T, s scope, v operatorTwoHeightPinValues,
) (signedOperatorTwoHeightPins, [32]byte) {
	t.Helper()
	issuer, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	digest, err := operatorTwoHeightPinTarget(v)
	if err != nil {
		t.Fatal(err)
	}
	w, err := pqwire.SignExperimental(
		issuer, pqwire.PurposeWitness, s.network(), 0, 2, 0, digest,
	)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := w.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	key := issuer.PublicKey().Bytes()
	return signedOperatorTwoHeightPins{
		Values:        v,
		OperatorKey:   key,
		SignedWitness: raw,
	}, sha256.Sum256(key)
}

func TestV3GHFlyOffpathMLDSAH0H1H2OperatorPinEnrollmentRejectsForgeryReplayAndSelfEnrollment(t *testing.T) {
	s := scope{
		SHA: strings.Repeat("a", 40), Run: "12345", Attempt: "1",
		RequireGHRunnerPolka: true,
	}
	gh, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	s.PinnedGHKeyHash = sha256.Sum256(gh.PublicKey().Bytes())
	v := operatorTwoHeightPinValues{
		Protocol:  twoHeightPinEnrollmentProtocol,
		SourceSHA: s.SHA, RunID: s.Run, Attempt: s.Attempt,
		GHRequesterSHA256: s.PinnedGHKeyHash,
		H0: pqwire.ExperimentalCheckpoint{
			Network:     sha256.Sum256([]byte("original-source-network")),
			ActiveEpoch: 0, Height: 0,
			ActiveRosterRoot: sha256.Sum256([]byte("four independently approved original keys")),
			BlockHash:        sha256.Sum256([]byte("independently approved H0 block")),
		},
		H0StateRoot: sha256.Sum256([]byte("H0 operator state")),
		H1BlockHash: sha256.Sum256([]byte("H1 agreed block")),
		H1StateRoot: sha256.Sum256([]byte("H1 agreed state")),
		H2BlockHash: sha256.Sum256([]byte("H2 agreed block")),
		H2StateRoot: sha256.Sum256([]byte("H1 agreed state")),
	}
	signed, externalOperatorKeyPin := testSignOperatorTwoHeightPins(t, s, v)
	enrolled, err := enrollOriginalTwoHeightOperatorPins(s, externalOperatorKeyPin, signed)
	if err != nil || !enrolled.OperatorPinEnrollmentVerified ||
		enrolled.OperatorPinAuthoritySHA256 != externalOperatorKeyPin ||
		!enrolled.RequireExecutedH2 || !enrolled.RequireExecutedProof ||
		enrolled.ExecutedParentPin != v.H0 ||
		enrolled.ExecutedParentStateRoot != v.H0StateRoot ||
		enrolled.ExecutedTipBlockHash != v.H1BlockHash ||
		enrolled.ExecutedTipStateRoot != v.H1StateRoot ||
		enrolled.ExecutedH2BlockHash != v.H2BlockHash ||
		enrolled.ExecutedH2StateRoot != v.H2StateRoot {
		t.Fatalf("legitimate off-path ML-DSA operator enrollment rejected: %v", err)
	}
	reject := func(name string, initial scope, claimedPin [32]byte, packet signedOperatorTwoHeightPins) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			got, err := enrollOriginalTwoHeightOperatorPins(initial, claimedPin, packet)
			if err == nil || got != (scope{}) {
				t.Fatal("forged, replayed or self-enrolled operator trust was accepted")
			}
		})
	}
	reject("wrong externally pinned operator public key", s, sha256.Sum256([]byte("not the operator")), signed)
	reject("no independently pinned key", s, [32]byte{}, signed)
	reject("operator is original GH request signer", s, s.PinnedGHKeyHash, signed)
	reject("second enrollment in same run", enrolled, externalOperatorKeyPin, signed)
	noRequester := s
	noRequester.PinnedGHKeyHash = [32]byte{}
	reject("absent independently enrolled GH client", noRequester, externalOperatorKeyPin, signed)
	noOriginal := s
	noOriginal.RequireGHRunnerPolka = false
	reject("not original four GH validators", noOriginal, externalOperatorKeyPin, signed)
	replaySource := s
	replaySource.SHA = strings.Repeat("b", 40)
	reject("different GitHub source SHA", replaySource, externalOperatorKeyPin, signed)
	replayAttempt := s
	replayAttempt.Attempt = "2"
	reject("different run attempt", replayAttempt, externalOperatorKeyPin, signed)
	replayRun := s
	replayRun.Run = "54321"
	reject("different run ID", replayRun, externalOperatorKeyPin, signed)
	changingRequester := signed
	changingRequester.Values.GHRequesterSHA256[0] ^= 0x80
	reject("forged original GH request fingerprint", s, externalOperatorKeyPin, changingRequester)
	mutatedRoot := signed
	mutatedRoot.Values.H1StateRoot[0] ^= 1
	reject("post-signature H1 account-root substitution", s, externalOperatorKeyPin, mutatedRoot)
	mutatedHash := signed
	mutatedHash.Values.H2BlockHash[0] ^= 1
	reject("post-signature H2 block-hash substitution", s, externalOperatorKeyPin, mutatedHash)
	mutatedGenesis := signed
	mutatedGenesis.Values.H0.ActiveRosterRoot[0] ^= 1
	reject("post-signature original genesis roster substitution", s, externalOperatorKeyPin, mutatedGenesis)
	mutatedProtocol := signed
	mutatedProtocol.Values.Protocol = "different-era-operator-pins"
	reject("unrecognized pin enrollment protocol", s, externalOperatorKeyPin, mutatedProtocol)
	changedSignature := signed
	changedSignature.SignedWitness = append([]byte(nil), signed.SignedWitness...)
	changedSignature.SignedWitness[500] ^= 1
	reject("forged operator ML-DSA signature", s, externalOperatorKeyPin, changedSignature)
	changedOriginalIssuer := signed
	changedOriginalIssuer.OperatorKey = append([]byte(nil), signed.OperatorKey...)
	changedOriginalIssuer.OperatorKey[100] ^= 1
	reject("forged operator public key", s, externalOperatorKeyPin, changedOriginalIssuer)
	missingH0 := signed
	missingH0.Values.H0StateRoot = [32]byte{}
	reject("missing external H0 state pin", s, externalOperatorKeyPin, missingH0)
	inconsistentState := signed
	inconsistentState.Values.H2StateRoot = sha256.Sum256([]byte("foreign state"))
	reject("H2 empty-body continuity violated", s, externalOperatorKeyPin, inconsistentState)
}
