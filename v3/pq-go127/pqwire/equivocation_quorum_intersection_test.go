package pqwire

import (
	"crypto/mldsa"
	"testing"
)

// Two conflicting PRECOMMIT certificates over a 4-key equal-power roster
// cannot both reach >2/3 unless at least TWO validators sign both targets.
// This test deliberately simulates BYZANTINE software keys; it does not
// exercise safe lock rules, propose automatic penalties, or prove finality.
func TestV3EquivocationConflictingRealThreeOfFourQuorumsExposeBothDoubleSigners(t *testing.T) {
	network := [32]byte{0x74, 0x35}
	const epoch, height, round uint64 = 6, 9, 2
	targetA, targetB := [32]byte{0x21}, [32]byte{0x89}
	keys := make([]*mldsa.PrivateKey, 4)
	roster := make([]Validator, 4)
	for i := range keys {
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = key
		roster[i] = Validator{PublicKey: key.PublicKey().Bytes(), Power: 1}
	}
	root, err := RosterCommitment(network, epoch, roster)
	if err != nil {
		t.Fatal(err)
	}
	signedA := make([]Evidence, 4)
	signedB := make([]Evidence, 4)
	for i, key := range keys {
		// Exactly the two intersecting validators (0,1) equivocate.
		// Validators 2 and 3 sign ONE target each, not both.
		if i != 3 {
			signedA[i], err = SignExperimental(
				key, PurposePrecommit, network, epoch, height, round, targetA,
			)
			if err != nil {
				t.Fatal(err)
			}
		}
		if i != 2 {
			signedB[i], err = SignExperimental(
				key, PurposePrecommit, network, epoch, height, round, targetB,
			)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	// The adversary deliberately obtains two signed 3/4 certificate
	// candidates with a forced 2-member intersection {0,1}.
	threeA := []Evidence{signedA[0], signedA[1], signedA[2]}
	threeB := []Evidence{signedB[0], signedB[1], signedB[3]}
	certA, err := BuildExperimentalPhaseCertificate(
		PurposePrecommit, network, epoch, height, round, targetA,
		root, roster, threeA,
	)
	if err != nil {
		t.Fatal(err)
	}
	certB, err := BuildExperimentalPhaseCertificate(
		PurposePrecommit, network, epoch, height, round, targetB,
		root, roster, threeB,
	)
	if err != nil {
		t.Fatal(err)
	}
	for _, result := range []struct {
		cert   ExperimentalPhaseCertificate
		target [32]byte
	}{
		{certA, targetA}, {certB, targetB},
	} {
		if err := VerifyPinnedExperimentalPhaseCertificate(
			result.cert, PurposePrecommit, network, epoch, height, round,
			result.target, root, roster,
		); err != nil {
			t.Fatalf("genuine but conflicting Byzantine quorum failed verification: %v", err)
		}
	}
	for _, i := range []int{0, 1} {
		proof, err := NewExperimentalEquivocationProof(signedA[i], signedB[i])
		if err != nil {
			t.Fatalf("real overlapping validator %d contradiction missing: %v", i, err)
		}
		raw, err := proof.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		evidence, err := ParseExperimentalEquivocationProof(raw)
		if err != nil || VerifyPinnedExperimentalEquivocationProof(
			evidence, PurposePrecommit, network, epoch, height, round,
			root, roster,
		) != nil {
			t.Fatalf("validator %d signature contradiction not independently verifiable: %v", i, err)
		}
	}
	// A coalition with only 2/4 real PRECOMMIT votes can never produce
	// a second certified candidate even with all original signatures.
	if _, err := BuildExperimentalPhaseCertificate(
		PurposePrecommit, network, epoch, height, round, targetB,
		root, roster, threeB[:2],
	); err == nil {
		t.Fatal("2/4 real ML-DSA PRECOMMIT votes falsely passed the quorum gate")
	}
}
