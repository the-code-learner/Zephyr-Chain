package pqwire

import (
	"bytes"
	"crypto/mldsa"
	"errors"
	"testing"
)

func testKeyAndEvidence(t *testing.T) (Evidence, [32]byte) {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	network := [32]byte{1, 2, 3}
	target := [32]byte{9, 8, 7}
	e, err := SignExperimental(key, PurposeVote, network, 7, 42, 3, target)
	if err != nil {
		t.Fatal(err)
	}
	return e, network
}

func TestV3RoundTripAndExactWireSize(t *testing.T) {
	e, network := testKeyAndEvidence(t)
	if err := e.VerifyCryptographic(network, 7, PurposeVote); err != nil {
		t.Fatal(err)
	}
	raw, err := e.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != WireSize {
		t.Fatalf("got wire size %d want %d", len(raw), WireSize)
	}
	parsed, err := ParseBinary(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := parsed.VerifyCryptographic(network, 7, PurposeVote); err != nil {
		t.Fatal(err)
	}
	reencoded, err := parsed.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, reencoded) {
		t.Fatal("wire encoding changed after canonical round trip")
	}
}

func TestV3WrongNetworkAndPurposeAreRejected(t *testing.T) {
	e, network := testKeyAndEvidence(t)
	differentNetwork := [32]byte{5}
	if err := e.VerifyCryptographic(differentNetwork, 7, PurposeVote); !errors.Is(err, ErrWrongNetwork) {
		t.Fatalf("wrong network accepted: %v", err)
	}
	if err := e.VerifyCryptographic(network, 7, PurposeProposal); !errors.Is(err, ErrWrongPurpose) {
		t.Fatalf("purpose substitution accepted: %v", err)
	}
}

func TestV3WrongEpochIsRejected(t *testing.T) {
	e, network := testKeyAndEvidence(t)
	if err := e.VerifyCryptographic(network, 8, PurposeVote); !errors.Is(err, ErrWrongEpoch) {
		t.Fatalf("accepted evidence from different epoch: %v", err)
	}
}

func TestV3EverySignedFieldAndSignatureAreAuthenticated(t *testing.T) {
	e, network := testKeyAndEvidence(t)
	mutate := []struct {
		name string
		fn   func(*Evidence)
	}{
		{"network", func(x *Evidence) { x.Network[1] ^= 1 }},
		{"purpose", func(x *Evidence) { x.Purpose = PurposeProposal }},
		{"epoch", func(x *Evidence) { x.Epoch++ }},
		{"height", func(x *Evidence) { x.Height++ }},
		{"round", func(x *Evidence) { x.Round++ }},
		{"target", func(x *Evidence) { x.Target[0] ^= 1 }},
		{"publickey", func(x *Evidence) { x.PublicKey = append([]byte(nil), x.PublicKey...); x.PublicKey[0] ^= 1 }},
		{"signature", func(x *Evidence) { x.Signature = append([]byte(nil), x.Signature...); x.Signature[0] ^= 1 }},
	}
	for _, tc := range mutate {
		t.Run(tc.name, func(t *testing.T) {
			x := e
			tc.fn(&x)
			if err := x.VerifyCryptographic(network, 7, PurposeVote); err == nil {
				t.Fatal("modified evidence accepted")
			}
		})
	}
}

func TestV3BinaryTruncationAppendAndVersionAreRejected(t *testing.T) {
	e, _ := testKeyAndEvidence(t)
	raw, err := e.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{
		nil, raw[:len(raw)-1], append(append([]byte(nil), raw...), 0),
		append([]byte{'N'}, raw[1:]...),
	} {
		if _, err := ParseBinary(bad); !errors.Is(err, ErrMalformed) {
			t.Fatalf("accepted malformed length/magic: %v", err)
		}
	}
}

func TestV3RejectsZeroInputsWitnessRoundAndUnknownPurpose(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	network := [32]byte{1}
	target := [32]byte{2}
	for _, tc := range []struct {
		name    string
		purpose Purpose
		network [32]byte
		height  uint64
		round   uint64
		target  [32]byte
	}{
		{"zero network", PurposeVote, [32]byte{}, 1, 0, target},
		{"zero height", PurposeVote, network, 0, 0, target},
		{"zero target", PurposeVote, network, 1, 0, [32]byte{}},
		{"witness round", PurposeWitness, network, 1, 1, target},
		{"unknown purpose", 255, network, 1, 0, target},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := SignExperimental(key, tc.purpose, tc.network, 7, tc.height, tc.round, tc.target); err == nil {
				t.Fatal("unsafe evidence accepted")
			}
		})
	}
	if _, err := SignExperimental(nil, PurposeVote, network, 7, 1, 0, target); err == nil {
		t.Fatal("nil key accepted")
	}
}

func TestV3MembershipNotImpliedBySignature(t *testing.T) {
	e, network := testKeyAndEvidence(t)
	if err := e.VerifyCryptographic(network, 7, PurposeVote); err != nil {
		t.Fatal(err)
	}
	// A valid ML-DSA signature from a random key is *not* validator
	// membership, a quorum certificate, or evidence of locked-round safety.
	// Membership, voting power and round/height monotonicity remain P0 gates.
}
