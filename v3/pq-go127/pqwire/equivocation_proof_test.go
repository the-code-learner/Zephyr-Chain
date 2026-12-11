package pqwire

import (
	"bytes"
	"crypto/mldsa"
	"errors"
	"testing"
)

func testEquivocationFixture(t *testing.T, purpose Purpose) (
	ExperimentalEquivocationProof, [32]byte, [32]byte, []Validator, *mldsa.PrivateKey,
) {
	t.Helper()
	network := [32]byte{0xe7, 0x11}
	roster := make([]Validator, 4)
	var offender *mldsa.PrivateKey
	for i := range roster {
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		if i == 2 {
			offender = key
		}
		roster[i] = Validator{PublicKey: key.PublicKey().Bytes(), Power: 1}
	}
	root, err := RosterCommitment(network, 7, roster)
	if err != nil {
		t.Fatal(err)
	}
	first, err := SignExperimental(offender, purpose, network, 7, 11, 3, [32]byte{0xb2})
	if err != nil {
		t.Fatal(err)
	}
	second, err := SignExperimental(offender, purpose, network, 7, 11, 3, [32]byte{0x11})
	if err != nil {
		t.Fatal(err)
	}
	proof, err := NewExperimentalEquivocationProof(first, second)
	if err != nil {
		t.Fatal(err)
	}
	return proof, network, root, roster, offender
}

func TestV3EquivocationTwoRealMLDSASignaturesAndCanonicalZEV3(t *testing.T) {
	for _, purpose := range []Purpose{PurposeProposal, PurposePrevote, PurposePrecommit} {
		t.Run(string(rune('0'+purpose)), func(t *testing.T) {
			proof, network, root, roster, _ := testEquivocationFixture(t, purpose)
			if err := VerifyPinnedExperimentalEquivocationProof(
				proof, purpose, network, 7, 11, 3, root, roster,
			); err != nil {
				t.Fatalf("genuine conflicting signed targets not authenticated: %v", err)
			}
			if bytes.Compare(proof.First.Target[:], proof.Second.Target[:]) >= 0 {
				t.Fatal("proof targets were not canonical")
			}
			raw, err := proof.MarshalBinary()
			if err != nil || len(raw) != ExperimentalEquivocationWireSize ||
				!bytes.Equal(raw[:4], []byte("ZEV3")) {
				t.Fatalf("canonical equivocation wire malformed: %v", err)
			}
			parsed, err := ParseExperimentalEquivocationProof(raw)
			if err != nil {
				t.Fatalf("two real ML-DSA signatures refused on parse: %v", err)
			}
			if err := VerifyPinnedExperimentalEquivocationProof(
				parsed, purpose, network, 7, 11, 3, root, roster,
			); err != nil {
				t.Fatalf("parsed proof lost independently authorized key: %v", err)
			}
			reencoded, err := parsed.MarshalBinary()
			if err != nil || !bytes.Equal(reencoded, raw) {
				t.Fatal("ZEV3 wire re-encoding was not canonical")
			}
			// A reversed pair has both authentic signatures but is NOT
			// canonical, so it must be rejected during direct parse.
			reversed := append([]byte(nil), raw[:4]...)
			reversed = append(reversed, raw[4+WireSize:]...)
			reversed = append(reversed, raw[4:4+WireSize]...)
			if _, err := ParseExperimentalEquivocationProof(reversed); !errors.Is(err, ErrExperimentalEquivocation) {
				t.Fatalf("reversed signed wire accepted: %v", err)
			}
			if err := VerifyPinnedExperimentalEquivocationProof(
				parsed, PurposeVote, network, 7, 11, 3, root, roster,
			); !errors.Is(err, ErrExperimentalEquivocation) {
				t.Fatalf("legacy vote domain accepted as equivocation: %v", err)
			}
		})
	}
}

func TestV3EquivocationRefusesForeignRosterWrongSlotAndClassicalDowngrade(t *testing.T) {
	good, network, root, roster, offender := testEquivocationFixture(t, PurposePrecommit)
	check := func(name string, p ExperimentalEquivocationProof, phase Purpose,
		net [32]byte, epoch, height, round uint64, pin [32]byte, members []Validator) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			if err := VerifyPinnedExperimentalEquivocationProof(
				p, phase, net, epoch, height, round, pin, members,
			); !errors.Is(err, ErrExperimentalEquivocation) {
				t.Fatalf("untrusted/conflicting-slot evidence accepted: %v", err)
			}
		})
	}
	check("wrong network", good, PurposePrecommit, [32]byte{0x91}, 7, 11, 3, root, roster)
	check("wrong epoch", good, PurposePrecommit, network, 8, 11, 3, root, roster)
	check("wrong height", good, PurposePrecommit, network, 7, 12, 3, root, roster)
	check("wrong round", good, PurposePrecommit, network, 7, 11, 4, root, roster)
	check("different phase", good, PurposePrevote, network, 7, 11, 3, root, roster)
	check("zero external root", good, PurposePrecommit, network, 7, 11, 3, [32]byte{}, roster)
	check("wrong external root", good, PurposePrecommit, network, 7, 11, 3, [32]byte{0x22}, roster)
	changed := append([]Validator(nil), roster...)
	changed[0].Power = 2
	check("changed committee voting power", good, PurposePrecommit, network, 7, 11, 3, root, changed)

	attacker, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	a, err := SignExperimental(attacker, PurposePrecommit, network, 7, 11, 3, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	b, err := SignExperimental(attacker, PurposePrecommit, network, 7, 11, 3, [32]byte{2})
	if err != nil {
		t.Fatal(err)
	}
	rogue, err := NewExperimentalEquivocationProof(a, b)
	if err != nil {
		t.Fatal(err)
	}
	check("foreign genuinely signed key", rogue, PurposePrecommit, network, 7, 11, 3, root, roster)
	// A different validator's authentic ML-DSA signature does not
	// establish that the roster member signed both targets.
	mismatched := good
	mismatched.Second = b
	if _, err := NewExperimentalEquivocationProof(mismatched.First, mismatched.Second); !errors.Is(err, ErrExperimentalEquivocation) {
		t.Fatalf("foreign signer substitution accepted: %v", err)
	}

	sameTarget, err := SignExperimental(offender, PurposePrecommit, network, 7, 11, 3, good.First.Target)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewExperimentalEquivocationProof(good.First, sameTarget); !errors.Is(err, ErrExperimentalEquivocation) {
		t.Fatalf("two signatures of SAME target falsely classified as equivocation: %v", err)
	}
	for _, tc := range []struct {
		name                 string
		phase                Purpose
		epoch, height, round uint64
	}{
		{"other phase", PurposePrevote, 7, 11, 3},
		{"other epoch", PurposePrecommit, 8, 11, 3},
		{"other height", PurposePrecommit, 7, 12, 3},
		{"other round is not unconditional equivocation", PurposePrecommit, 7, 11, 4},
		{"timeout role", PurposeRoundTimeout, 7, 11, 3},
		{"old generic vote", PurposeVote, 7, 11, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			other, err := SignExperimental(
				offender, tc.phase, network, tc.epoch, tc.height, tc.round,
				[32]byte{0xf4},
			)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := NewExperimentalEquivocationProof(good.First, other); !errors.Is(err, ErrExperimentalEquivocation) {
				t.Fatalf("cross-domain evidence accepted as one signed slot: %v", err)
			}
		})
	}
	mutated := good
	mutated.Second.Signature = make([]byte, 64) // classical P-256/Ed25519 length
	check("classical 64-byte signature", mutated, PurposePrecommit, network, 7, 11, 3, root, roster)
}

func TestV3EquivocationStrictWireRejectsTruncationAppendForgeryAndCrossProtocol(t *testing.T) {
	good, _, _, _, _ := testEquivocationFixture(t, PurposePrevote)
	raw, err := good.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	badSignature := append([]byte(nil), raw...)
	badSignature[len(badSignature)-1] ^= 0x40
	otherMagic := append([]byte(nil), raw...)
	copy(otherMagic[:4], []byte("ZPC3"))
	badRole := append([]byte(nil), raw...)
	badRole[4+4] = byte(PurposePrecommit)
	for _, bad := range [][]byte{
		nil, raw[:len(raw)-1], append(append([]byte(nil), raw...), 0xff),
		badSignature, otherMagic, badRole,
	} {
		if _, err := ParseExperimentalEquivocationProof(bad); !errors.Is(err, ErrExperimentalEquivocation) {
			t.Fatalf("truncated/extra/forged ZEV3 accepted (size=%d): %v", len(bad), err)
		}
	}
}
