package pqwire

import (
	"bytes"
	"errors"
	"math"
	"testing"
)

func testGenuineRoundTimeout(t *testing.T, f testExecutedChainFixture, round uint64) (
	ExperimentalRoundTimeoutCertificate, []Evidence,
) {
	t.Helper()
	target, err := ExperimentalRoundTimeoutTarget(f.parent, f.parentRoot, round)
	if err != nil {
		t.Fatal(err)
	}
	votes := make([]Evidence, 0, 3)
	for _, key := range f.validatorA[:3] {
		e, err := SignExperimental(
			key, PurposeRoundTimeout, f.network, 7, 10, round, target,
		)
		if err != nil {
			t.Fatal(err)
		}
		votes = append(votes, e)
	}
	cert, err := BuildExperimentalRoundTimeoutCertificate(
		f.parent, f.parentRoot, round, f.rosterA, votes,
	)
	if err != nil {
		t.Fatal(err)
	}
	return cert, votes
}

func TestV3RoundTimeoutGenuineMLDSAQuorumCanonicalDistinctZTC3(t *testing.T) {
	f := testExecutedFixture(t)
	cert, votes := testGenuineRoundTimeout(t, f, 2)
	if err := VerifyPinnedExperimentalRoundTimeoutCertificate(
		cert, f.parent, f.parentRoot, f.rosterA,
	); err != nil {
		t.Fatalf("real >2/3 timeout signatures rejected: %v", err)
	}
	raw, err := cert.MarshalBinary()
	if err != nil || len(raw) != roundTimeoutHeaderSize+3*certificateEntrySize ||
		!bytes.Equal(raw[:4], []byte("ZTC3")) {
		t.Fatalf("genuine timeout QC wire not canonical: %v", err)
	}
	read, err := ParseExperimentalRoundTimeoutCertificate(raw)
	if err != nil {
		t.Fatalf("canonical ZTC3 refused: %v", err)
	}
	reencoded, err := read.MarshalBinary()
	if err != nil || !bytes.Equal(reencoded, raw) {
		t.Fatal("strict round timeout wire did not roundtrip")
	}
	if _, err := ParseExperimentalPhaseCertificate(raw); err == nil {
		t.Fatal("ZTC3 timeout certificate parsed as PREVOTE/PRECOMMIT ZPC3")
	}
	if _, err := ParseVoteCertificate(raw); err == nil {
		t.Fatal("ZTC3 timeout certificate parsed as ZQC3")
	}
	if _, err := BuildExperimentalRoundTimeoutCertificate(
		f.parent, f.parentRoot, 2, f.rosterA, votes[:2],
	); !errors.Is(err, ErrExperimentalRoundTimeout) {
		t.Fatalf("2/4 ML-DSA timeouts falsely formed quorum: %v", err)
	}
	for i, v := range votes {
		if v.Purpose != PurposeRoundTimeout ||
			v.VerifyCryptographic(f.network, 7, PurposeRoundTimeout) != nil ||
			v.VerifyCryptographic(f.network, 7, PurposePrevote) == nil ||
			v.VerifyCryptographic(f.network, 7, PurposePrecommit) == nil ||
			v.VerifyCryptographic(f.network, 7, PurposeProposal) == nil {
			t.Fatalf("timeout signer %d leaked into a different signature purpose", i)
		}
	}
	// The signer always remains conservatively LOCKED even if an
	// independently authentic 3/4 timeout QC exists for the round.
	h := f.blocks[0].Signed.Header
	target, err := h.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	initial, err := NewExperimentalConservativeLock(f.network, 7, 10)
	if err != nil {
		t.Fatal(err)
	}
	prev, err := AuthorizeExperimentalPrevoteIntent(initial, 2, target)
	if err != nil {
		t.Fatal(err)
	}
	p := testTwoPhaseProof(t, h, f.rosterA, f.validatorA, 2)
	locked, err := AuthorizeExperimentalPrecommitIntent(
		prev, p.PrevoteQC, h.RosterRoot, f.rosterA,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AuthorizeExperimentalPrevoteIntent(
		locked, 3, [32]byte{0xaf},
	); !errors.Is(err, ErrExperimentalLock) {
		t.Fatalf("timeout QC incorrectly unlocked genuinely locked target: %v", err)
	}
	if _, err := AuthorizeExperimentalPrevoteIntent(
		locked, 3, target,
	); err != nil {
		t.Fatalf("timeout QC unnecessarily banned same locked block at later round: %v", err)
	}
}

func TestV3TimeoutRejectsWrongParentKeysPowerRoleReplayAndMalformedWire(t *testing.T) {
	f := testExecutedFixture(t)
	good, votes := testGenuineRoundTimeout(t, f, 4)
	reject := func(name string, edit func(
		*ExperimentalRoundTimeoutCertificate,
		*ExperimentalCheckpoint, *[32]byte, *[]Validator,
	)) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			c := good
			c.Signers = append([]IndexedVote(nil), good.Signers...)
			for i := range c.Signers {
				c.Signers[i].Signature = append([]byte(nil), c.Signers[i].Signature...)
			}
			parent, root, roster := f.parent, f.parentRoot, append([]Validator(nil), f.rosterA...)
			edit(&c, &parent, &root, &roster)
			if err := VerifyPinnedExperimentalRoundTimeoutCertificate(
				c, parent, root, roster,
			); !errors.Is(err, ErrExperimentalRoundTimeout) {
				t.Fatalf("forged/old timeout QC passed independent pin check: %v", err)
			}
		})
	}
	reject("wrong timeout round", func(c *ExperimentalRoundTimeoutCertificate, _ *ExperimentalCheckpoint, _ *[32]byte, _ *[]Validator) {
		c.Round++
	})
	reject("wrong epoch", func(c *ExperimentalRoundTimeoutCertificate, _ *ExperimentalCheckpoint, _ *[32]byte, _ *[]Validator) {
		c.Epoch++
	})
	reject("wrong network", func(c *ExperimentalRoundTimeoutCertificate, _ *ExperimentalCheckpoint, _ *[32]byte, _ *[]Validator) {
		c.Network[0] ^= 0x80
	})
	reject("wrong height", func(c *ExperimentalRoundTimeoutCertificate, _ *ExperimentalCheckpoint, _ *[32]byte, _ *[]Validator) {
		c.Height++
	})
	reject("wrong signed target", func(c *ExperimentalRoundTimeoutCertificate, _ *ExperimentalCheckpoint, _ *[32]byte, _ *[]Validator) {
		c.Target[0] ^= 0x80
	})
	reject("wrong roster root", func(c *ExperimentalRoundTimeoutCertificate, _ *ExperimentalCheckpoint, _ *[32]byte, _ *[]Validator) {
		c.RosterRoot[0] ^= 0x80
	})
	reject("changed signed parent hash", func(_ *ExperimentalRoundTimeoutCertificate, p *ExperimentalCheckpoint, _ *[32]byte, _ *[]Validator) {
		p.BlockHash[0] ^= 0x80
	})
	reject("changed signed parent state root", func(_ *ExperimentalRoundTimeoutCertificate, _ *ExperimentalCheckpoint, root *[32]byte, _ *[]Validator) {
		root[0] ^= 0x80
	})
	reject("wrong parent committee epoch", func(_ *ExperimentalRoundTimeoutCertificate, p *ExperimentalCheckpoint, _ *[32]byte, _ *[]Validator) {
		p.ActiveEpoch++
	})
	reject("changed validator voting power", func(_ *ExperimentalRoundTimeoutCertificate, _ *ExperimentalCheckpoint, _ *[32]byte, roster *[]Validator) {
		(*roster)[0].Power++
	})
	reject("missing third real signature", func(c *ExperimentalRoundTimeoutCertificate, _ *ExperimentalCheckpoint, _ *[32]byte, _ *[]Validator) {
		c.Signers = c.Signers[:2]
	})
	reject("duplicated signer index", func(c *ExperimentalRoundTimeoutCertificate, _ *ExperimentalCheckpoint, _ *[32]byte, _ *[]Validator) {
		c.Signers[1].Index = c.Signers[0].Index
	})
	reject("unsorted signer index", func(c *ExperimentalRoundTimeoutCertificate, _ *ExperimentalCheckpoint, _ *[32]byte, _ *[]Validator) {
		c.Signers[0], c.Signers[1] = c.Signers[1], c.Signers[0]
	})
	reject("foreign signer index", func(c *ExperimentalRoundTimeoutCertificate, _ *ExperimentalCheckpoint, _ *[32]byte, _ *[]Validator) {
		c.Signers[2].Index = 99
	})
	reject("tampered ML-DSA signature", func(c *ExperimentalRoundTimeoutCertificate, _ *ExperimentalCheckpoint, _ *[32]byte, _ *[]Validator) {
		c.Signers[0].Signature[0] ^= 0x80
	})
	reject("classical 64-byte signature", func(c *ExperimentalRoundTimeoutCertificate, _ *ExperimentalCheckpoint, _ *[32]byte, _ *[]Validator) {
		c.Signers[0].Signature = make([]byte, 64)
	})

	baseTarget := good.Target
	other, err := SignExperimental(
		f.validatorA[0], PurposePrevote, f.network, 7, 10, 4, baseTarget,
	)
	if err != nil {
		t.Fatal(err)
	}
	// A genuine PREVOTE signature over the exact SAME bytes is not a
	// timeout signature, even if its owner is on the trusted committee.
	reflected := good
	reflected.Signers = append([]IndexedVote(nil), good.Signers...)
	for i, member := range f.rosterA {
		if bytes.Equal(member.PublicKey, other.PublicKey) {
			_ = i
			for j := range reflected.Signers {
				testSigners := append([]Validator(nil), f.rosterA...)
				sortValidatorsForTest(testSigners)
				if bytes.Equal(testSigners[reflected.Signers[j].Index].PublicKey, member.PublicKey) {
					reflected.Signers[j].Signature = other.Signature
					break
				}
			}
		}
	}
	if err := VerifyPinnedExperimentalRoundTimeoutCertificate(
		reflected, f.parent, f.parentRoot, f.rosterA,
	); !errors.Is(err, ErrExperimentalRoundTimeout) {
		t.Fatalf("genuine PREVOTE masqueraded as TIMEOUT: %v", err)
	}
	if _, err := ExperimentalRoundTimeoutTarget(f.parent, f.parentRoot, math.MaxUint64); !errors.Is(err, ErrExperimentalRoundTimeout) {
		t.Fatal("unbounded timeout round accepted")
	}
	if _, err := ExperimentalRoundTimeoutTarget(
		ExperimentalCheckpoint{}, f.parentRoot, 4,
	); !errors.Is(err, ErrExperimentalRoundTimeout) {
		t.Fatal("untrusted zero parent accepted")
	}
	if _, err := ExperimentalRoundTimeoutTarget(
		f.parent, [32]byte{}, 4,
	); !errors.Is(err, ErrExperimentalRoundTimeout) {
		t.Fatal("zero independently authenticated state root accepted")
	}
	if _, err := BuildExperimentalRoundTimeoutCertificate(
		f.parent, f.parentRoot, 4, f.rosterA, append(votes, votes[0]),
	); !errors.Is(err, ErrExperimentalRoundTimeout) {
		t.Fatal("duplicate timeout voting key gained voting power")
	}
	raw, err := good.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	for _, hostile := range [][]byte{
		raw[:len(raw)-1],
		append(append([]byte(nil), raw...), 0xff),
		append([]byte("ZPC3"), raw[4:]...),
		append([]byte("ZQC3"), raw[4:]...),
	} {
		if _, err := ParseExperimentalRoundTimeoutCertificate(hostile); !errors.Is(err, ErrExperimentalRoundTimeout) {
			t.Fatalf("malformed/cross-protocol ZTC3 accepted: %v", err)
		}
	}
}
